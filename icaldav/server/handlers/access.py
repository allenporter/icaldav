"""Shared RFC 3744 §6/§7.1.1 ACL privilege enforcement helpers for server handlers."""

from __future__ import annotations

from collections.abc import Sequence

from aiohttp import web

from icaldav.engine.acl import (
    default_owner_acl,
    deserialize_acl,
    evaluate_privileges,
)
from icaldav.store.principal import PrincipalStore
from icaldav.store.types import CollectionPath, LocalStore, PropertyTag
from icaldav.xml.error import build_need_privileges_xml


def collection_href(coll: CollectionPath) -> str:
    """Return canonical collection href with trailing slash (e.g. '/cal/' or '/')."""
    if coll.canonical == "/":
        return "/"
    return f"{coll.canonical}/"


async def resolve_effective_privileges(
    store: LocalStore,
    principal_store: PrincipalStore,
    resource_path: str,
    user_id: str | None,
) -> set[PropertyTag]:
    """Evaluate effective non-abstract privileges for `user_id` on `resource_path`."""
    default_principal = await principal_store.get_principal(None)
    owner_href = default_principal.principal_path
    raw_acl = await store.get_acl(resource_path)
    aces = (
        deserialize_acl(raw_acl)
        if raw_acl is not None
        else default_owner_acl(owner_href)
    )
    if user_id is None:
        caller_href: str | None = owner_href
    else:
        try:
            caller_href = (await principal_store.get_principal(user_id)).principal_path
        except KeyError:
            caller_href = None
    return set(
        evaluate_privileges(
            aces,
            current_principal_href=caller_href,
            owner_href=owner_href,
            resource_href=resource_path,
        )
    )


async def check_privileges(
    request: web.Request,
    store: LocalStore,
    principal_store: PrincipalStore,
    checks: Sequence[tuple[str, PropertyTag]],
) -> web.Response | None:
    """Enforce required `(href, privilege)` pairs, returning 403 `<D:need-privileges>` on denial."""
    user_id: str | None = request.get("user")
    if user_id is None:
        return None
    cache: dict[str, set[PropertyTag]] = {}
    for href, required_priv in checks:
        granted = cache.get(href)
        if granted is None:
            granted = await resolve_effective_privileges(
                store, principal_store, href, user_id
            )
            cache[href] = granted
        if required_priv not in granted:
            return web.Response(
                status=403,
                body=build_need_privileges_xml([(href, required_priv)]),
                content_type="application/xml",
                charset="utf-8",
            )
    return None


async def has_any_privilege(
    request: web.Request,
    store: LocalStore,
    principal_store: PrincipalStore,
    href: str,
    privileges: Sequence[PropertyTag],
) -> bool:
    """Return True iff the caller holds at least one of `privileges` on `href`."""
    user_id: str | None = request.get("user")
    if user_id is None:
        return True
    granted = await resolve_effective_privileges(store, principal_store, href, user_id)
    return any(priv in granted for priv in privileges)
