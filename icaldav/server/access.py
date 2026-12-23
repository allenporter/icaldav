"""Shared RFC 3744 §6/§7.1.1 ACL privilege enforcement helpers for server handlers."""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from aiohttp import web

from icaldav.engine.acl import (
    default_owner_acl,
    deserialize_acl,
    evaluate_privileges,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import xml_response
from icaldav.store.principal import PrincipalStore
from icaldav.store.types import CollectionPath, LocalStore, PropertyTag
from icaldav.xml.error import build_need_privileges_xml

USER_REQUEST_KEY: web.RequestKey[str] = web.RequestKey("user", str)


def current_user(request: web.Request) -> str | None:
    """Return the authenticated user id attached to `request`, or None."""
    raw = request.get(USER_REQUEST_KEY)
    return raw if isinstance(raw, str) and raw.strip() else None


def collection_href(coll: CollectionPath) -> str:
    """Return canonical collection href with trailing slash (e.g. '/cal/' or '/')."""
    if coll.canonical == "/":
        return "/"
    return f"{coll.canonical}/"


async def _resolve_principal_hrefs(
    principal_store: PrincipalStore,
    user_id: str | None,
) -> tuple[str, str | None] | None:
    """Resolve `(owner_href, caller_href)` once per request or listing.

    - Unauthenticated requests (`user_id is None` or blank) return
      `(owner_href, None)` so RFC 3744 §5.5.1 `DAV:unauthenticated` matching
      applies and ACLs fail closed.
    - Authenticated requests whose `user_id` is not registered in
      `principal_store` return `None` so callers are rejected fail-closed
      instead of falling back to `DAV:unauthenticated`.
    """
    owner_href = (await principal_store.get_principal(None)).principal_path
    if not user_id or not user_id.strip():
        return owner_href, None
    try:
        caller_href = (await principal_store.get_principal(user_id)).principal_path
    except KeyError:
        return None
    return owner_href, caller_href


async def resolve_effective_privileges(
    store: LocalStore,
    principal_store: PrincipalStore,
    resource_path: str,
    user_id: str | None,
    *,
    principal_hrefs: tuple[str, str | None] | None = None,
) -> set[PropertyTag]:
    """Evaluate effective non-abstract privileges for `user_id` on `resource_path`."""
    resolved = (
        principal_hrefs
        if principal_hrefs is not None
        else await _resolve_principal_hrefs(principal_store, user_id)
    )
    if resolved is None:
        return set()
    owner_href, caller_href = resolved
    raw_acl = await store.get_acl(resource_path)
    aces = (
        deserialize_acl(raw_acl)
        if raw_acl is not None
        else default_owner_acl(owner_href)
    )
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
    ctx: ServerContext,
    checks: Sequence[tuple[str, PropertyTag]],
) -> web.Response | None:
    """Enforce required `(href, privilege)` pairs, returning 403 `<D:need-privileges>` on denial."""
    user_id = current_user(request)
    principal_hrefs = await _resolve_principal_hrefs(ctx.principal_store, user_id)
    if principal_hrefs is None:
        if checks:
            return xml_response(build_need_privileges_xml([checks[0]]), status=403)
        return web.Response(status=403, text="Forbidden")
    cache: dict[str, set[PropertyTag]] = {}
    for href, required_priv in checks:
        granted = cache.get(href)
        if granted is None:
            granted = await resolve_effective_privileges(
                ctx.store,
                ctx.principal_store,
                href,
                user_id,
                principal_hrefs=principal_hrefs,
            )
            cache[href] = granted
        if required_priv not in granted:
            return xml_response(
                build_need_privileges_xml([(href, required_priv)]), status=403
            )
    return None


async def has_any_privilege(
    request: web.Request,
    ctx: ServerContext,
    href: str,
    privileges: Sequence[PropertyTag],
) -> bool:
    """Return True iff the caller holds at least one of `privileges` on `href`."""
    user_id = current_user(request)
    granted = await resolve_effective_privileges(
        ctx.store, ctx.principal_store, href, user_id
    )
    return any(priv in granted for priv in privileges)


async def filter_hrefs_by_privileges(
    request: web.Request,
    ctx: ServerContext,
    hrefs: Iterable[str],
    privileges: Sequence[PropertyTag],
    *,
    require_all: bool = False,
) -> set[str]:
    """Return subset of `hrefs` passing privilege checks, resolving principals once."""
    user_id = current_user(request)
    principal_hrefs = await _resolve_principal_hrefs(ctx.principal_store, user_id)
    if principal_hrefs is None:
        return set()
    allowed: set[str] = set()
    for href in set(hrefs):
        granted = await resolve_effective_privileges(
            ctx.store,
            ctx.principal_store,
            href,
            user_id,
            principal_hrefs=principal_hrefs,
        )
        ok = (
            all(priv in granted for priv in privileges)
            if require_all
            else any(priv in granted for priv in privileges)
        )
        if ok:
            allowed.add(href)
    return allowed
