"""Shared RFC 3744 §6/§7.1.1 ACL privilege enforcement helpers for server handlers."""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from aiohttp import web

from icaldav.engine.acl import (
    default_owner_acl,
    deserialize_acl,
    evaluate_privileges,
)
from icaldav.engine.properties import resolve_caller_principal_and_groups
from icaldav.server.context import ServerContext
from icaldav.server.http import REQUEST_TARGET_KEY, DavHttpError
from icaldav.store.principal import PrincipalStore
from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    LocalStore,
    PropertyTag,
    ResourcePath,
)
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


def canonical_target_href(request: web.Request) -> str:
    """Return canonical href for the routed request target without `%3F` truncation."""
    target = request.get(REQUEST_TARGET_KEY)
    if target is not None:
        if target.resource_id:
            return f"/{target.collection_id}/{target.resource_id}"
        if target.collection_id:
            return f"/{target.collection_id}/"
    if request.path == "/principals" or request.path.startswith("/principals/"):
        return f"{request.path.rstrip('/')}/"
    return "/"


async def resolve_owner_href(ctx: ServerContext) -> str | None:
    """Return the configured owner principal path, falling back to `ctx.default_user`."""
    if ctx.owner_href is not None:
        return ctx.owner_href
    if ctx.default_user is None:
        return None
    try:
        return (
            await ctx.principal_store.get_principal(ctx.default_user)
        ).principal_path
    except KeyError:
        return None


async def _resolve_principal_hrefs(
    principal_store: PrincipalStore,
    user_id: str | None,
    *,
    owner_href: str | None,
) -> tuple[str | None, str | None, frozenset[str]] | None:
    """Resolve `(owner_href, caller_href, caller_groups)` once per request or listing.

    - Unauthenticated requests (`user_id is None` or blank) return
      `(owner_href, None, frozenset())` so RFC 3744 §5.5.1 `DAV:unauthenticated` matching
      applies and ACLs fail closed.
    - Authenticated requests whose `user_id` is not registered in
      `principal_store` return `None` so callers are rejected fail-closed
      instead of falling back to `DAV:unauthenticated`.
    """
    caller_known, principal, caller_groups = await resolve_caller_principal_and_groups(
        principal_store, user_id
    )
    if not caller_known:
        return None
    caller_href = principal.principal_path if principal is not None else None
    return owner_href, caller_href, caller_groups


def _store_path_key(href: str) -> CollectionPath | ResourcePath:
    """Convert an already-decoded href string to a typed path without `yarl.URL` mangling."""
    stripped = href.rstrip("/") or "/"
    if href.endswith("/"):
        return CollectionPath(path=stripped)
    return ResourcePath(path=stripped)


async def resolve_effective_privileges(
    store: LocalStore,
    principal_store: PrincipalStore,
    resource_path: CollectionPath | ResourcePath | str,
    user_id: str | None,
    *,
    owner_href: str | None = None,
    principal_hrefs: tuple[str | None, str | None, frozenset[str]] | None = None,
) -> set[PropertyTag]:
    """Evaluate effective non-abstract privileges for `user_id` on `resource_path`."""
    resolved = (
        principal_hrefs
        if principal_hrefs is not None
        else await _resolve_principal_hrefs(
            principal_store, user_id, owner_href=owner_href
        )
    )
    if resolved is None:
        return set()
    resolved_owner_href, caller_href, caller_groups = resolved
    store_key = (
        _store_path_key(resource_path)
        if isinstance(resource_path, str)
        else resource_path
    )
    raw_acl = await store.get_acl(store_key)
    aces = (
        deserialize_acl(raw_acl)
        if raw_acl is not None
        else default_owner_acl(resolved_owner_href)
    )
    return set(
        evaluate_privileges(
            aces,
            current_principal_href=caller_href,
            principal_groups=caller_groups,
            owner_href=resolved_owner_href,
            resource_href=(
                resource_path
                if isinstance(resource_path, str)
                else resource_path.canonical
            ),
        )
    )


async def check_privileges(
    request: web.Request,
    ctx: ServerContext,
    checks: Sequence[tuple[str, PropertyTag]],
) -> None:
    """Enforce required `(href, privilege)` pairs, raising 403 `<D:need-privileges>` on denial."""
    user_id = current_user(request)
    owner_href = await resolve_owner_href(ctx)
    principal_hrefs = await _resolve_principal_hrefs(
        ctx.principal_store, user_id, owner_href=owner_href
    )
    if principal_hrefs is None:
        if checks:
            raise DavHttpError(
                403,
                body=build_need_privileges_xml([checks[0]]),
                content_type="application/xml",
            )
        raise DavHttpError(403, "Forbidden")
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
            raise DavHttpError(
                403,
                body=build_need_privileges_xml([(href, required_priv)]),
                content_type="application/xml",
            )


async def has_any_privilege(
    request: web.Request,
    ctx: ServerContext,
    href: str,
    privileges: Sequence[PropertyTag],
) -> bool:
    """Return True iff the caller holds at least one of `privileges` on `href`."""
    user_id = current_user(request)
    owner_href = await resolve_owner_href(ctx)
    granted = await resolve_effective_privileges(
        ctx.store, ctx.principal_store, href, user_id, owner_href=owner_href
    )
    return any(priv in granted for priv in privileges)


async def _filter_targets_by_privileges[T: (CollectionPath, ResourcePath, str)](
    request: web.Request,
    ctx: ServerContext,
    targets: Iterable[T],
    privileges: Sequence[PropertyTag],
    *,
    require_all: bool,
) -> list[T]:
    """Filter unique `targets` satisfying `privileges`, preserving first-seen order."""
    user_id = current_user(request)
    owner_href = await resolve_owner_href(ctx)
    principal_hrefs = await _resolve_principal_hrefs(
        ctx.principal_store, user_id, owner_href=owner_href
    )
    if principal_hrefs is None:
        return []
    seen: set[str] = set()
    allowed: list[T] = []
    for target in targets:
        key = target if isinstance(target, str) else target.canonical
        if key in seen:
            continue
        seen.add(key)
        granted = await resolve_effective_privileges(
            ctx.store,
            ctx.principal_store,
            target,
            user_id,
            principal_hrefs=principal_hrefs,
        )
        ok = (
            all(priv in granted for priv in privileges)
            if require_all
            else any(priv in granted for priv in privileges)
        )
        if ok:
            allowed.append(target)
    return allowed


async def filter_hrefs_by_privileges(
    request: web.Request,
    ctx: ServerContext,
    hrefs: Iterable[str],
    privileges: Sequence[PropertyTag],
    *,
    require_all: bool = False,
) -> set[str]:
    """Return subset of `hrefs` passing privilege checks, resolving principals once."""
    return set(
        await _filter_targets_by_privileges(
            request, ctx, hrefs, privileges, require_all=require_all
        )
    )


async def filter_collection_paths(
    request: web.Request,
    ctx: ServerContext,
    collections: Sequence[CollectionPath],
    privileges: Sequence[PropertyTag],
    *,
    require_all: bool,
) -> list[CollectionPath]:
    """Return unique `collections` passing `privileges`, preserving order."""
    # Pass CollectionPath objects directly to avoid yarl.URL percent-decoding or `?` truncation.
    return await _filter_targets_by_privileges(
        request, ctx, collections, privileges, require_all=require_all
    )


async def filter_collection_resources(
    request: web.Request,
    ctx: ServerContext,
    coll: CollectionPath,
    privileges: Sequence[PropertyTag],
    *,
    require_all: bool = False,
) -> list[CalendarResource]:
    """Return child resources in `coll` for which the caller satisfies `privileges`."""
    resources = await ctx.store.get_resources(coll)
    allowed = await filter_hrefs_by_privileges(
        request,
        ctx,
        (res.href for res in resources),
        privileges,
        require_all=require_all,
    )
    return [res for res in resources if res.href in allowed]
