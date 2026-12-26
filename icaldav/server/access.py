"""CalDAV ACL privilege enforcement helpers built on `icaldav.webdav.server.access`."""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from aiohttp import web

from icaldav.engine.acl import evaluate_privileges
from icaldav.engine.properties import resolve_caller_principal_and_groups
from icaldav.server.context import ServerContext
from icaldav.store.principal_types import PrincipalStore
from icaldav.store.types import CalendarResource, CalendarStore
from icaldav.webdav.engine.acl import default_owner_acl, deserialize_acl
from icaldav.webdav.protocol import MediaType
from icaldav.webdav.server.access import (
    USER_REQUEST_KEY as USER_REQUEST_KEY,
)
from icaldav.webdav.server.access import (
    canonical_target_href as canonical_target_href,
)
from icaldav.webdav.server.access import (
    collection_href as collection_href,
)
from icaldav.webdav.server.access import (
    current_user as current_user,
)
from icaldav.webdav.server.http import DavHttpError
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.error import build_need_privileges_xml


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
    caller_known, principal, caller_groups = await resolve_caller_principal_and_groups(
        principal_store, user_id
    )
    if not caller_known:
        return None
    caller_href = principal.principal_path if principal is not None else None
    return owner_href, caller_href, caller_groups


async def resolve_effective_privileges(
    store: CalendarStore,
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
    raw_acl = await store.get_acl(resource_path)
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
                body=build_need_privileges_xml([checks[0]], base_path=ctx.base_path),
                content_type=MediaType.XML,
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
                body=build_need_privileges_xml(
                    [(href, required_priv)], base_path=ctx.base_path
                ),
                content_type=MediaType.XML,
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
