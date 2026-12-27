"""Caller identity middleware and optional RFC 3744 ACL enforcement helpers."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from collections.abc import Set as AbstractSet

from aiohttp import web

from icaldav.webdav.engine.acl import (
    default_owner_acl,
    deserialize_acl,
    evaluate_privileges,
)
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
from icaldav.webdav.protocol import DAV, DavPrivilege, HttpMethod, MediaType
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    collection_parent,
    get_request_segments,
)
from icaldav.webdav.server.streams import (
    has_non_identity_content_encoding,
    has_request_body,
    read_xml_request_body,
)
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourcePath,
)
from icaldav.webdav.xml.error import MultiStatusErrorEntry, build_need_privileges_xml

USER_REQUEST_KEY: web.RequestKey[str] = web.RequestKey("user", str)


def current_user(request: web.Request) -> str | None:
    """Return the authenticated user id attached to `request`, or `None`."""
    raw = request.get(USER_REQUEST_KEY)
    return raw if isinstance(raw, str) and raw.strip() else None


def collection_href(coll: CollectionPath) -> str:
    """Return canonical collection href with trailing slash (e.g. `'/docs/'` or `'/'`)."""
    return "/" if coll.canonical == "/" else f"{coll.canonical}/"


def canonical_target_href(request: web.Request) -> str:
    """Return canonical decoded href for the routed request target."""
    target = request.get(REQUEST_TARGET_KEY)
    if target is not None:
        return target.href
    segments = get_request_segments(request)
    return f"/{'/'.join(segments)}/" if segments else "/"


async def resolve_owner_href(ctx: WebDavContext) -> str | None:
    """Return the configured owner principal path, falling back to `ctx.default_user`."""
    if ctx.owner_href is not None:
        return ctx.owner_href
    if ctx.default_user is None or ctx.principal_store is None:
        return None
    try:
        return (
            await ctx.principal_store.get_principal(ctx.default_user)
        ).principal_path
    except KeyError:
        return None


async def resolve_principal_tuple(
    ctx: WebDavContext,
    user_id: str | None,
) -> tuple[str | None, str | None, frozenset[str]] | None:
    """Resolve `(owner_href, caller_href, recursive_groups)` once per request, or `None` if unknown."""
    owner_href = await resolve_owner_href(ctx)
    caller_known, principal, groups = await resolve_caller_principal_and_groups(
        ctx.principal_store, user_id
    )
    if not caller_known:
        return None
    caller_href = principal.principal_path if principal is not None else None
    return owner_href, caller_href, groups


def evaluate_effective_privileges_from_acl(
    ctx: WebDavContext,
    target_path: CollectionPath | ResourcePath | str,
    raw_acl: str | None,
    principal_tuple: tuple[str | None, str | None, frozenset[str]],
) -> set[PropertyTag]:
    """Evaluate effective non-abstract privileges from a preloaded serialized ACL."""
    owner_href, caller_href, groups = principal_tuple
    aces = (
        deserialize_acl(raw_acl)
        if raw_acl is not None
        else default_owner_acl(owner_href)
    )
    return set(
        evaluate_privileges(
            aces,
            current_principal_href=caller_href,
            principal_groups=groups,
            owner_href=owner_href,
            resource_href=(
                target_path if isinstance(target_path, str) else target_path.canonical
            ),
            supported_privileges=ctx.extensions.supported_privileges,
        )
    )


async def resolve_effective_privileges(
    ctx: WebDavContext,
    target_path: CollectionPath | ResourcePath | str,
    user_id: str | None,
    *,
    principal_tuple: tuple[str | None, str | None, frozenset[str]] | None = None,
) -> set[PropertyTag]:
    """Evaluate effective non-abstract privileges for `user_id` on `target_path`."""
    if ctx.acl_store is None:
        return set()
    resolved = (
        principal_tuple
        if principal_tuple is not None
        else await resolve_principal_tuple(ctx, user_id)
    )
    if resolved is None:
        return set()
    raw_acl = await ctx.acl_store.get_acl(target_path)
    return evaluate_effective_privileges_from_acl(ctx, target_path, raw_acl, resolved)


async def check_privileges(
    request: web.Request,
    ctx: WebDavContext,
    checks: Sequence[tuple[str, PropertyTag]],
) -> None:
    """Enforce required `(href, privilege)` pairs when `ctx.acl_store` is configured."""
    if ctx.acl_store is None:
        return
    user_id = current_user(request)
    principal_tuple = await resolve_principal_tuple(ctx, user_id)
    if principal_tuple is None:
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
                ctx, href, user_id, principal_tuple=principal_tuple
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
    ctx: WebDavContext,
    href: str,
    privileges: Sequence[PropertyTag],
) -> bool:
    """Return `True` iff ACLs are disabled or caller holds at least one privilege."""
    if ctx.acl_store is None:
        return True
    granted = await resolve_effective_privileges(ctx, href, current_user(request))
    return any(priv in granted for priv in privileges)


async def _filter_targets_by_privileges[T: (CollectionPath, ResourcePath, str)](
    request: web.Request,
    ctx: WebDavContext,
    targets: Iterable[T],
    privileges: Sequence[PropertyTag],
    *,
    require_all: bool,
) -> list[T]:
    seen: set[str] = set()
    unique: list[T] = []
    for target in targets:
        key = target if isinstance(target, str) else target.canonical
        if key not in seen:
            seen.add(key)
            unique.append(target)
    if ctx.acl_store is None:
        return unique
    user_id = current_user(request)
    principal_tuple = await resolve_principal_tuple(ctx, user_id)
    if principal_tuple is None:
        return []
    allowed: list[T] = []
    for target in unique:
        granted = await resolve_effective_privileges(
            ctx, target, user_id, principal_tuple=principal_tuple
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
    ctx: WebDavContext,
    hrefs: Iterable[str],
    privileges: Sequence[PropertyTag],
    *,
    require_all: bool = False,
) -> set[str]:
    """Return subset of `hrefs` passing `privileges` (all when `acl_store` is `None`)."""
    return set(
        await _filter_targets_by_privileges(
            request, ctx, hrefs, privileges, require_all=require_all
        )
    )


async def collect_denied_privilege_errors(
    request: web.Request,
    ctx: WebDavContext,
    hrefs: Sequence[str],
    privilege: PropertyTag,
    *,
    skip_hrefs: AbstractSet[str] = frozenset(),
) -> list[MultiStatusErrorEntry]:
    """Return 403 `MultiStatusErrorEntry` items for `hrefs` lacking `privilege`."""
    if ctx.acl_store is None or not hrefs:
        return []
    allowed = await filter_hrefs_by_privileges(request, ctx, hrefs, (privilege,))
    return [
        MultiStatusErrorEntry(
            href=href,
            status_code=403,
            need_privileges=((href, privilege),),
        )
        for href in hrefs
        if href not in allowed and href not in skip_hrefs
    ]


async def check_resource_write_or_bind(
    request: web.Request,
    ctx: WebDavContext,
    path: ResourcePath,
    *,
    exists: bool,
) -> None:
    """Enforce `DAV:write-content` on existing resources or `DAV:bind` on parent without existence oracles."""
    bind_priv = PropertyTag(DAV, DavPrivilege.BIND)
    if not exists:
        await check_privileges(
            request, ctx, [(collection_href(path.collection_path), bind_priv)]
        )
        return
    try:
        await check_privileges(
            request,
            ctx,
            [(path.canonical, PropertyTag(DAV, DavPrivilege.WRITE_CONTENT))],
        )
    except DavHttpError as err:
        if err.status == 403 and not await has_any_privilege(
            request, ctx, path.canonical, (PropertyTag(DAV, DavPrivilege.READ),)
        ):
            await check_privileges(
                request, ctx, [(collection_href(path.collection_path), bind_priv)]
            )
        raise


async def check_bind_on_parent(
    request: web.Request, ctx: WebDavContext, parent: CollectionPath
) -> CollectionMeta | None:
    """Verify `DAV:bind` on `parent` (or nearest existing ancestor) and return its metadata."""
    bind_priv = PropertyTag(DAV, DavPrivilege.BIND)
    if parent.canonical == "/":
        await check_privileges(request, ctx, [("/", bind_priv)])
        return await ctx.store.get_collection_meta(parent)
    parent_meta = await ctx.store.get_collection_meta(parent)
    target = parent
    if parent_meta is None:
        target = collection_parent(parent)
        while (
            target.canonical != "/"
            and await ctx.store.get_collection_meta(target) is None
        ):
            target = collection_parent(target)
    target_h = collection_href(target)
    if await has_any_privilege(request, ctx, target_h, (bind_priv,)):
        return parent_meta
    checks = [("/", bind_priv)]
    if target.canonical != "/":
        checks.append((target_h, bind_priv))
    await check_privileges(request, ctx, checks)
    return parent_meta


async def read_xml_body_or_deny(
    request: web.Request,
    ctx: WebDavContext,
    checks: Sequence[tuple[str, PropertyTag]],
) -> bytes:
    """Read an XML body, enforcing `checks` before surfacing `413`/`415` errors (RFC 4918 §8.1)."""
    try:
        return await read_xml_request_body(request)
    except (DavHttpError, web.HTTPRequestEntityTooLarge):
        await check_privileges(request, ctx, checks)
        raise


async def reject_unexpected_body(
    request: web.Request,
    ctx: WebDavContext,
    checks: Sequence[tuple[str, PropertyTag]],
    method: HttpMethod,
) -> None:
    """Enforce `checks` before and after probing for an unexpected body (RFC 4918 §8.1, §8.4)."""
    await check_privileges(request, ctx, checks)
    has_body = has_non_identity_content_encoding(request) or await has_request_body(
        request
    )
    if has_body:
        async with ctx.locked_transaction(write=False):
            await check_privileges(request, ctx, checks)
            raise DavHttpError(
                415, f"Unsupported Media Type: {method} body not supported"
            )
