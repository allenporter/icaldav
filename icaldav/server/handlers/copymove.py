"""Server orchestration for collection COPY and MOVE (RFC 4918 §9.8.3, §9.9.2)."""

from __future__ import annotations

from typing import NoReturn

from aiohttp import web

from icaldav.engine.if_header import ParsedIfHeader
from icaldav.engine.lock import check_write_locks
from icaldav.server.access import (
    check_privileges,
    collection_href,
    current_user,
    filter_hrefs_by_privileges,
)
from icaldav.server.collections import (
    check_bind_on_parent,
    copymove_auth_and_lock_scopes,
    has_child_collections,
    is_valid_copymove_dest,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import (
    DavHttpError,
    evaluate_collection_preconditions,
    parent_collection,
    parse_collection_segments,
    parse_depth_header,
    parse_overwrite_header,
    validate_same_origin_url,
    xml_response,
)
from icaldav.server.locks import (
    collect_locks_for_paths,
    enforce_write_locks,
    evaluate_if_header,
)
from icaldav.store.types import (
    CollectionKind,
    CollectionPath,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.error import MultiStatusErrorEntry, build_error_multistatus_xml
from icaldav.xml.namespaces import CALDAV, DAV, DavPrivilege

_DEPTH_INFINITY_ONLY: frozenset[str] = frozenset({"infinity"})
_DEPTH_COPY_ALLOWED: frozenset[str] = frozenset({"0", "infinity"})
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)


def _calendar_location_not_ok_error() -> DavHttpError:
    """Return 403 `<D:error><C:calendar-collection-location-ok/></D:error>`."""
    return DavHttpError.from_dav_error(
        CALDAV, "calendar-collection-location-ok", status=403
    )


def _collection_location_error(src_kind: CollectionKind, message: str) -> DavHttpError:
    if src_kind == CollectionKind.CALENDAR:
        return _calendar_location_not_ok_error()
    return DavHttpError(403, message)


def _parse_copymove_destination(request: web.Request) -> tuple[list[str], bool]:
    """Parse and validate Destination segments and Overwrite flag for collection COPY/MOVE."""
    dest_headers = request.headers.getall("Destination", [])
    if len(dest_headers) != 1 or not (raw_dest := dest_headers[0].strip()):
        raise DavHttpError(400, "Bad Request: Missing or duplicate Destination header")
    parsed = validate_same_origin_url(request, raw_dest)
    segments = parse_collection_segments(parsed.path)
    if segments is None:
        raise DavHttpError(400, "Bad Request: Invalid Destination path")
    return segments, parse_overwrite_header(request)


async def _check_copymove_dest_privileges(
    ctx: ServerContext,
    request: web.Request,
    dst_parent: CollectionPath,
    dst_href: str,
    *,
    exists: bool,
    is_move: bool,
) -> CollectionKind | None:
    """Enforce RFC 3744 Appendix B destination privileges for COPY and MOVE."""
    if is_move:
        parent_kind = await check_bind_on_parent(request, ctx, dst_parent)
        if exists:
            await check_privileges(
                request, ctx, [(collection_href(dst_parent), _UNBIND_PRIV)]
            )
        return parent_kind
    if not exists:
        return await check_bind_on_parent(request, ctx, dst_parent)
    try:
        await check_privileges(
            request,
            ctx,
            [
                (dst_href, _WRITE_CONTENT_PRIV),
                (dst_href, _WRITE_PROPS_PRIV),
            ],
        )
        return await ctx.store.get_collection_kind(dst_parent)
    except DavHttpError:
        # Report BIND denial when lacking both BIND and write so callers cannot
        # distinguish an existing destination collection from an unmapped URL.
        await check_bind_on_parent(request, ctx, dst_parent)
        raise


async def _is_reserved_target_mapped(
    ctx: ServerContext, dest_segments: list[str]
) -> bool:
    if dest_segments in (["principals"], [".well-known", "caldav"]):
        return True
    if dest_segments[0] != "principals":
        return False
    target_path = f"/{'/'.join(dest_segments)}/"
    return await ctx.principal_store.get_principal_by_path(target_path) is not None


async def _reject_reserved_destination(
    ctx: ServerContext,
    request: web.Request,
    src_parent: CollectionPath,
    src_href: str,
    src_kind: CollectionKind,
    dest_segments: list[str],
    overwrite: bool,
    *,
    is_move: bool,
) -> NoReturn:
    mapped = await _is_reserved_target_mapped(ctx, dest_segments)
    target_href = (
        "/.well-known/caldav"
        if dest_segments == [".well-known", "caldav"]
        else f"/{'/'.join(dest_segments)}/"
    )
    await _check_copymove_dest_privileges(
        ctx,
        request,
        CollectionPath(path="/"),
        target_href,
        exists=mapped,
        is_move=is_move,
    )
    await evaluate_if_header(
        request,
        ctx,
        src_href,
        authorized_paths=(src_href, collection_href(src_parent)),
    )
    if mapped and not overwrite:
        raise DavHttpError(
            412,
            "Precondition Failed: Destination already exists and Overwrite is F",
        )
    if src_kind == CollectionKind.COLLECTION and len(dest_segments) >= 3:
        parent_path = f"/{'/'.join(dest_segments[:-1])}/"
        if await ctx.principal_store.get_principal_by_path(parent_path) is None:
            raise DavHttpError(
                409, "Conflict: Destination intermediate collection does not exist"
            )
    raise _collection_location_error(
        src_kind, "Forbidden: Destination location is reserved"
    )


async def _reject_invalid_destination(
    ctx: ServerContext,
    request: web.Request,
    src_coll: CollectionPath,
    src_parent: CollectionPath,
    src_kind: CollectionKind,
    src_segments: list[str],
    dest_segments: list[str],
    overwrite: bool,
    *,
    is_move: bool,
) -> NoReturn:
    src_href = collection_href(src_coll)
    src_parent_href = collection_href(src_parent)
    if not dest_segments:
        await _check_copymove_dest_privileges(
            ctx, request, CollectionPath(path="/"), "/", exists=True, is_move=is_move
        )
        await evaluate_if_header(
            request,
            ctx,
            src_href,
            authorized_paths=(src_href, src_parent_href),
        )
        if not overwrite:
            raise DavHttpError(
                412,
                "Precondition Failed: Destination already exists and Overwrite is F",
            )
        raise _collection_location_error(
            src_kind, "Forbidden: Cannot overwrite root collection"
        )
    if dest_segments[0] in ("principals", ".well-known"):
        await _reject_reserved_destination(
            ctx,
            request,
            src_parent,
            src_href,
            src_kind,
            dest_segments,
            overwrite,
            is_move=is_move,
        )
    dst_coll = CollectionPath(path=f"/{'/'.join(dest_segments)}")
    dst_parent = parent_collection(dst_coll)
    parent_kind = await check_bind_on_parent(request, ctx, dst_parent)
    auth_paths = (
        (src_href, collection_href(dst_parent), src_parent_href)
        if parent_kind is not None
        else (src_href, src_parent_href)
    )
    await evaluate_if_header(request, ctx, src_href, authorized_paths=auth_paths)
    if dest_segments[: len(src_segments)] == src_segments:
        raise _collection_location_error(
            src_kind, "Forbidden: Cannot copy or move collection into descendant"
        )
    if parent_kind is None:
        if src_kind == CollectionKind.CALENDAR:
            raise _calendar_location_not_ok_error()
        raise DavHttpError(
            409, "Conflict: Destination intermediate collection does not exist"
        )
    if (
        parent_kind == CollectionKind.CALENDAR
        and await ctx.store.get_resource(ResourcePath(path=dst_coll.canonical))
        is not None
        and not overwrite
    ):
        raise DavHttpError(
            412,
            "Precondition Failed: Destination already exists and Overwrite is F",
        )
    raise _collection_location_error(
        src_kind, "Forbidden: Parent collection cannot accept collection members"
    )


async def _collect_descendant_lock_roots(
    ctx: ServerContext,
    src_coll: CollectionPath,
    dst_coll: CollectionPath,
    *,
    dst_exists: bool,
    is_move: bool,
) -> dict[str, str]:
    sources = [src_coll] if is_move else []
    if dst_exists:
        sources.append(dst_coll)
    excluded = (src_coll.canonical, dst_coll.canonical)
    desc_roots: dict[str, str] = {}
    for coll in sources:
        for lock in await ctx.store.get_locks_in_subtree(coll):
            if lock.lock_root not in excluded:
                desc_roots[lock.lock_root] = lock.lock_root_href
    return desc_roots


async def _collect_descendant_lock_errors(
    ctx: ServerContext,
    src_coll: CollectionPath,
    dst_coll: CollectionPath,
    *,
    dst_exists: bool,
    is_move: bool,
    submitted_tokens: frozenset[str],
    caller_user_id: str | None,
) -> dict[str, MultiStatusErrorEntry]:
    desc_roots = await _collect_descendant_lock_roots(
        ctx, src_coll, dst_coll, dst_exists=dst_exists, is_move=is_move
    )
    errors: dict[str, MultiStatusErrorEntry] = {}
    for lock_root, href in sorted(desc_roots.items()):
        scope_locks = await ctx.store.get_locks_in_scope(lock_root)
        missing, non_creator = check_write_locks(
            scope_locks, submitted_tokens, caller_user_id
        )
        if missing:
            errors[href] = MultiStatusErrorEntry(
                href=href, status_code=423, lock_token_hrefs=tuple(missing)
            )
        elif non_creator:
            errors[href] = MultiStatusErrorEntry(href=href, status_code=403)
    return errors


async def _collect_descendant_errors(
    ctx: ServerContext,
    request: web.Request,
    src_coll: CollectionPath,
    dst_coll: CollectionPath,
    *,
    dst_exists: bool,
    depth: str,
    is_move: bool,
    parsed_if: ParsedIfHeader | None,
) -> list[MultiStatusErrorEntry]:
    submitted = parsed_if.submitted_tokens if parsed_if is not None else frozenset()
    errors = await _collect_descendant_lock_errors(
        ctx,
        src_coll,
        dst_coll,
        dst_exists=dst_exists,
        is_move=is_move,
        submitted_tokens=submitted,
        caller_user_id=current_user(request),
    )
    if not is_move and depth == "infinity":
        members = sorted(await ctx.store.get_resources(src_coll), key=lambda r: r.href)
        readable = await filter_hrefs_by_privileges(
            request, ctx, (m.href for m in members), (_READ_PRIV,)
        )
        for member in members:
            if member.href not in readable and member.href not in errors:
                errors[member.href] = MultiStatusErrorEntry(
                    href=member.href,
                    status_code=403,
                    need_privileges=((member.href, _READ_PRIV),),
                )
    return list(errors.values())


async def _execute_copymove_leaf(
    ctx: ServerContext,
    request: web.Request,
    src_coll: CollectionPath,
    src_parent: CollectionPath,
    dst_coll: CollectionPath,
    dst_parent: CollectionPath,
    *,
    depth: str,
    overwrite: bool,
    is_move: bool,
) -> web.Response:
    src_href = collection_href(src_coll)
    dst_href = collection_href(dst_coll)
    dst_exists = await ctx.store.collection_exists(dst_coll)
    await _check_copymove_dest_privileges(
        ctx, request, dst_parent, dst_href, exists=dst_exists, is_move=is_move
    )
    auth_paths, scope_paths = copymove_auth_and_lock_scopes(
        src_coll,
        src_parent,
        dst_coll,
        dst_parent,
        dst_exists=dst_exists,
        is_move=is_move,
    )
    parsed_if = await evaluate_if_header(
        request, ctx, src_href, authorized_paths=auth_paths
    )
    if dst_exists and not overwrite:
        raise DavHttpError(
            412,
            "Precondition Failed: Destination collection exists and Overwrite is F",
        )
    if await has_child_collections(ctx.store, src_coll):
        raise DavHttpError(
            403,
            "Forbidden: Cannot copy or move collection with child collections",
        )
    if dst_exists and await has_child_collections(ctx.store, dst_coll):
        raise DavHttpError(
            403,
            "Forbidden: Cannot overwrite collection with child collections",
        )
    await evaluate_collection_preconditions(
        request,
        ctx.store,
        src_coll,
        exists=True,
        check_member_etags=(is_move or depth == "infinity"),
    )
    required_locks = await collect_locks_for_paths(ctx.store, scope_paths)
    enforce_write_locks(request, required_locks, parsed_if)

    desc_errors = await _collect_descendant_errors(
        ctx,
        request,
        src_coll,
        dst_coll,
        dst_exists=dst_exists,
        depth=depth,
        is_move=is_move,
        parsed_if=parsed_if,
    )
    if desc_errors:
        return xml_response(build_error_multistatus_xml(desc_errors), status=207)

    if is_move:
        overwritten = await ctx.store.move_collection(
            src_coll, dst_coll, overwrite=overwrite
        )
    else:
        overwritten = await ctx.store.copy_collection(
            src_coll, dst_coll, depth=depth, overwrite=overwrite
        )
    return web.Response(status=204 if overwritten else 201)


def _initial_copymove_checks(
    src_href: str,
    src_parent: CollectionPath,
    dest_segments: list[str],
    *,
    is_move: bool,
) -> list[tuple[str, PropertyTag]]:
    if not is_move:
        return [(src_href, _READ_PRIV)]
    src_parent_href = collection_href(src_parent)
    if dest_segments and dest_segments[0] not in ("principals", ".well-known"):
        dst_parent = parent_collection(
            CollectionPath(path=f"/{'/'.join(dest_segments)}")
        )
        if dst_parent == src_parent:
            return [(src_parent_href, _UNBIND_PRIV), (src_parent_href, _BIND_PRIV)]
    return [(src_parent_href, _UNBIND_PRIV)]


async def handle_collection_copymove(
    ctx: ServerContext, request: web.Request, *, is_move: bool
) -> web.Response:
    """Execute a collection COPY or MOVE request with locking, ACL, and precondition checks."""
    src_segments = parse_collection_segments(request.raw_path)
    if not src_segments or src_segments[0] in ("principals", ".well-known"):
        raise DavHttpError(400, "Bad Request: Invalid collection path")
    src_coll = CollectionPath(path=f"/{'/'.join(src_segments)}")
    src_parent = parent_collection(src_coll)
    src_href = collection_href(src_coll)
    allowed_depths = _DEPTH_INFINITY_ONLY if is_move else _DEPTH_COPY_ALLOWED
    depth = parse_depth_header(request, default="infinity", allowed=allowed_depths)
    dest_segments, overwrite = _parse_copymove_destination(request)
    initial_checks = _initial_copymove_checks(
        src_href, src_parent, dest_segments, is_move=is_move
    )
    await check_privileges(request, ctx, initial_checks)

    dest_pair: tuple[CollectionPath, CollectionPath] | None = None
    lock_targets = [src_parent, src_coll]
    if dest_segments and dest_segments[0] not in ("principals", ".well-known"):
        candidate_dst = CollectionPath(path=f"/{'/'.join(dest_segments)}")
        candidate_parent = parent_collection(candidate_dst)
        dest_pair = (candidate_dst, candidate_parent)
        lock_targets.extend([candidate_parent, candidate_dst])

    async with ctx.locks.lock(*lock_targets):
        async with ctx.store.transaction(write=True):
            await check_privileges(request, ctx, initial_checks)
            src_kind = await ctx.store.get_collection_kind(src_coll)
            if src_kind is None:
                src_parent_href = collection_href(src_parent)
                src_auth = (src_href, src_parent_href) if is_move else (src_href,)
                await evaluate_if_header(
                    request, ctx, src_href, authorized_paths=src_auth
                )
                raise DavHttpError(404, "Source Collection Not Found")
            if dest_segments == src_segments:
                raise DavHttpError(
                    403, "Forbidden: Source and destination are identical"
                )
            if dest_pair is None or not await is_valid_copymove_dest(
                ctx.store, src_segments, dest_segments, dest_pair[1]
            ):
                await _reject_invalid_destination(
                    ctx,
                    request,
                    src_coll,
                    src_parent,
                    src_kind,
                    src_segments,
                    dest_segments,
                    overwrite,
                    is_move=is_move,
                )
            dst_coll, dst_parent = dest_pair
            return await _execute_copymove_leaf(
                ctx,
                request,
                src_coll,
                src_parent,
                dst_coll,
                dst_parent,
                depth=depth,
                overwrite=overwrite,
                is_move=is_move,
            )
