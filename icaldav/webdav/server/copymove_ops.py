"""Native and streaming fallback COPY/MOVE execution plus sidecar propagation."""

from __future__ import annotations

from aiohttp import web

from icaldav.webdav.engine.acl import deserialize_acl, serialize_acl
from icaldav.webdav.engine.lock import check_write_locks
from icaldav.webdav.engine.paths import collection_href
from icaldav.webdav.protocol import DAV, DavPrivilege, Depth
from icaldav.webdav.server.access import collect_denied_privilege_errors
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.observers import (
    MutationRecorder,
    record_collection_copymove_events,
    record_resource_copymove_events,
)
from icaldav.webdav.server.streams import maybe_aclose
from icaldav.webdav.store.protocols import (
    CollectionCopyMoveStore,
    OverwriteDeleteStore,
    ResourceCopyMoveStore,
)
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
)
from icaldav.webdav.xml.error import MultiStatusErrorEntry

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)

type _PropSnap = tuple[tuple[str, ...], bool, dict[PropertyTag, str]]
type _AclSnap = tuple[tuple[str, ...], bool, str]


async def collect_descendant_hrefs(
    ctx: WebDavContext, root_coll: CollectionPath
) -> list[str]:
    """Return sorted canonical hrefs for all stored descendants beneath `root_coll`."""
    stack = [root_coll]
    member_hrefs: list[str] = []
    while stack:
        for child in await ctx.store.list_children(stack.pop()):
            if isinstance(child, CollectionMeta):
                member_hrefs.append(collection_href(child.path))
                stack.append(child.path)
            else:
                member_hrefs.append(child.path.canonical)
    member_hrefs.sort()
    return member_hrefs


async def append_copy_read_errors(
    ctx: WebDavContext,
    request: web.Request,
    src_coll: CollectionPath,
    desc_errors: list[MultiStatusErrorEntry],
) -> None:
    """Append 403 entries for unreadable descendants during Depth: infinity COPY."""
    member_hrefs = await collect_descendant_hrefs(ctx, src_coll)
    desc_errors.extend(
        await collect_denied_privilege_errors(
            request,
            ctx,
            member_hrefs,
            _READ_PRIV,
            skip_hrefs={e.href for e in desc_errors},
        )
    )


def _mutable_acl_json(raw_acl: str | None) -> str | None:
    """Return serialized non-inherited, non-protected ACEs for RFC 3744 §7.3 MOVE."""
    if raw_acl is None:
        return None
    mutable = [
        ace
        for ace in deserialize_acl(raw_acl)
        if not ace.protected and ace.inherited_href is None
    ]
    return serialize_acl(mutable) if mutable else None


async def _copy_properties(
    ctx: WebDavContext,
    src: CollectionPath | ResourcePath,
    dst: CollectionPath | ResourcePath,
    *,
    include_unified: bool = False,
) -> None:
    prop_store = ctx.property_store if include_unified else ctx.external_property_store
    if prop_store is None:
        return
    props = await prop_store.get_properties(src)
    await prop_store.delete_properties(dst, recursive=False)
    if props:
        await prop_store.set_properties(dst, props, [])


async def _migrate_acl(
    ctx: WebDavContext,
    src: CollectionPath | ResourcePath,
    dst: CollectionPath | ResourcePath,
    *,
    include_unified: bool = False,
) -> None:
    acl_store = ctx.acl_store if include_unified else ctx.external_acl_store
    if acl_store is None:
        return
    mutable = _mutable_acl_json(await acl_store.get_acl(src))
    await acl_store.delete_acl(dst, recursive=False)
    if mutable is not None:
        await acl_store.set_acl(dst, mutable)


def _rel_target(
    dst_root: CollectionPath, rel: tuple[str, ...], is_coll: bool
) -> CollectionPath | ResourcePath:
    path_str = f"{dst_root.canonical}/{'/'.join(rel)}" if rel else dst_root.canonical
    return CollectionPath(path=path_str) if is_coll else ResourcePath(path=path_str)


async def _snapshot_subtree_sidecars(
    ctx: WebDavContext, root: CollectionPath, *, include_acls: bool
) -> tuple[list[_PropSnap], list[_AclSnap]]:
    """Snapshot dead properties (and optionally mutable ACLs) relative to `root`."""
    prop_snaps: list[_PropSnap] = []
    acl_snaps: list[_AclSnap] = []
    if ctx.external_property_store is None and (
        not include_acls or ctx.external_acl_store is None
    ):
        return prop_snaps, acl_snaps
    queue: list[tuple[CollectionPath | ResourcePath, tuple[str, ...], bool]] = [
        (root, (), True)
    ]
    while queue:
        node_path, rel, is_coll = queue.pop()
        if ctx.external_property_store is not None and (
            props := await ctx.external_property_store.get_properties(node_path)
        ):
            prop_snaps.append((rel, is_coll, props))
        if (
            include_acls
            and ctx.external_acl_store is not None
            and (
                mutable := _mutable_acl_json(
                    await ctx.external_acl_store.get_acl(node_path)
                )
            )
            is not None
        ):
            acl_snaps.append((rel, is_coll, mutable))
        if is_coll and isinstance(node_path, CollectionPath):
            for child in await ctx.store.list_children(node_path):
                name = child.path.canonical.rsplit("/", 1)[-1]
                queue.append(
                    (child.path, (*rel, name), isinstance(child, CollectionMeta))
                )
    return prop_snaps, acl_snaps


async def _restore_subtree_sidecars(
    ctx: WebDavContext,
    dst_root: CollectionPath,
    prop_snaps: list[_PropSnap],
    acl_snaps: list[_AclSnap],
) -> None:
    if ctx.external_property_store is not None:
        for rel, is_coll, props in prop_snaps:
            await ctx.external_property_store.set_properties(
                _rel_target(dst_root, rel, is_coll), props, []
            )
    if ctx.external_acl_store is not None:
        for rel, is_coll, acl_json in acl_snaps:
            await ctx.external_acl_store.set_acl(
                _rel_target(dst_root, rel, is_coll), acl_json
            )


async def _stream_copy_resource(
    ctx: WebDavContext, src: ResourcePath, dst: ResourcePath
) -> None:
    meta = await ctx.store.get_resource_meta(src)
    if meta is None:
        raise FileNotFoundError(src.canonical)
    stream = ctx.store.open_read(src)
    try:
        await ctx.store.write_resource(
            dst,
            stream,
            content_type=meta.content_type,
            expected_length=meta.content_length,
        )
    finally:
        await maybe_aclose(stream)


async def cleanup_collection_sidecars(
    ctx: WebDavContext, coll: CollectionPath, *, delete_locks: bool
) -> None:
    """Delete dead properties, ACLs, sync state, and descendant (or all) locks for a collection tree."""
    if ctx.external_property_store is not None:
        await ctx.external_property_store.delete_properties(coll, recursive=True)
    if ctx.external_acl_store is not None:
        await ctx.external_acl_store.delete_acl(coll, recursive=True)
    await ctx.sync_delete_collection(coll)
    if ctx.external_lock_store is not None:
        if delete_locks:
            await ctx.external_lock_store.delete_locks_in_subtree(coll)
        else:
            for lock in await ctx.external_lock_store.get_locks_in_subtree(coll):
                if lock.lock_root != coll.canonical:
                    await ctx.external_lock_store.delete_lock(
                        lock.token, lock.lock_root
                    )


async def cleanup_resource_sidecars(
    ctx: WebDavContext, path: ResourcePath, *, delete_locks: bool
) -> None:
    """Delete dead properties, ACL, sync entry, and optionally locks for a single resource."""
    if ctx.external_property_store is not None:
        await ctx.external_property_store.delete_properties(path, recursive=False)
    if ctx.external_acl_store is not None:
        await ctx.external_acl_store.delete_acl(path, recursive=False)
    if delete_locks and ctx.external_lock_store is not None:
        await ctx.external_lock_store.delete_locks_in_subtree(path)
    await ctx.sync_record_change(path, deleted=True)


async def _delete_for_overwrite(
    ctx: WebDavContext, target: CollectionPath | ResourcePath
) -> bool:
    """Delete an overwritten target while preserving its direct root lock (RFC 4918 §7.6)."""
    if isinstance(target, CollectionPath):
        deleted = (
            await ctx.store.delete_collection_for_overwrite(target)
            if isinstance(ctx.store, OverwriteDeleteStore)
            else await ctx.store.delete_collection(target)
        )
        if deleted:
            await cleanup_collection_sidecars(ctx, target, delete_locks=False)
        return deleted
    deleted = (
        await ctx.store.delete_resource_for_overwrite(target)
        if isinstance(ctx.store, OverwriteDeleteStore)
        else await ctx.store.delete_resource(target)
    )
    if deleted:
        await cleanup_resource_sidecars(ctx, target, delete_locks=False)
    return deleted


async def collect_descendant_lock_errors(
    ctx: WebDavContext,
    caller: str | None,
    sources: list[CollectionPath],
    excluded_roots: tuple[str, ...],
    submitted_tokens: frozenset[str],
) -> list[MultiStatusErrorEntry]:
    """Return 207 error entries for active descendant locks blocking a collection operation."""
    if ctx.lock_store is None or not sources:
        return []
    desc_roots = {
        lock.lock_root: lock.lock_root_href
        for coll in sources
        for lock in await ctx.lock_store.get_locks_in_subtree(coll)
        if lock.lock_root not in excluded_roots
    }
    errors: list[MultiStatusErrorEntry] = []
    allow_anon = ctx.acl_store is None
    for lock_root, href in sorted(desc_roots.items()):
        scope_locks = await ctx.lock_store.get_locks_in_scope(lock_root)
        missing, non_creator = check_write_locks(
            scope_locks, submitted_tokens, caller, allow_anonymous_creator=allow_anon
        )
        if missing:
            errors.append(
                MultiStatusErrorEntry(
                    href=href, status_code=423, lock_token_hrefs=tuple(missing)
                )
            )
        elif non_creator:
            errors.append(MultiStatusErrorEntry(href=href, status_code=403))
    return errors


async def _transfer_resource_with_sidecars(
    ctx: WebDavContext,
    src: ResourcePath,
    dst: ResourcePath,
    *,
    overwrite: bool,
    is_move: bool,
) -> bool:
    if isinstance(ctx.store, ResourceCopyMoveStore):
        overwritten = (
            await ctx.store.move_resource(src, dst, overwrite=overwrite)
            if is_move
            else await ctx.store.copy_resource(src, dst, overwrite=overwrite)
        )
        await _copy_properties(ctx, src, dst)
        if is_move:
            await _migrate_acl(ctx, src, dst)
            await cleanup_resource_sidecars(ctx, src, delete_locks=True)
        elif ctx.external_acl_store is not None:
            # RFC 3744 §7.4: COPY destination gets fresh default ACL.
            await ctx.external_acl_store.delete_acl(dst, recursive=False)
        await ctx.sync_record_change(dst, deleted=False)
        return overwritten

    overwritten = await ctx.store.get_resource_meta(dst) is not None
    if overwritten and not overwrite:
        raise FileExistsError(dst.canonical)
    await _stream_copy_resource(ctx, src, dst)
    # Copy properties and ACL before deleting `src`, since unified stores
    # remove `src` sidecar rows inside `delete_resource(src)`.
    await _copy_properties(ctx, src, dst, include_unified=True)
    if is_move:
        await _migrate_acl(ctx, src, dst, include_unified=True)
        await ctx.store.delete_resource(src)
        await cleanup_resource_sidecars(ctx, src, delete_locks=True)
    elif ctx.acl_store is not None:
        # RFC 3744 §7.4: COPY destination gets fresh default ACL.
        await ctx.acl_store.delete_acl(dst, recursive=False)
    await ctx.sync_record_change(dst, deleted=False)
    return overwritten


async def _copy_subtree_resource(
    ctx: WebDavContext,
    src_res: ResourcePath,
    dst_res: ResourcePath,
    *,
    copy_bodies: bool,
    migrate_acls: bool,
    include_unified: bool = False,
) -> None:
    if copy_bodies:
        await _stream_copy_resource(ctx, src_res, dst_res)
    await _copy_properties(ctx, src_res, dst_res, include_unified=include_unified)
    if migrate_acls:
        await _migrate_acl(ctx, src_res, dst_res, include_unified=include_unified)
    await ctx.sync_record_change(dst_res, deleted=False)


async def _copy_subtree(
    ctx: WebDavContext,
    src: CollectionPath,
    dst: CollectionPath,
    *,
    depth: Depth,
    copy_bodies: bool,
    migrate_acls: bool,
    include_unified: bool = False,
) -> None:
    if copy_bodies:
        await ctx.store.create_collection(dst)
    await ctx.sync_init_collection(dst)
    await _copy_properties(ctx, src, dst, include_unified=include_unified)
    if migrate_acls:
        await _migrate_acl(ctx, src, dst, include_unified=include_unified)
    if depth == Depth.ZERO:
        return
    for child in await ctx.store.list_children(src):
        if isinstance(child, CollectionMeta):
            name = child.path.canonical.rsplit("/", 1)[-1]
            await _copy_subtree(
                ctx,
                child.path,
                CollectionPath(path=f"{dst.canonical}/{name}"),
                depth=Depth.INFINITY,
                copy_bodies=copy_bodies,
                migrate_acls=migrate_acls,
                include_unified=include_unified,
            )
        else:
            await _copy_subtree_resource(
                ctx,
                child.path,
                ResourcePath(path=f"{dst.canonical}/{child.path.filename}"),
                copy_bodies=copy_bodies,
                migrate_acls=migrate_acls,
                include_unified=include_unified,
            )


async def _record_subtree_sync(ctx: WebDavContext, root: CollectionPath) -> None:
    if ctx.external_sync_store is None:
        return
    await ctx.sync_init_collection(root)
    for child in await ctx.store.list_children(root):
        if isinstance(child, CollectionMeta):
            await _record_subtree_sync(ctx, child.path)
        else:
            await ctx.sync_record_change(child.path, deleted=False)


async def _transfer_collection_with_sidecars(
    ctx: WebDavContext,
    src: CollectionPath,
    dst: CollectionPath,
    *,
    depth: Depth,
    overwrite: bool,
    is_move: bool,
) -> bool:
    overwritten = await ctx.store.get_collection_meta(dst) is not None
    if overwritten and not overwrite:
        raise FileExistsError(dst.canonical)
    if isinstance(ctx.store, CollectionCopyMoveStore):
        if is_move:
            prop_snaps, acl_snaps = await _snapshot_subtree_sidecars(
                ctx, src, include_acls=True
            )
            overwritten = await ctx.store.move_collection(src, dst, overwrite=overwrite)
            if overwritten:
                await cleanup_collection_sidecars(ctx, dst, delete_locks=False)
            await _restore_subtree_sidecars(ctx, dst, prop_snaps, acl_snaps)
            await _record_subtree_sync(ctx, dst)
            await cleanup_collection_sidecars(ctx, src, delete_locks=True)
        else:
            overwritten = await ctx.store.copy_collection(
                src, dst, depth=depth, overwrite=overwrite
            )
            if overwritten:
                await cleanup_collection_sidecars(ctx, dst, delete_locks=False)
            await _copy_subtree(
                ctx, src, dst, depth=depth, copy_bodies=False, migrate_acls=False
            )
        return overwritten
    if overwritten:
        await _delete_for_overwrite(ctx, dst)
    await _copy_subtree(
        ctx,
        src,
        dst,
        depth=Depth.INFINITY if is_move else depth,
        copy_bodies=True,
        migrate_acls=is_move,
        include_unified=True,
    )
    if is_move:
        await ctx.store.delete_collection(src)
        await cleanup_collection_sidecars(ctx, src, delete_locks=True)
    return overwritten


async def execute_resource_copymove(
    ctx: WebDavContext,
    src: ResourcePath,
    dst: ResourcePath,
    *,
    dst_meta: ResourceMeta | CollectionMeta | None,
    overwrite: bool,
    is_move: bool,
    mutations: MutationRecorder,
) -> bool:
    """Execute resource COPY/MOVE (including cross-kind overwrite) and record observer events."""
    deleted_coll: CollectionPath | None = None
    if isinstance(dst_meta, CollectionMeta) and await _delete_for_overwrite(
        ctx, dst_meta.path
    ):
        deleted_coll = dst_meta.path
    overwritten = await _transfer_resource_with_sidecars(
        ctx, src, dst, overwrite=overwrite, is_move=is_move
    )
    if ctx.observers:
        await record_resource_copymove_events(
            mutations,
            ctx.store,
            src,
            dst,
            deleted_collection=deleted_coll,
            overwritten=overwritten,
            is_move=is_move,
        )
    return overwritten


async def execute_collection_copymove(
    ctx: WebDavContext,
    src: CollectionPath,
    dst: CollectionPath,
    *,
    dst_meta: CollectionMeta | ResourceMeta | None,
    depth: Depth,
    overwrite: bool,
    is_move: bool,
    mutations: MutationRecorder,
) -> bool:
    """Execute collection COPY/MOVE (including cross-kind overwrite) and record observer events."""
    deleted_res: ResourcePath | None = None
    if isinstance(dst_meta, ResourceMeta) and await _delete_for_overwrite(
        ctx, dst_meta.path
    ):
        deleted_res = dst_meta.path
    overwritten = await _transfer_collection_with_sidecars(
        ctx, src, dst, depth=depth, overwrite=overwrite, is_move=is_move
    )
    if ctx.observers:
        await record_collection_copymove_events(
            mutations,
            ctx.store,
            src,
            dst,
            deleted_resource=deleted_res,
            overwritten=overwritten,
            include_descendants=(is_move or depth == Depth.INFINITY),
            is_move=is_move,
        )
    return overwritten
