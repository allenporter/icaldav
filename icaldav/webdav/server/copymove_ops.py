"""Native and streaming fallback COPY/MOVE execution plus sidecar propagation."""

from __future__ import annotations

from aiohttp import web

from icaldav.webdav.engine.acl import deserialize_acl, serialize_acl
from icaldav.webdav.engine.lock import check_write_locks
from icaldav.webdav.protocol import Depth
from icaldav.webdav.server.access import (
    collection_href,
    filter_hrefs_by_privileges,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.observers import (
    MutationBatch,
    snapshot_collection_copymove_events,
    snapshot_resource_copymove_events,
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
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


def collection_copymove_scopes(
    src_coll: CollectionPath,
    src_parent: CollectionPath,
    dst_coll: CollectionPath,
    dst_parent: CollectionPath,
    dst_href: str,
    *,
    dst_exists: bool,
    cross_kind_overwrite: bool,
    is_move: bool,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return `(authorized_paths, lock_scope_paths)` for collection COPY/MOVE."""
    src_h = collection_href(src_coll)
    src_p_h = collection_href(src_parent)
    dst_p_h = collection_href(dst_parent)
    if is_move:
        return (
            (src_h, src_p_h, dst_href, dst_p_h),
            (
                src_coll.canonical,
                src_parent.canonical,
                dst_coll.canonical,
                dst_parent.canonical,
            ),
        )
    if dst_exists and not cross_kind_overwrite:
        return (src_h, dst_href), (dst_coll.canonical,)
    # New bindings and cross-kind COPY overwrites modify dst_parent membership (RFC 4918 §7, §7.4).
    return (src_h, dst_href, dst_p_h), (dst_coll.canonical, dst_parent.canonical)


async def collect_descendant_hrefs(
    ctx: WebDavContext,
    root_coll: CollectionPath,
) -> list[str]:
    """Return sorted canonical hrefs for all stored descendants beneath `root_coll`."""
    stack = [root_coll]
    member_hrefs: list[str] = []
    while stack:
        current = stack.pop()
        for child in await ctx.store.list_children(current):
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
    readable = await filter_hrefs_by_privileges(
        request, ctx, member_hrefs, (_READ_PRIV,)
    )
    seen_err_hrefs = {e.href for e in desc_errors}
    for m_href in member_hrefs:
        if m_href not in readable and m_href not in seen_err_hrefs:
            desc_errors.append(
                MultiStatusErrorEntry(
                    href=m_href,
                    status_code=403,
                    need_privileges=((m_href, _READ_PRIV),),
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
) -> None:
    if ctx.external_property_store is None:
        return
    props = await ctx.external_property_store.get_properties(src)
    await ctx.external_property_store.delete_properties(dst, recursive=False)
    if props:
        await ctx.external_property_store.set_properties(dst, props, [])


async def _migrate_acl(
    ctx: WebDavContext,
    src: CollectionPath | ResourcePath,
    dst: CollectionPath | ResourcePath,
) -> None:
    if ctx.external_acl_store is None:
        return
    mutable = _mutable_acl_json(await ctx.external_acl_store.get_acl(src))
    await ctx.external_acl_store.delete_acl(dst, recursive=False)
    if mutable is not None:
        await ctx.external_acl_store.set_acl(dst, mutable)


async def _snapshot_node_sidecars(
    ctx: WebDavContext,
    node_path: CollectionPath | ResourcePath,
    rel: tuple[str, ...],
    is_coll: bool,
    prop_snaps: list[tuple[tuple[str, ...], bool, dict[PropertyTag, str]]],
    acl_snaps: list[tuple[tuple[str, ...], bool, str]],
    *,
    include_acls: bool,
) -> None:
    if ctx.external_property_store is not None:
        props = await ctx.external_property_store.get_properties(node_path)
        if props:
            prop_snaps.append((rel, is_coll, props))
    if include_acls and ctx.external_acl_store is not None:
        mutable = _mutable_acl_json(await ctx.external_acl_store.get_acl(node_path))
        if mutable is not None:
            acl_snaps.append((rel, is_coll, mutable))


async def _snapshot_subtree_sidecars(
    ctx: WebDavContext,
    root: CollectionPath,
    *,
    include_acls: bool,
) -> tuple[
    list[tuple[tuple[str, ...], bool, dict[PropertyTag, str]]],
    list[tuple[tuple[str, ...], bool, str]],
]:
    """Snapshot dead properties (and optionally mutable ACLs) relative to `root`."""
    prop_snaps: list[tuple[tuple[str, ...], bool, dict[PropertyTag, str]]] = []
    acl_snaps: list[tuple[tuple[str, ...], bool, str]] = []
    if ctx.external_property_store is None and (
        not include_acls or ctx.external_acl_store is None
    ):
        return prop_snaps, acl_snaps
    queue: list[tuple[CollectionPath | ResourcePath, tuple[str, ...], bool]] = [
        (root, (), True)
    ]
    while queue:
        node_path, rel, is_coll = queue.pop()
        await _snapshot_node_sidecars(
            ctx,
            node_path,
            rel,
            is_coll,
            prop_snaps,
            acl_snaps,
            include_acls=include_acls,
        )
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
    prop_snaps: list[tuple[tuple[str, ...], bool, dict[PropertyTag, str]]],
    acl_snaps: list[tuple[tuple[str, ...], bool, str]],
) -> None:
    if ctx.external_property_store is not None:
        for rel, is_coll, props in prop_snaps:
            path_str = (
                f"{dst_root.canonical}/{'/'.join(rel)}" if rel else dst_root.canonical
            )
            target: CollectionPath | ResourcePath = (
                CollectionPath(path=path_str)
                if is_coll
                else ResourcePath(path=path_str)
            )
            await ctx.external_property_store.set_properties(target, props, [])
    if ctx.external_acl_store is not None:
        for rel, is_coll, acl_json in acl_snaps:
            path_str = (
                f"{dst_root.canonical}/{'/'.join(rel)}" if rel else dst_root.canonical
            )
            target = (
                CollectionPath(path=path_str)
                if is_coll
                else ResourcePath(path=path_str)
            )
            await ctx.external_acl_store.set_acl(target, acl_json)


async def _stream_copy_resource(
    ctx: WebDavContext,
    src: ResourcePath,
    dst: ResourcePath,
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


async def _sync_resource_upsert(ctx: WebDavContext, dst: ResourcePath) -> None:
    if ctx.external_sync_store is not None:
        await ctx.external_sync_store.record_change(
            dst.collection_path, dst, deleted=False
        )


async def _sync_resource_delete(ctx: WebDavContext, src: ResourcePath) -> None:
    if ctx.external_sync_store is not None:
        await ctx.external_sync_store.record_change(
            src.collection_path, src, deleted=True
        )


async def _delete_strict_descendant_locks(
    ctx: WebDavContext,
    coll: CollectionPath,
) -> None:
    """Remove locks rooted strictly beneath `coll`, preserving direct locks on `coll` (RFC 4918 §7.6)."""
    if ctx.external_lock_store is None:
        return
    for lock in await ctx.external_lock_store.get_locks_in_subtree(coll):
        if lock.lock_root != coll.canonical:
            await ctx.external_lock_store.delete_lock(lock.token, lock.lock_root)


async def cleanup_collection_sidecars(
    ctx: WebDavContext,
    coll: CollectionPath,
    *,
    delete_locks: bool,
) -> None:
    """Delete dead properties, ACLs, sync state, and descendant (or all) locks for a collection tree."""
    if ctx.external_property_store is not None:
        await ctx.external_property_store.delete_properties(coll, recursive=True)
    if ctx.external_acl_store is not None:
        await ctx.external_acl_store.delete_acl(coll, recursive=True)
    if ctx.external_sync_store is not None:
        await ctx.external_sync_store.delete_collection_sync(coll)
    if ctx.external_lock_store is not None:
        if delete_locks:
            await ctx.external_lock_store.delete_locks_in_subtree(coll)
        else:
            await _delete_strict_descendant_locks(ctx, coll)


async def cleanup_resource_sidecars(
    ctx: WebDavContext,
    path: ResourcePath,
    *,
    delete_locks: bool,
) -> None:
    """Delete dead properties, ACL, sync entry, and optionally locks for a single resource."""
    if ctx.external_property_store is not None:
        await ctx.external_property_store.delete_properties(path, recursive=False)
    if ctx.external_acl_store is not None:
        await ctx.external_acl_store.delete_acl(path, recursive=False)
    if delete_locks and ctx.external_lock_store is not None:
        await ctx.external_lock_store.delete_locks_in_subtree(path)
    await _sync_resource_delete(ctx, path)


async def delete_resource_for_overwrite(
    ctx: WebDavContext,
    path: ResourcePath,
) -> bool:
    """Delete a resource being replaced by a collection while preserving its direct lock (RFC 4918 §7.6)."""
    if isinstance(ctx.store, OverwriteDeleteStore):
        if not await ctx.store.delete_resource_for_overwrite(path):
            return False
    elif not await ctx.store.delete_resource(path):
        return False
    await cleanup_resource_sidecars(ctx, path, delete_locks=False)
    return True


async def delete_collection_for_overwrite(
    ctx: WebDavContext,
    path: CollectionPath,
) -> bool:
    """Delete a collection being replaced by a resource while preserving its direct lock (RFC 4918 §7.6)."""
    if isinstance(ctx.store, OverwriteDeleteStore):
        if not await ctx.store.delete_collection_for_overwrite(path):
            return False
    elif not await ctx.store.delete_collection(path):
        return False
    await cleanup_collection_sidecars(ctx, path, delete_locks=False)
    return True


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
    desc_roots: dict[str, str] = {}
    for coll in sources:
        for lock in await ctx.lock_store.get_locks_in_subtree(coll):
            if lock.lock_root not in excluded_roots:
                desc_roots[lock.lock_root] = lock.lock_root_href
    errors: list[MultiStatusErrorEntry] = []
    allow_anon = ctx.acl_store is None
    for lock_root, href in sorted(desc_roots.items()):
        scope_locks = await ctx.lock_store.get_locks_in_scope(lock_root)
        missing, non_creator = check_write_locks(
            scope_locks,
            submitted_tokens,
            caller,
            allow_anonymous_creator=allow_anon,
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


async def copy_resource_with_sidecars(
    ctx: WebDavContext,
    src: ResourcePath,
    dst: ResourcePath,
    *,
    overwrite: bool,
) -> bool:
    """Copy a single resource via native hook or streaming fallback, syncing dead props."""
    if isinstance(ctx.store, ResourceCopyMoveStore):
        overwritten = await ctx.store.copy_resource(src, dst, overwrite=overwrite)
    else:
        overwritten = await ctx.store.get_resource_meta(dst) is not None
        if overwritten and not overwrite:
            raise FileExistsError(dst.canonical)
        await _stream_copy_resource(ctx, src, dst)
    # Dead properties copy with resources; ACL entries do not (RFC 3744 §7.4).
    await _copy_properties(ctx, src, dst)
    if ctx.external_acl_store is not None:
        await ctx.external_acl_store.delete_acl(dst, recursive=False)
    await _sync_resource_upsert(ctx, dst)
    return overwritten


async def move_resource_with_sidecars(
    ctx: WebDavContext,
    src: ResourcePath,
    dst: ResourcePath,
    *,
    overwrite: bool,
) -> bool:
    """Move a single resource, migrating dead props and mutable ACLs while clearing source locks."""
    if isinstance(ctx.store, ResourceCopyMoveStore):
        overwritten = await ctx.store.move_resource(src, dst, overwrite=overwrite)
    else:
        overwritten = await ctx.store.get_resource_meta(dst) is not None
        if overwritten and not overwrite:
            raise FileExistsError(dst.canonical)
        await _stream_copy_resource(ctx, src, dst)
        await ctx.store.delete_resource(src)
    await _copy_properties(ctx, src, dst)
    await _migrate_acl(ctx, src, dst)
    if ctx.external_property_store is not None:
        await ctx.external_property_store.delete_properties(src, recursive=False)
    if ctx.external_acl_store is not None:
        await ctx.external_acl_store.delete_acl(src, recursive=False)
    if ctx.external_lock_store is not None:
        # RFC 4918 §7.6: locks do not move with the source resource; dst locks remain.
        await ctx.external_lock_store.delete_locks_in_subtree(src)
    await _sync_resource_delete(ctx, src)
    await _sync_resource_upsert(ctx, dst)
    return overwritten


async def _copy_collection_tree_fallback(
    ctx: WebDavContext,
    src: CollectionPath,
    dst: CollectionPath,
    *,
    depth: Depth,
    migrate_acls: bool,
) -> None:
    await ctx.store.create_collection(dst)
    if ctx.external_sync_store is not None:
        await ctx.external_sync_store.init_collection(dst)
    await _copy_properties(ctx, src, dst)
    if migrate_acls:
        await _migrate_acl(ctx, src, dst)
    if depth == Depth.ZERO:
        return
    for child in await ctx.store.list_children(src):
        if isinstance(child, CollectionMeta):
            name = child.path.canonical.rsplit("/", 1)[-1]
            dst_child = CollectionPath(path=f"{dst.canonical}/{name}")
            await _copy_collection_tree_fallback(
                ctx,
                child.path,
                dst_child,
                depth=Depth.INFINITY,
                migrate_acls=migrate_acls,
            )
        else:
            dst_res = ResourcePath(path=f"{dst.canonical}/{child.path.filename}")
            await _stream_copy_resource(ctx, child.path, dst_res)
            await _copy_properties(ctx, child.path, dst_res)
            if migrate_acls:
                await _migrate_acl(ctx, child.path, dst_res)
            await _sync_resource_upsert(ctx, dst_res)


async def _record_subtree_sync(ctx: WebDavContext, root: CollectionPath) -> None:
    if ctx.external_sync_store is None:
        return
    await ctx.external_sync_store.init_collection(root)
    for child in await ctx.store.list_children(root):
        if isinstance(child, CollectionMeta):
            await _record_subtree_sync(ctx, child.path)
        else:
            await _sync_resource_upsert(ctx, child.path)


async def _copy_subtree_sidecars(
    ctx: WebDavContext,
    src: CollectionPath,
    dst: CollectionPath,
    *,
    depth: Depth,
) -> None:
    await _copy_properties(ctx, src, dst)
    if ctx.external_sync_store is not None:
        await ctx.external_sync_store.init_collection(dst)
    if depth == Depth.ZERO:
        return
    for child in await ctx.store.list_children(src):
        if isinstance(child, CollectionMeta):
            name = child.path.canonical.rsplit("/", 1)[-1]
            dst_child = CollectionPath(path=f"{dst.canonical}/{name}")
            await _copy_subtree_sidecars(
                ctx, child.path, dst_child, depth=Depth.INFINITY
            )
        else:
            dst_res = ResourcePath(path=f"{dst.canonical}/{child.path.filename}")
            await _copy_properties(ctx, child.path, dst_res)
            await _sync_resource_upsert(ctx, dst_res)


async def copy_collection_with_sidecars(
    ctx: WebDavContext,
    src: CollectionPath,
    dst: CollectionPath,
    *,
    depth: Depth,
    overwrite: bool,
) -> bool:
    """Copy a collection (`depth` in `{'0', 'infinity'}`) and propagate dead properties/sync."""
    overwritten = await ctx.store.get_collection_meta(dst) is not None
    if overwritten and not overwrite:
        raise FileExistsError(dst.canonical)
    if isinstance(ctx.store, CollectionCopyMoveStore):
        overwritten = await ctx.store.copy_collection(
            src, dst, depth=depth, overwrite=overwrite
        )
        if overwritten:
            await cleanup_collection_sidecars(ctx, dst, delete_locks=False)
        await _copy_subtree_sidecars(ctx, src, dst, depth=depth)
        return overwritten
    if overwritten:
        # RFC 4918 §9.8.4: delete existing destination tree before Depth:0 or infinity copy.
        await ctx.store.delete_collection(dst)
        await cleanup_collection_sidecars(ctx, dst, delete_locks=False)
    await _copy_collection_tree_fallback(ctx, src, dst, depth=depth, migrate_acls=False)
    return overwritten


async def move_collection_with_sidecars(
    ctx: WebDavContext,
    src: CollectionPath,
    dst: CollectionPath,
    *,
    overwrite: bool,
) -> bool:
    """Move a collection tree, migrating dead props and mutable ACLs while clearing source locks."""
    overwritten = await ctx.store.get_collection_meta(dst) is not None
    if overwritten and not overwrite:
        raise FileExistsError(dst.canonical)
    if isinstance(ctx.store, CollectionCopyMoveStore):
        prop_snaps, acl_snaps = await _snapshot_subtree_sidecars(
            ctx, src, include_acls=True
        )
        overwritten = await ctx.store.move_collection(src, dst, overwrite=overwrite)
        if overwritten:
            await cleanup_collection_sidecars(ctx, dst, delete_locks=False)
        await _restore_subtree_sidecars(ctx, dst, prop_snaps, acl_snaps)
        await _record_subtree_sync(ctx, dst)
    else:
        if overwritten:
            await ctx.store.delete_collection(dst)
            await cleanup_collection_sidecars(ctx, dst, delete_locks=False)
        await _copy_collection_tree_fallback(
            ctx, src, dst, depth=Depth.INFINITY, migrate_acls=True
        )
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
) -> tuple[bool, MutationBatch]:
    """Execute resource COPY/MOVE (including cross-kind overwrite) and snapshot observer events."""
    deleted_coll: CollectionPath | None = None
    if isinstance(dst_meta, CollectionMeta) and await delete_collection_for_overwrite(
        ctx, dst_meta.path
    ):
        deleted_coll = dst_meta.path
    overwritten = (
        await move_resource_with_sidecars(ctx, src, dst, overwrite=overwrite)
        if is_move
        else await copy_resource_with_sidecars(ctx, src, dst, overwrite=overwrite)
    )
    if not ctx.observers:
        return overwritten, ()
    events = await snapshot_resource_copymove_events(
        ctx.store,
        src,
        dst,
        deleted_collection=deleted_coll,
        overwritten=overwritten,
        is_move=is_move,
    )
    return overwritten, events


async def execute_collection_copymove(
    ctx: WebDavContext,
    src: CollectionPath,
    dst: CollectionPath,
    *,
    dst_meta: CollectionMeta | ResourceMeta | None,
    depth: Depth,
    overwrite: bool,
    is_move: bool,
) -> tuple[bool, MutationBatch]:
    """Execute collection COPY/MOVE (including cross-kind overwrite) and snapshot observer events."""
    deleted_res: ResourcePath | None = None
    if isinstance(dst_meta, ResourceMeta) and await delete_resource_for_overwrite(
        ctx, dst_meta.path
    ):
        deleted_res = dst_meta.path
    overwritten = (
        await move_collection_with_sidecars(ctx, src, dst, overwrite=overwrite)
        if is_move
        else await copy_collection_with_sidecars(
            ctx, src, dst, depth=depth, overwrite=overwrite
        )
    )
    if not ctx.observers:
        return overwritten, ()
    events = await snapshot_collection_copymove_events(
        ctx.store,
        src,
        dst,
        deleted_resource=deleted_res,
        overwritten=overwritten,
        include_descendants=(is_move or depth == Depth.INFINITY),
        is_move=is_move,
    )
    return overwritten, events
