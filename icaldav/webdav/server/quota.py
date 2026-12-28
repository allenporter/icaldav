"""RFC 4331 WebDAV quota accounting and net-delta enforcement helpers."""

from __future__ import annotations

from icaldav.webdav.engine.models import PropfindMode, PropfindRequest
from icaldav.webdav.protocol import DAV, DavError, DavProp, Depth
from icaldav.webdav.server.http import DavHttpError
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
)

_QUOTA_TAGS: frozenset[PropertyTag] = frozenset(
    {
        PropertyTag(DAV, DavProp.QUOTA_AVAILABLE_BYTES),
        PropertyTag(DAV, DavProp.QUOTA_USED_BYTES),
    }
)


def validate_quota_bytes(quota_bytes: int | None) -> None:
    """Validate optional `quota_bytes` configuration (non-negative integer or `None`)."""
    if quota_bytes is not None and quota_bytes < 0:
        raise ValueError(
            f"quota_bytes must be a non-negative integer or None, got {quota_bytes!r}"
        )


def propfind_needs_quota(request: PropfindRequest) -> bool:
    """Return True when `request` may return `DAV:quota-available-bytes` or `DAV:quota-used-bytes`."""
    if request.mode == PropfindMode.PROPNAME:
        return True
    return any(tag in _QUOTA_TAGS for tag in request.props)


async def compute_subtree_bytes(store: WebDavStore, root: CollectionPath) -> int:
    """Compute total stored resource octets in `root` and all descendant collections."""
    total = 0
    stack: list[CollectionPath] = [root]
    while stack:
        current = stack.pop()
        for child in await store.list_children(current):
            if isinstance(child, CollectionMeta):
                stack.append(child.path)
            else:
                total += child.content_length
    return total


async def compute_store_used_bytes(store: WebDavStore) -> int:
    """Compute total stored resource octets across all collections in `store` (RFC 4331 §4)."""
    return await compute_subtree_bytes(store, CollectionPath(path="/"))


async def compute_quota_snapshot(
    store: WebDavStore, quota_bytes: int
) -> tuple[int, int]:
    """Return `(quota_used_bytes, quota_available_bytes)` clamped to non-negative integers."""
    used = await compute_store_used_bytes(store)
    return used, max(0, quota_bytes - used)


async def check_quota_for_delta(
    store: WebDavStore,
    quota_bytes: int | None,
    delta_bytes: int,
) -> None:
    """Reject a write with `507 <DAV:quota-not-exceeded/>` if `used + delta_bytes > quota_bytes`."""
    if quota_bytes is None or delta_bytes <= 0:
        return
    used = await compute_store_used_bytes(store)
    if used + delta_bytes > quota_bytes:
        raise DavHttpError.from_dav_error(DAV, DavError.QUOTA_NOT_EXCEEDED, status=507)


async def check_put_quota(
    store: WebDavStore,
    quota_bytes: int | None,
    path: ResourcePath,
    new_size: int,
    existing: ResourceMeta | None,
) -> None:
    """Enforce net-delta quota for `PUT` without shadowing 405 collection or 409 missing-parent errors."""
    if quota_bytes is None:
        return
    delta = new_size - (existing.content_length if existing is not None else 0)
    if delta <= 0:
        return
    if existing is None:
        if (
            await store.get_collection_meta(CollectionPath(path=path.canonical))
            is not None
        ):
            return
        if await store.get_collection_meta(path.collection_path) is None:
            return
    await check_quota_for_delta(store, quota_bytes, delta)


async def check_resource_copy_quota(
    store: WebDavStore,
    quota_bytes: int | None,
    src_res: ResourceMeta,
    dst_meta: ResourceMeta | CollectionMeta | None,
) -> None:
    """Enforce net-delta quota for a single-resource `COPY`."""
    if quota_bytes is None:
        return
    if dst_meta is None:
        dst_bytes = 0
    elif isinstance(dst_meta, ResourceMeta):
        dst_bytes = dst_meta.content_length
    else:
        dst_bytes = await compute_subtree_bytes(store, dst_meta.path)
    await check_quota_for_delta(store, quota_bytes, src_res.content_length - dst_bytes)


async def check_collection_copy_quota(
    store: WebDavStore,
    quota_bytes: int | None,
    src_coll: CollectionPath,
    dst_meta: CollectionMeta | ResourceMeta | None,
    *,
    depth: Depth,
) -> None:
    """Enforce net-delta quota for a collection `COPY` (`Depth: 0` or `Depth: infinity`)."""
    if quota_bytes is None:
        return
    src_bytes = (
        0 if depth == Depth.ZERO else await compute_subtree_bytes(store, src_coll)
    )
    if dst_meta is None:
        dst_bytes = 0
    elif isinstance(dst_meta, ResourceMeta):
        dst_bytes = dst_meta.content_length
    else:
        dst_bytes = await compute_subtree_bytes(store, dst_meta.path)
    await check_quota_for_delta(store, quota_bytes, src_bytes - dst_bytes)
