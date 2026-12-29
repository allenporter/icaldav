"""RFC 4331 WebDAV quota accounting and net-delta enforcement helpers."""

from __future__ import annotations

from collections.abc import Sequence

from icaldav.webdav.engine.models import (
    PropertyExpandSpec,
    PropfindMode,
    PropfindRequest,
)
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
_SUPPORTED_LIVE_PROPERTY_SET_TAG = PropertyTag(DAV, DavProp.SUPPORTED_LIVE_PROPERTY_SET)


def validate_quota_bytes(quota_bytes: int | None) -> None:
    """Validate optional `quota_bytes` configuration (non-negative integer or `None`)."""
    if quota_bytes is not None and quota_bytes < 0:
        raise ValueError(
            f"quota_bytes must be a non-negative integer or None, got {quota_bytes!r}"
        )


async def resolve_propfind_quota(
    store: WebDavStore,
    quota_bytes: int | None,
    request: PropfindRequest,
) -> tuple[int | None, int | None]:
    """Return `(quota_used, quota_available)` for `request`, avoiding store walks for presence-only queries."""
    if quota_bytes is None:
        return None, None
    if any(tag in _QUOTA_TAGS for tag in request.props):
        return await compute_quota_snapshot(store, quota_bytes)
    if (
        request.mode == PropfindMode.PROPNAME
        or _SUPPORTED_LIVE_PROPERTY_SET_TAG in request.props
    ):
        return 0, 0
    return None, None


async def resolve_expand_quota(
    store: WebDavStore,
    quota_bytes: int | None,
    specs: Sequence[PropertyExpandSpec],
) -> tuple[int | None, int | None]:
    """Return `(quota_used, quota_available)` for `DAV:expand-property`, avoiding store walks for presence-only queries."""
    if quota_bytes is None:
        return None, None
    needs_presence = False
    stack = list(specs)
    while stack:
        node = stack.pop()
        if node.tag in _QUOTA_TAGS:
            return await compute_quota_snapshot(store, quota_bytes)
        if node.tag == _SUPPORTED_LIVE_PROPERTY_SET_TAG:
            needs_presence = True
        stack.extend(node.children)
    return (0, 0) if needs_presence else (None, None)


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
    """Enforce net-delta quota for `PUT` without shadowing 405 collection errors."""
    if quota_bytes is None:
        return
    delta = new_size - (existing.content_length if existing is not None else 0)
    if delta <= 0:
        return
    if (
        existing is None
        and await store.get_collection_meta(CollectionPath(path=path.canonical))
        is not None
    ):
        return
    await check_quota_for_delta(store, quota_bytes, delta)


async def _meta_bytes(
    store: WebDavStore, meta: ResourceMeta | CollectionMeta | None
) -> int:
    if meta is None:
        return 0
    if isinstance(meta, ResourceMeta):
        return meta.content_length
    return await compute_subtree_bytes(store, meta.path)


async def check_resource_copy_quota(
    store: WebDavStore,
    quota_bytes: int | None,
    src_res: ResourceMeta,
    dst_meta: ResourceMeta | CollectionMeta | None,
) -> None:
    """Enforce net-delta quota for a single-resource `COPY`."""
    if quota_bytes is None:
        return
    dst_bytes = await _meta_bytes(store, dst_meta)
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
    dst_bytes = await _meta_bytes(store, dst_meta)
    await check_quota_for_delta(store, quota_bytes, src_bytes - dst_bytes)
