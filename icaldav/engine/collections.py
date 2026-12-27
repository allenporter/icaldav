"""Collection hierarchy classification and child/descendant listing helpers."""

from __future__ import annotations

from collections.abc import Collection, Sequence

from icaldav.store.types import CalendarStore
from icaldav.webdav.engine.paths import (
    canonicalize_local_path as canonicalize_local_path,
)
from icaldav.webdav.engine.paths import (
    is_same_origin_url as is_same_origin_url,
)
from icaldav.webdav.engine.paths import (
    normalize_decoded_local_path as normalize_decoded_local_path,
)
from icaldav.webdav.engine.paths import (
    resolve_internal_href as resolve_internal_href,
)
from icaldav.webdav.engine.paths import (
    resolve_local_href as resolve_local_href,
)
from icaldav.webdav.engine.paths import (
    resolve_same_origin_split as resolve_same_origin_split,
)
from icaldav.webdav.store.types import CollectionPath

RESERVED_TOP_LEVEL_SEGMENTS: frozenset[str] = frozenset({"principals", ".well-known"})
PRINCIPALS_COLLECTION_PATH = CollectionPath(path="/principals")


def is_direct_child_collection(coll: CollectionPath) -> bool:
    """Return True when `coll` is a valid non-reserved direct child of `/`."""
    canonical = coll.canonical
    if not canonical.startswith("/") or canonical == "/":
        return False
    segments = canonical[1:].split("/")
    if len(segments) != 1:
        return False
    seg = segments[0]
    return (
        bool(seg) and seg not in (".", "..") and seg not in RESERVED_TOP_LEVEL_SEGMENTS
    )


def is_direct_child_of(coll: CollectionPath, parent: CollectionPath) -> bool:
    """Return True when `coll` is a direct child collection of `parent`."""
    if parent.canonical == "/":
        return is_direct_child_collection(coll)
    prefix = f"{parent.canonical}/"
    if not coll.canonical.startswith(prefix):
        return False
    remainder = coll.canonical[len(prefix) :]
    return bool(remainder) and remainder not in (".", "..") and "/" not in remainder


def is_enumerable_root_collection(coll: CollectionPath) -> bool:
    """Allow valid top-level collections plus the virtual `/principals` collection."""
    return coll == PRINCIPALS_COLLECTION_PATH or is_direct_child_collection(coll)


async def list_descendant_collections(
    store: CalendarStore, parent: CollectionPath
) -> list[CollectionPath]:
    """Return sorted descendant collections strictly beneath `parent`."""
    all_colls = await store.list_collections()
    if parent.canonical == "/":
        return [coll for coll in all_colls if coll.canonical != "/"]
    prefix = f"{parent.canonical}/"
    return [coll for coll in all_colls if coll.canonical.startswith(prefix)]


async def list_child_collections(
    store: CalendarStore, parent: CollectionPath
) -> list[CollectionPath]:
    """Return sorted direct child collections of `parent` (including `/principals` for `/`)."""
    all_colls = await store.list_collections()
    children = [coll for coll in all_colls if is_direct_child_of(coll, parent)]
    if parent.canonical == "/":
        children.append(PRINCIPALS_COLLECTION_PATH)
    return sorted(children, key=lambda c: c.canonical)


async def list_root_child_collections(store: CalendarStore) -> list[CollectionPath]:
    """Return sorted direct child collections of `/` plus the virtual `/principals` collection."""
    return await list_child_collections(store, CollectionPath(path="/"))


async def select_child_collections(
    store: CalendarStore,
    parent: CollectionPath,
    collections: Sequence[CollectionPath] | None,
    allowed_child_hrefs: Collection[str] | None,
) -> list[CollectionPath]:
    """Return deduplicated direct child collections of `parent` permitted by `allowed_child_hrefs`."""
    if collections is None:
        raw_colls = await list_child_collections(store, parent)
    elif parent.canonical == "/":
        raw_colls = [c for c in collections if is_enumerable_root_collection(c)]
    else:
        raw_colls = [c for c in collections if is_direct_child_of(c, parent)]
    seen: set[str] = set()
    selected: list[CollectionPath] = []
    for coll in raw_colls:
        if coll.canonical in seen:
            continue
        seen.add(coll.canonical)
        if (
            allowed_child_hrefs is not None
            and f"{coll.canonical}/" not in allowed_child_hrefs
        ):
            continue
        selected.append(coll)
    return selected
