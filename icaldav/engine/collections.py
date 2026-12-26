"""Collection hierarchy classification and child/descendant listing helpers."""

from __future__ import annotations

from collections.abc import Collection, Sequence
from urllib.parse import SplitResult

from icaldav.store.types import CalendarStore
from icaldav.webdav.engine.acl import normalized_origin, parse_safe_href
from icaldav.webdav.engine.paths import strip_base_path_segments
from icaldav.webdav.protocol import decode_wire_path_segments, is_valid_path_segment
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


def is_same_origin_url(
    parsed: SplitResult, origin: tuple[str, str, int] | None
) -> bool:
    """Return True when `parsed` matches `origin` with default HTTP/HTTPS port normalization."""
    if origin is None or not parsed.netloc or not parsed.hostname:
        return False
    return normalized_origin(parsed.scheme, parsed.hostname, parsed.port) == origin


def _format_local_segments(segments: list[str]) -> str:
    if not segments:
        return "/"
    if segments[0] == "principals" or len(segments) == 1:
        return f"/{'/'.join(segments)}/"
    return f"/{'/'.join(segments)}"


def normalize_decoded_local_path(raw_path: str) -> str | None:
    """Validate and normalize an already-decoded local path without percent-decoding."""
    segments: list[str] = []
    for seg in raw_path.split("/"):
        if not seg:
            continue
        if not is_valid_path_segment(seg):
            return None
        segments.append(seg)
    return _format_local_segments(segments)


def canonicalize_local_path(raw_path: str, *, base_path: str = "") -> str | None:
    """Reject dot-segments, invalid UTF-8 escapes, and encoded slashes, decoding once."""
    segments = decode_wire_path_segments(raw_path, allow_empty=True)
    if segments is None:
        return None
    stripped = strip_base_path_segments(segments, base_path)
    if stripped is None:
        return None
    return _format_local_segments(stripped)


def resolve_same_origin_split(
    raw: str, origin: tuple[str, str, int] | None
) -> SplitResult | None:
    """Validate a path-absolute or same-origin absolute URI, returning its SplitResult."""
    parsed = parse_safe_href(raw)
    if parsed is None:
        return None
    if parsed.scheme:
        if not is_same_origin_url(parsed, origin):
            return None
    elif parsed.netloc or not parsed.path.startswith("/"):
        return None
    return parsed


def resolve_local_href(
    raw: str, origin: tuple[str, str, int] | None, *, base_path: str = ""
) -> str | None:
    """Resolve a path-absolute or same-origin URL to a canonical local path, or None."""
    parsed = resolve_same_origin_split(raw, origin)
    if parsed is None:
        return None
    return canonicalize_local_path(parsed.path, base_path=base_path)


def resolve_internal_href(raw: str, origin: tuple[str, str, int] | None) -> str | None:
    """Resolve an already-decoded local path or same-origin absolute URI without double-decoding."""
    if raw.startswith("/") and not raw.startswith("//"):
        return normalize_decoded_local_path(raw)
    return resolve_local_href(raw, origin)
