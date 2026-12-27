"""Zero-framework mount-prefix (`base_path`) normalization and href helpers."""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import SplitResult

from icaldav.webdav.engine.acl import normalized_origin, parse_safe_href
from icaldav.webdav.protocol import decode_wire_path_segments, is_valid_path_segment


def normalize_base_path(base_path: str) -> str:
    """Validate and normalize a decoded mount prefix (e.g. `'/dav/'` -> `'/dav'`, `'/'` -> `''`).

    Raises `ValueError` for relative paths, duplicate slashes, dot-segments,
    query/fragment/percent delimiters, backslashes, control characters, or
    leading/trailing whitespace.
    """
    if not base_path or base_path == "/":
        return ""
    if (
        base_path != base_path.strip()
        or not base_path.startswith("/")
        or "//" in base_path
        or "?" in base_path
        or "#" in base_path
        or "%" in base_path
    ):
        raise ValueError(
            f"base_path must be empty or a clean decoded path-absolute prefix, got {base_path!r}"
        )
    trimmed = base_path[:-1] if base_path.endswith("/") else base_path
    for seg in trimmed[1:].split("/"):
        if not is_valid_path_segment(seg) or seg != seg.strip():
            raise ValueError(f"Invalid segment {seg!r} in base_path {base_path!r}")
    return trimmed


def prefix_wire_href(href: str, base_path: str) -> str:
    """Prefix a local path-absolute `href` with `base_path`, leaving other URIs intact."""
    if not base_path or not (href.startswith("/") and not href.startswith("//")):
        return href
    return f"{base_path}{href}"


def strip_base_path_segments(
    segments: Sequence[str], base_path: str
) -> list[str] | None:
    """Strip normalized `base_path` segments from decoded `segments`, or return `None` on mismatch."""
    if not base_path:
        return list(segments)
    prefix = base_path[1:].split("/")
    if len(segments) < len(prefix) or list(segments[: len(prefix)]) != prefix:
        return None
    return list(segments[len(prefix) :])


def strip_base_path(path: str, base_path: str) -> str | None:
    """Strip normalized `base_path` from an already-decoded path without re-decoding."""
    if not base_path:
        return path
    if path == base_path:
        return "/"
    if path.startswith(f"{base_path}/"):
        return path[len(base_path) :]
    return None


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
