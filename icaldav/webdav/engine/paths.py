"""Zero-framework mount-prefix (`base_path`) normalization and href helpers."""

from __future__ import annotations

from collections.abc import Sequence

from icaldav.webdav.protocol import is_valid_path_segment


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
