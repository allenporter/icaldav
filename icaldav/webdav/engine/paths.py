"""Zero-framework mount-prefix (`base_path`) normalization and href helpers."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import NamedTuple
from urllib.parse import SplitResult, quote, unquote, urlsplit

from icaldav.webdav.protocol import decode_wire_path_segments, is_valid_path_segment
from icaldav.webdav.store.types import CollectionPath

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}


def normalized_origin(
    scheme: str, host: str | None, port: int | None
) -> tuple[str, str, int] | None:
    """Return normalized `(scheme, host, port)` applying default HTTP/HTTPS ports."""
    norm_scheme = scheme.lower()
    norm_host = (host or "").lower()
    eff_port = port if port is not None else _DEFAULT_PORTS.get(norm_scheme)
    if not norm_scheme or not norm_host or eff_port is None:
        return None
    return norm_scheme, norm_host, eff_port


def format_origin(scheme: str, host: str, port: int | None) -> str:
    """Format `scheme://host[:port]`, bracketing IPv6 and omitting default HTTP/HTTPS ports."""
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = _DEFAULT_PORTS.get(scheme.lower())
    if port is None or port == default_port:
        return f"{scheme}://{formatted_host}"
    return f"{scheme}://{formatted_host}:{port}"


def parse_safe_href(raw: str) -> SplitResult | None:
    """Parse `raw` via `urlsplit`, rejecting unsafe characters, query/fragment, userinfo, and bad ports."""
    if (
        not raw
        or "?" in raw
        or "#" in raw
        or "\\" in raw
        or any(ord(c) < 0x21 or ord(c) >= 0x7F for c in raw)
    ):
        return None
    try:
        parsed = urlsplit(raw)
        _ = parsed.port
    except ValueError:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    return parsed


def collection_href(path: CollectionPath) -> str:
    """Return canonical collection href with trailing slash (e.g. `'/docs/'` or `'/'`)."""
    return "/" if path.canonical == "/" else f"{path.canonical}/"


def segments_path(segments: Sequence[str], *, trailing_slash: bool = False) -> str:
    """Format decoded path segments into a canonical path (`'/'` when empty)."""
    if not segments:
        return "/"
    joined = f"/{'/'.join(segments)}"
    return f"{joined}/" if trailing_slash else joined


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
    return segments_path(
        segments,
        trailing_slash=bool(segments)
        and (segments[0] == "principals" or len(segments) == 1),
    )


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


def resolve_local_wire_segments(
    raw_path: str,
    base_path: str = "",
    *,
    allow_empty: bool = False,
) -> list[str] | None:
    """Single-decode `raw_path`, reject dot-segments, and strip `base_path`, or return `None`."""
    decoded = decode_wire_path_segments(raw_path, allow_empty=allow_empty)
    if decoded is None:
        return None
    return strip_base_path_segments(decoded, base_path)


def canonicalize_local_path(raw_path: str, *, base_path: str = "") -> str | None:
    """Reject dot-segments, invalid UTF-8 escapes, and encoded slashes, decoding once."""
    stripped = resolve_local_wire_segments(raw_path, base_path, allow_empty=True)
    return _format_local_segments(stripped) if stripped is not None else None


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


class HrefTarget(NamedTuple):
    """Canonicalized origin and path extracted from an href or URL."""

    scheme: str | None
    host: str | None
    port: int | None
    path: str

    @property
    def has_origin(self) -> bool:
        """Return True when this target includes a scheme or host."""
        return self.scheme is not None or self.host is not None


# RFC 3986 §2.3 unreserved characters plus `@` (for email-in-path CalDAV servers
# like Confluence/Stalwart that encode `@` as `%40` while aiohttp/yarl emit literal `@`).
# Reserved delimiters (`!$&'()*+,;=:`, `/`, `?`, `#`, `%`) stay distinct when encoded.
_PATH_DECODE_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~@"
)
_PCT_OR_BARE_RE = re.compile(r"%(?:([0-9a-fA-F]{2})|)")


def _normalize_pct(match: re.Match[str]) -> str:
    hex_digits = match.group(1)
    if hex_digits is None:
        return "%25"
    ch = chr(int(hex_digits, 16))
    return ch if ch in _PATH_DECODE_CHARS else f"%{hex_digits.upper()}"


def canonicalize_raw_path(path: str) -> str:
    """Canonicalize a raw URI path for comparison without altering delimiter semantics.

    Decodes percent-encoded RFC 3986 unreserved characters and `@`, uppercases
    remaining `%XX` hex digits, escapes bare `%` to `%25`, ensures a leading `/`,
    and strips trailing slashes (preserving root `/`).
    """
    quoted = quote(path, safe="/:@!$&'()*+,;=-._~%")
    normalized = _PCT_OR_BARE_RE.sub(_normalize_pct, quoted)
    if not normalized.startswith("/"):
        normalized = f"/{normalized}"
    return normalized.rstrip("/") or "/"


def parse_href_target(raw: str) -> HrefTarget | None:
    """Parse an href or URL into a canonical `HrefTarget`, or None if empty/invalid."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return None
    if parsed.netloc and not parsed.hostname:
        return None
    has_origin = bool(parsed.scheme or parsed.netloc)
    scheme: str | None = None
    host: str | None = None
    norm_port: int | None = None
    if has_origin:
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        norm = normalized_origin(scheme, host, port) if host else None
        if norm is not None:
            scheme, host, norm_port = norm
        else:
            norm_port = port
    return HrefTarget(
        scheme=scheme,
        host=host,
        port=norm_port,
        path=canonicalize_raw_path(parsed.path),
    )


def _origin_matches(href: HrefTarget, expected: HrefTarget) -> bool:
    if href.has_origin and expected.has_origin:
        return (href.scheme, href.host, href.port) == (
            expected.scheme,
            expected.host,
            expected.port,
        )
    # Reject scheme-relative authority hrefs like `//work/` against a path-only target.
    return not (href.has_origin and href.scheme == "")


def matches_target_hrefs(
    hrefs: Sequence[str], expected_target: HrefTarget | None
) -> bool:
    """Return True if any non-empty href matches `expected_target` path and compatible origin."""
    parsed = [t for h in hrefs if (t := parse_href_target(h)) is not None]
    if not parsed:
        return False
    if expected_target is None:
        return True
    return any(
        t.path == expected_target.path and _origin_matches(t, expected_target)
        for t in parsed
    )


def _is_valid_tombstone_path(cleaned: str) -> bool:
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c in "\\?#" for c in cleaned):
        return False
    try:
        raw_path = urlsplit(cleaned).path
    except ValueError:
        return False
    if not raw_path.startswith("/"):
        return False
    trimmed = raw_path.rstrip("/")
    if not trimmed:
        return True
    return all(
        (seg := unquote(s)) not in ("", ".", "..")
        and "/" not in seg
        and "\\" not in seg
        for s in trimmed.split("/")[1:]
    )


def is_deleted_href_allowed(href: str, expected_target: HrefTarget | None) -> bool:
    """Return True if a direct 404 tombstone `href` is safe and scoped to `expected_target`."""
    cleaned = href.strip()
    if not _is_valid_tombstone_path(cleaned):
        return False
    target = parse_href_target(cleaned)
    if target is None or target.scheme == "":
        return False
    if expected_target is None:
        return True
    if not expected_target.has_origin and target.has_origin:
        return False
    if not _origin_matches(target, expected_target):
        return False
    prefix = "/" if expected_target.path == "/" else f"{expected_target.path}/"
    return target.path.startswith(prefix) and target.path != expected_target.path
