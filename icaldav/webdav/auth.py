"""Zero-dependency shared HTTP Digest/auth wire tokens and RFC 9110 challenge parsing.

Holds shared RFC 7616 / RFC 9110 auth primitives imported by both
`icaldav.webdav.server` and `icaldav.webdav.client` (kept separate from
`icaldav.webdav.protocol` to stay within the 650-line module limit).

RFC References:
  - RFC 9110 Section 11.6.1: WWW-Authenticate Challenge Header Field.
  - RFC 9110 Section 11.2: Authentication Parameters and token68.
  - RFC 9110 Section 5.6.4: Quoted Strings.
  - RFC 7616: HTTP Digest Access Authentication.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

__all__ = [
    "AuthChallenge",
    "DigestAlgorithm",
    "escape_quoted_string",
    "hash_digest_hex",
    "parse_www_authenticate",
    "read_auth_param_value",
    "skip_ows",
    "validate_realm",
]

_TCHAR_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_TOKEN68_BODY_RE = re.compile(r"[0-9A-Za-z\-._~+/]+")


class DigestAlgorithm(StrEnum):
    """Supported HTTP Digest hash algorithms (RFC 7616 §3.3)."""

    SHA256 = "SHA-256"
    MD5 = "MD5"


def validate_realm(realm: str) -> None:
    """Reject control characters and non-ASCII in a WWW-Authenticate realm."""
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in realm):
        raise ValueError("realm must contain only printable ASCII characters")


def escape_quoted_string(value: str) -> str:
    """Escape backslashes and double quotes for an RFC 9110 §5.6.4 quoted-string."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def hash_digest_hex(algorithm: DigestAlgorithm, data: str) -> str:
    """Compute lowercase hex digest of UTF-8 `data` using `algorithm`."""
    encoded = data.encode("utf-8")
    if algorithm is DigestAlgorithm.SHA256:
        return hashlib.sha256(encoded).hexdigest()
    return hashlib.md5(encoded).hexdigest()


@dataclass(frozen=True)
class AuthChallenge:
    """Parsed HTTP authentication challenge (RFC 9110 §11.6.1).

    Attributes:
        scheme: Authentication scheme token as received on the wire.
        params: Lowercased authentication parameter names mapped to unquoted values.
        token: Optional `token68` credential string when the challenge uses token syntax.
    """

    scheme: str
    params: dict[str, str]
    token: str | None = None


def _is_qdtext_or_escaped(ch: str, *, allow_utf8: bool = False) -> bool:
    """Return True for a character allowed in RFC 9110 §5.6.4 qdtext/quoted-pair.

    Callers handle `"` and `\\` separately before invoking this check. When
    `allow_utf8=True`, decoded non-surrogate Unicode code points above U+00FF
    are also accepted (used for decoded `Authorization: Digest` headers).
    """
    code = ord(ch)
    if ch == "\t" or 0x20 <= code <= 0x7E:
        return True
    if allow_utf8:
        return code >= 0x80 and not (0xD800 <= code <= 0xDFFF)
    return 0x80 <= code <= 0xFF


def skip_ows(header: str, pos: int) -> int:
    """Advance past RFC 9110 optional whitespace (SP / HTAB)."""
    n = len(header)
    while pos < n and header[pos] in " \t":
        pos += 1
    return pos


def _skip_to_comma(header: str, pos: int) -> int:
    """Advance to the next unquoted comma, or end-of-string if inside an open quote."""
    n = len(header)
    in_quotes = False
    while pos < n:
        ch = header[pos]
        if in_quotes:
            if ch == "\\":
                pos += 2
                continue
            if ch == '"':
                in_quotes = False
        elif ch == '"':
            in_quotes = True
        elif ch == ",":
            return pos
        pos += 1
    return n


def _read_quoted_string(
    header: str, pos: int, *, allow_utf8: bool = False
) -> tuple[str, int] | None:
    """Read and unescape an RFC 9110 §5.6.4 quoted-string starting at pos."""
    n = len(header)
    pos += 1  # consume opening DQUOTE
    chars: list[str] = []
    while pos < n:
        ch = header[pos]
        if ch == '"':
            return ("".join(chars), pos + 1)
        if ch == "\\":
            if pos + 1 >= n or not _is_qdtext_or_escaped(
                header[pos + 1], allow_utf8=allow_utf8
            ):
                return None
            chars.append(header[pos + 1])
            pos += 2
            continue
        if not _is_qdtext_or_escaped(ch, allow_utf8=allow_utf8):
            return None
        chars.append(ch)
        pos += 1
    return None


def read_auth_param_value(
    header: str, pos: int, *, allow_utf8: bool = False
) -> tuple[str, bool, int] | None:
    """Read an RFC 9110 auth-param value (token or quoted-string) starting at `pos`.

    Returns `(value, quoted, next_pos)` or `None` when the syntax is invalid.
    """
    if pos >= len(header):
        return None
    if header[pos] == '"':
        parsed = _read_quoted_string(header, pos, allow_utf8=allow_utf8)
        if parsed is None:
            return None
        return (parsed[0], True, parsed[1])
    match = _TCHAR_RE.match(header, pos)
    if match is None:
        return None
    return (match.group(0), False, match.end())


def _try_read_token68(header: str, pos: int) -> tuple[str, int] | None:
    """Read an RFC 9110 §11.2 token68 value when it occupies the full challenge body."""
    match = _TOKEN68_BODY_RE.match(header, pos)
    if match is None:
        return None
    end = match.end()
    n = len(header)
    while end < n and header[end] == "=":
        end += 1
    after = skip_ows(header, end)
    if after == n or header[after] == ",":
        return (header[pos:end], after)
    return None


def _skip_empty_list_items(header: str, pos: int) -> int:
    """Consume zero or more comma separators and any following OWS (RFC 9110 §5.6.1.2)."""
    n = len(header)
    while pos < n and header[pos] == ",":
        pos = skip_ows(header, pos + 1)
    return pos


def _starts_auth_param(header: str, pos: int) -> bool:
    """Return True when pos begins `token BWS "="` (an auth-param, not a new scheme)."""
    match = _TCHAR_RE.match(header, pos)
    if match is None:
        return False
    eq_pos = skip_ows(header, match.end())
    return eq_pos < len(header) and header[eq_pos] == "="


def _read_auth_params(header: str, pos: int) -> tuple[dict[str, str], int] | None:
    """Parse one or more comma-separated auth-params until a new challenge or end."""
    params: dict[str, str] = {}
    n = len(header)
    while True:
        name_match = _TCHAR_RE.match(header, pos)
        if name_match is None:
            return None
        eq_pos = skip_ows(header, name_match.end())
        if eq_pos >= n or header[eq_pos] != "=":
            return None
        val_result = read_auth_param_value(header, skip_ows(header, eq_pos + 1))
        if val_result is None:
            return None
        val, _, pos = val_result
        # First-wins avoids parameter-overwrite smuggling on duplicate names.
        params.setdefault(name_match.group(0).lower(), val)
        pos = skip_ows(header, pos)
        if pos >= n:
            return (params, pos)
        if header[pos] != ",":
            return None
        pos = _skip_empty_list_items(header, pos)
        if pos >= n or not _starts_auth_param(header, pos):
            return (params, pos)


def _parse_single_challenge(header: str, pos: int) -> tuple[AuthChallenge | None, int]:
    """Parse one challenge starting at pos, returning `(challenge, next_pos)`."""
    n = len(header)
    scheme_match = _TCHAR_RE.match(header, pos)
    if scheme_match is None:
        return (None, _skip_to_comma(header, pos) + 1)
    scheme = scheme_match.group(0)
    pos = scheme_match.end()
    after_ows = skip_ows(header, pos)
    if after_ows == n or header[after_ows] == ",":
        return (AuthChallenge(scheme=scheme, params={}), after_ows + 1)
    if header[pos] != " ":
        return (None, _skip_to_comma(header, pos) + 1)
    while pos < n and header[pos] == " ":
        pos += 1
    token_result = _try_read_token68(header, pos)
    if token_result is not None:
        token, pos = token_result
        return (AuthChallenge(scheme=scheme, params={}, token=token), pos)
    params_result = _read_auth_params(header, pos)
    if params_result is None:
        return (None, _skip_to_comma(header, pos) + 1)
    params, pos = params_result
    return (AuthChallenge(scheme=scheme, params=params), pos)


def parse_www_authenticate(headers: Sequence[str]) -> list[AuthChallenge]:
    """Parse one or more `WWW-Authenticate` header values per RFC 9110 §11.6.1.

    Preserves challenge order and repeated schemes across combined and separate
    header lines. Parameter names are lowercased; duplicate parameter names keep
    their first value. Malformed challenge segments are skipped.
    """
    results: list[AuthChallenge] = []
    for header in headers:
        pos = 0
        n = len(header)
        while pos < n:
            while pos < n and header[pos] in " \t,":
                pos += 1
            if pos >= n:
                break
            challenge, pos = _parse_single_challenge(header, pos)
            if challenge is not None:
                results.append(challenge)
    return results
