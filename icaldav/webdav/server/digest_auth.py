"""RFC 7616 HTTP Digest access authentication provider for `WebDavRouter`.

RFC References:
    - RFC 7616: HTTP Digest Access Authentication (SHA-256 and MD5, qop="auth").
    - RFC 4918 Section 20.1: Authentication of Clients.
    - RFC 9110 Section 5.6.4 & Section 11.2: Quoted-strings and auth-param syntax.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
import time
import unicodedata
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable
from urllib.parse import unquote_to_bytes

from icaldav.webdav.auth import (
    DigestAlgorithm,
    escape_quoted_string,
    hash_digest_hex,
    read_auth_param_value,
    skip_ows,
    validate_realm,
)

_TCHAR_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_NC_RE = re.compile(r"^[0-9a-f]{8}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_REQUIRED_PARAMS = frozenset(
    {"realm", "nonce", "uri", "response", "opaque", "qop", "nc", "cnonce"}
)
_QUOTED_PARAMS = frozenset({"realm", "nonce", "uri", "response", "cnonce", "opaque"})
_PCT_SEQ_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_FUTURE_SKEW_SECONDS = 5.0
_MAX_NONCE_PARTS = 4

type DigestHa1Lookup = Callable[[str, str, DigestAlgorithm], Awaitable[str | None]]
type DigestUserhashResolver = Callable[
    [str, str, DigestAlgorithm], Awaitable[tuple[str, str] | None]
]


@runtime_checkable
class DigestUserhashLookup(Protocol):
    """Optional protocol for resolving RFC 7616 §3.4.4 hashed usernames."""

    async def lookup_userhash(
        self, userhash: str, realm: str, algorithm: DigestAlgorithm
    ) -> tuple[str, str] | None:
        """Return `(canonical_username, ha1_hex)` for `H(username:realm)`, or None."""


_ALGORITHM_DIGEST_HEX_LEN: dict[DigestAlgorithm, int] = {
    DigestAlgorithm.SHA256: 64,
    DigestAlgorithm.MD5: 32,
}
_DUMMY_HA1: dict[DigestAlgorithm, str] = {
    alg: "0" * length for alg, length in _ALGORITHM_DIGEST_HEX_LEN.items()
}


def _validate_algorithms(
    algorithms: Sequence[DigestAlgorithm],
) -> tuple[DigestAlgorithm, ...]:
    """Validate a non-empty deduplicated tuple of supported Digest algorithms."""
    if not algorithms:
        raise ValueError("algorithms must contain at least one DigestAlgorithm")
    seen: list[DigestAlgorithm] = []
    for raw in algorithms:
        alg = DigestAlgorithm(raw)
        if alg not in seen:
            seen.append(alg)
    return tuple(seen)


def _compute_digest_response(
    algorithm: DigestAlgorithm,
    ha1: str,
    nonce: str,
    nc: str,
    cnonce: str,
    method: str,
    uri: str,
) -> str:
    """Compute RFC 7616 §3.4.1–§3.4.3 `qop=auth` digest response hex string."""
    ha2 = hash_digest_hex(algorithm, f"{method}:{uri}")
    return hash_digest_hex(algorithm, f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")


def _compute_digest_rspauth(
    algorithm: DigestAlgorithm,
    ha1: str,
    nonce: str,
    nc: str,
    cnonce: str,
    uri: str,
) -> str:
    """Compute RFC 7616 §3.5 `qop=auth` `rspauth` hex digest (empty method in A2)."""
    ha2 = hash_digest_hex(algorithm, f":{uri}")
    return hash_digest_hex(algorithm, f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")


def _decode_username_star(raw: str) -> str | None:
    """Decode RFC 5987 `UTF-8'<lang>'<pct-encoded>` username* to NFC UTF-8, or None."""
    parts = raw.split("'")
    if len(parts) != 3:
        return None
    charset, _lang, encoded = parts
    if charset.lower() != "utf-8" or not encoded or _PCT_SEQ_RE.search(encoded):
        return None
    try:
        decoded = unquote_to_bytes(encoded).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if (
        not decoded
        or ":" in decoded
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded)
    ):
        return None
    return unicodedata.normalize("NFC", decoded)


def _is_valid_ha1(value: str | None, algorithm: DigestAlgorithm) -> bool:
    """Return True if `value` is an ASCII hex HA1 of exact length for `algorithm`."""
    if value is None or not value.isascii():
        return False
    return (
        len(value) == _ALGORITHM_DIGEST_HEX_LEN[algorithm]
        and _HEX_RE.fullmatch(value) is not None
    )


def _validate_positive_finite(name: str, value: float) -> None:
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")


def _validate_positive_int(name: str, value: int) -> None:
    if value < 1:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")


def _parse_single_param(
    credentials: str, pos: int
) -> tuple[str, str, bool, int] | None:
    """Parse one `name = value` auth-param starting at `pos`."""
    n = len(credentials)
    name_match = _TCHAR_RE.match(credentials, pos)
    if name_match is None:
        return None
    pos = skip_ows(credentials, name_match.end())
    if pos >= n or credentials[pos] != "=":
        return None
    value_result = read_auth_param_value(
        credentials, skip_ows(credentials, pos + 1), allow_utf8=True
    )
    if value_result is None:
        return None
    value, quoted, next_pos = value_result
    return name_match.group(0).lower(), value, quoted, next_pos


def _parse_digest_params(credentials: str) -> dict[str, tuple[str, bool]] | None:
    """Strictly parse `Authorization: Digest` auth-params into `{name: (value, quoted)}`."""
    params: dict[str, tuple[str, bool]] = {}
    pos = skip_ows(credentials, 0)
    n = len(credentials)
    if pos >= n:
        return None
    while pos < n:
        parsed = _parse_single_param(credentials, pos)
        if parsed is None:
            return None
        name, value, quoted, pos = parsed
        if name in params:
            return None
        params[name] = (value, quoted)
        pos = skip_ows(credentials, pos)
        if pos >= n:
            break
        if credentials[pos] != ",":
            return None
        pos = skip_ows(credentials, pos + 1)
        if pos >= n:
            return None
    return params


def _parse_nc(raw: tuple[str, bool]) -> tuple[str, int] | None:
    nc_val, nc_quoted = raw
    if nc_quoted or _NC_RE.fullmatch(nc_val) is None:
        return None
    nc_int = int(nc_val, 16)
    return (nc_val, nc_int) if nc_int > 0 else None


def _is_valid_response_hex(response: str, algorithm: DigestAlgorithm) -> bool:
    return (
        response.isascii()
        and len(response) == _ALGORITHM_DIGEST_HEX_LEN[algorithm]
        and _HEX_RE.fullmatch(response) is not None
    )


@dataclass(frozen=True)
class DigestAuthResult:
    """Outcome of verifying an `Authorization: Digest` header."""

    user_id: str | None
    stale: bool = False
    algorithm: DigestAlgorithm | None = None
    bad_request: bool = False
    authentication_info: str | None = None


@dataclass(frozen=True)
class _ParsedDigest:
    username: str
    realm: str
    nonce: str
    uri: str
    response: str
    opaque: str
    nc: str
    nc_int: int
    cnonce: str
    algorithm: DigestAlgorithm
    userhash: bool = False


@dataclass
class _NonceState:
    issued_at: float
    seq: int
    seen_ncs: set[int] = field(default_factory=set)


class _DictDigestVerifier:
    """In-memory HA1 + RFC 7616 §3.4.4 userhash lookup without keeping plaintext passwords."""

    def __init__(
        self,
        realm: str,
        ha1_snapshot: dict[tuple[str, DigestAlgorithm], str],
        userhash_snapshot: dict[tuple[str, DigestAlgorithm], tuple[str, str]],
    ) -> None:
        self._realm = realm
        self._ha1_snapshot = ha1_snapshot
        self._userhash_snapshot = userhash_snapshot

    async def __call__(
        self, username: str, req_realm: str, algorithm: DigestAlgorithm
    ) -> str | None:
        if req_realm != self._realm:
            return None
        return self._ha1_snapshot.get(
            (unicodedata.normalize("NFC", username), algorithm)
        )

    async def lookup_userhash(
        self, userhash: str, req_realm: str, algorithm: DigestAlgorithm
    ) -> tuple[str, str] | None:
        if req_realm != self._realm:
            return None
        return self._userhash_snapshot.get((userhash.lower(), algorithm))


def dict_digest_verifier(
    users: Mapping[str, str],
    *,
    realm: str,
    algorithms: Sequence[DigestAlgorithm] = (
        DigestAlgorithm.SHA256,
        DigestAlgorithm.MD5,
    ),
) -> DigestHa1Lookup:
    """Build a Digest HA1 + userhash lookup from `{username: password}` without keeping plaintext."""
    validate_realm(realm)
    enabled = _validate_algorithms(algorithms)
    ha1_snapshot: dict[tuple[str, DigestAlgorithm], str] = {}
    userhash_snapshot: dict[tuple[str, DigestAlgorithm], tuple[str, str]] = {}
    for raw_user, raw_password in users.items():
        user = unicodedata.normalize("NFC", raw_user)
        password = unicodedata.normalize("NFC", raw_password)
        if (
            not user
            or not user.strip()
            or ":" in user
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in user)
        ):
            raise ValueError(
                "Digest usernames must be non-empty and must not contain ':' or control characters"
            )
        if (user, enabled[0]) in ha1_snapshot:
            raise ValueError(
                f"Duplicate Digest username after NFC normalization: {user!r}"
            )
        for alg in enabled:
            ha1 = hash_digest_hex(alg, f"{user}:{realm}:{password}")
            ha1_snapshot[(user, alg)] = ha1
            userhash = hash_digest_hex(alg, f"{user}:{realm}")
            userhash_snapshot[(userhash, alg)] = (user, ha1)

    return _DictDigestVerifier(realm, ha1_snapshot, userhash_snapshot)


class DigestAuthProvider:
    """Stateful RFC 7616 HTTP Digest authenticator with HMAC nonces and `nc` replay tracking."""

    def __init__(
        self,
        ha1_lookup: DigestHa1Lookup,
        *,
        realm: str,
        algorithms: Sequence[DigestAlgorithm] = (
            DigestAlgorithm.SHA256,
            DigestAlgorithm.MD5,
        ),
        nonce_ttl_seconds: float = 300.0,
        max_tracked_nonces: int = 10_000,
        max_nc_per_nonce: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
        userhash_lookup: DigestUserhashResolver | None = None,
    ) -> None:
        """Initialize a Digest provider bound to `realm` and supported `algorithms`."""
        validate_realm(realm)
        self.realm = realm
        self.algorithms = _validate_algorithms(algorithms)
        _validate_positive_finite("nonce_ttl_seconds", nonce_ttl_seconds)
        _validate_positive_int("max_tracked_nonces", max_tracked_nonces)
        _validate_positive_int("max_nc_per_nonce", max_nc_per_nonce)
        self._ha1_lookup = ha1_lookup
        if userhash_lookup is not None:
            self._userhash_lookup: DigestUserhashResolver | None = userhash_lookup
        elif isinstance(ha1_lookup, DigestUserhashLookup):
            self._userhash_lookup = ha1_lookup.lookup_userhash
        else:
            self._userhash_lookup = None
        self._nonce_ttl_seconds = float(nonce_ttl_seconds)
        self._max_tracked_nonces = max_tracked_nonces
        self._max_nc_per_nonce = max_nc_per_nonce
        self._clock = clock
        self._secret = secrets.token_bytes(32)
        self._opaque = secrets.token_hex(16)
        self._opaque_bytes = self._opaque.encode("ascii")
        self._next_seq = 0
        self._min_evicted_seq = 0
        self._nonces: OrderedDict[str, _NonceState] = OrderedDict()

    def _sign_nonce(self, payload: str, algorithm: DigestAlgorithm) -> str:
        msg = f"{payload}.{algorithm.value}".encode("ascii")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def _mint_nonce(self, algorithm: DigestAlgorithm) -> str:
        self._next_seq += 1
        ts_us = int(self._clock() * 1_000_000)
        payload = f"{ts_us:x}.{self._next_seq:x}.{secrets.token_hex(16)}"
        return f"{payload}.{self._sign_nonce(payload, algorithm)}"

    def _parse_nonce_meta(self, ts_hex: str, seq_hex: str) -> tuple[float, int] | None:
        try:
            issued_at = int(ts_hex, 16) / 1_000_000.0
            seq = int(seq_hex, 16)
        except (ValueError, OverflowError):
            return None
        if seq <= 0 or not math.isfinite(issued_at):
            return None
        return issued_at, seq

    def _verify_nonce(
        self, nonce: str, algorithm: DigestAlgorithm, now: float
    ) -> tuple[float, int, bool] | None:
        """Verify HMAC signature and return `(issued_at, seq, expired)`, or None if invalid."""
        if not nonce.isascii():
            return None
        parts = nonce.split(".")
        if len(parts) != _MAX_NONCE_PARTS or not all(parts):
            return None
        ts_hex, seq_hex, rand_hex, sig = parts
        if not _HEX_RE.fullmatch(rand_hex) or not _HEX_RE.fullmatch(sig):
            return None
        # Verify HMAC before parsing variable-length hex integers (prevents OverflowError DoS).
        expected_sig = self._sign_nonce(f"{ts_hex}.{seq_hex}.{rand_hex}", algorithm)
        if not hmac.compare_digest(expected_sig, sig.lower()):
            return None
        meta = self._parse_nonce_meta(ts_hex, seq_hex)
        if meta is None:
            return None
        issued_at, seq = meta
        age = now - issued_at
        if age < -_FUTURE_SKEW_SECONDS:
            return None
        return issued_at, seq, age > self._nonce_ttl_seconds

    def _resolve_algorithm(
        self, raw: tuple[str, bool] | None
    ) -> DigestAlgorithm | None:
        if raw is None:
            return (
                DigestAlgorithm.MD5 if DigestAlgorithm.MD5 in self.algorithms else None
            )
        token = raw[0].lower()
        for alg in self.algorithms:
            if alg.value.lower() == token:
                return alg
        return None

    def _parse_username(
        self, params: dict[str, tuple[str, bool]], *, userhash: bool
    ) -> str | None:
        has_user = "username" in params
        has_star = "username*" in params
        if has_user == has_star:
            return None
        if has_star:
            if userhash or params["username*"][1]:
                return None
            return _decode_username_star(params["username*"][0])
        val, quoted = params["username"]
        if not quoted:
            return None
        return val if userhash else unicodedata.normalize("NFC", val)

    def _parse_header(self, credentials: str) -> _ParsedDigest | None:
        params = _parse_digest_params(credentials)
        if params is None or not _REQUIRED_PARAMS.issubset(params):
            return None
        raw_userhash = params.get("userhash")
        if raw_userhash is not None and raw_userhash[0].lower() not in (
            "true",
            "false",
        ):
            return None
        userhash = raw_userhash is not None and raw_userhash[0].lower() == "true"
        username = self._parse_username(params, userhash=userhash)
        if username is None or any(not params[name][1] for name in _QUOTED_PARAMS):
            return None
        alg = self._resolve_algorithm(params.get("algorithm"))
        nc_parsed = _parse_nc(params["nc"])
        cnonce = params["cnonce"][0]
        response = params["response"][0]
        if (
            alg is None
            or params["qop"][0].lower() != "auth"
            or nc_parsed is None
            or not cnonce
            or not cnonce.isascii()
            or not _is_valid_response_hex(response, alg)
        ):
            return None
        return _ParsedDigest(
            username=username,
            realm=params["realm"][0],
            nonce=params["nonce"][0],
            uri=params["uri"][0],
            response=response.lower(),
            opaque=params["opaque"][0],
            nc=nc_parsed[0],
            nc_int=nc_parsed[1],
            cnonce=cnonce,
            algorithm=alg,
            userhash=userhash,
        )

    def _evict_nonces(self, now: float) -> None:
        expired_keys = [
            key
            for key, state in self._nonces.items()
            if now - state.issued_at > self._nonce_ttl_seconds
        ]
        for key in expired_keys:
            del self._nonces[key]
        while len(self._nonces) >= self._max_tracked_nonces:
            _, evicted = self._nonces.popitem(last=False)
            self._min_evicted_seq = max(self._min_evicted_seq, evicted.seq)

    def build_challenges(
        self,
        *,
        stale: bool = False,
        stale_algorithm: DigestAlgorithm | None = None,
    ) -> list[str]:
        """Build `WWW-Authenticate: Digest` header values in algorithm preference order."""
        escaped_realm = escape_quoted_string(self.realm)
        challenges: list[str] = []
        for alg in self.algorithms:
            nonce = self._mint_nonce(alg)
            parts = [
                f'Digest realm="{escaped_realm}"',
                f'nonce="{nonce}"',
                f'opaque="{self._opaque}"',
                f"algorithm={alg.value}",
                'qop="auth"',
                "charset=UTF-8",
            ]
            if self._userhash_lookup is not None:
                parts.append("userhash=true")
            if stale and (stale_algorithm is None or alg is stale_algorithm):
                parts.append("stale=true")
            challenges.append(", ".join(parts))
        return challenges

    def _validate_request_binding(
        self, parsed: _ParsedDigest
    ) -> tuple[float, int, bool] | None:
        if parsed.realm != self.realm:
            return None
        if not hmac.compare_digest(parsed.opaque.encode("utf-8"), self._opaque_bytes):
            return None
        return self._verify_nonce(parsed.nonce, parsed.algorithm, self._clock())

    def _record_nonce_use(
        self,
        parsed: _ParsedDigest,
        resolved_user: str,
        auth_info: str,
        issued_at: float,
        seq: int,
        expired: bool,
    ) -> DigestAuthResult:
        # Keep expiry, replay check, eviction, and recording atomic (no await).
        check_now = self._clock()
        if expired or check_now - issued_at > self._nonce_ttl_seconds:
            return DigestAuthResult(
                user_id=None, stale=True, algorithm=parsed.algorithm
            )

        state = self._nonces.get(parsed.nonce)
        if state is not None:
            if parsed.nc_int in state.seen_ncs:
                return DigestAuthResult(user_id=None)
            if len(state.seen_ncs) >= self._max_nc_per_nonce:
                return DigestAuthResult(
                    user_id=None, stale=True, algorithm=parsed.algorithm
                )
            state.seen_ncs.add(parsed.nc_int)
            return DigestAuthResult(
                user_id=resolved_user,
                algorithm=parsed.algorithm,
                authentication_info=auth_info,
            )

        # Only enforce eviction watermark on untracked nonces so tracked lower-seq nonces stay active.
        if seq <= self._min_evicted_seq:
            return DigestAuthResult(
                user_id=None, stale=True, algorithm=parsed.algorithm
            )

        self._evict_nonces(check_now)
        self._nonces[parsed.nonce] = _NonceState(
            issued_at=issued_at, seq=seq, seen_ncs={parsed.nc_int}
        )
        return DigestAuthResult(
            user_id=resolved_user,
            algorithm=parsed.algorithm,
            authentication_info=auth_info,
        )

    async def _lookup_credentials(
        self, parsed: _ParsedDigest
    ) -> tuple[str | None, str | None]:
        if parsed.userhash:
            if self._userhash_lookup is None:
                return None, None
            found = await self._userhash_lookup(
                parsed.username, self.realm, parsed.algorithm
            )
            return found if found is not None else (None, None)
        raw_ha1 = await self._ha1_lookup(parsed.username, self.realm, parsed.algorithm)
        return parsed.username, raw_ha1

    async def authenticate(
        self, method: str, request_target: str, credentials: str
    ) -> DigestAuthResult:
        """Verify an `Authorization: Digest` credential string for `(method, request_target)`."""
        parsed = self._parse_header(credentials)
        if parsed is None:
            return DigestAuthResult(user_id=None)
        if parsed.uri != request_target:
            return DigestAuthResult(user_id=None, bad_request=True)
        nonce_info = self._validate_request_binding(parsed)
        if nonce_info is None:
            return DigestAuthResult(user_id=None)

        resolved_user, raw_ha1 = await self._lookup_credentials(parsed)
        ha1_valid = _is_valid_ha1(raw_ha1, parsed.algorithm)
        effective_ha1 = (
            raw_ha1.lower()
            if ha1_valid and raw_ha1 is not None
            else _DUMMY_HA1[parsed.algorithm]
        )
        expected_response = _compute_digest_response(
            parsed.algorithm,
            effective_ha1,
            parsed.nonce,
            parsed.nc,
            parsed.cnonce,
            method,
            parsed.uri,
        )
        matched = hmac.compare_digest(expected_response, parsed.response)
        if not (
            ha1_valid
            and matched
            and resolved_user is not None
            and resolved_user.strip()
        ):
            # Never emit stale=true when credentials are invalid or unknown.
            return DigestAuthResult(user_id=None)
        rspauth = _compute_digest_rspauth(
            parsed.algorithm,
            effective_ha1,
            parsed.nonce,
            parsed.nc,
            parsed.cnonce,
            parsed.uri,
        )
        auth_info = (
            f'qop=auth, rspauth="{rspauth}", '
            f'cnonce="{escape_quoted_string(parsed.cnonce)}", nc={parsed.nc}'
        )
        issued_at, seq, expired = nonce_info
        return self._record_nonce_use(
            parsed, resolved_user, auth_info, issued_at, seq, expired
        )
