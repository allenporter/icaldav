"""RFC 7616 HTTP Digest authentication provider for `WebDavClient`.

RFC References:
    - RFC 7616: HTTP Digest Access Authentication (SHA-256 and MD5, qop="auth").
    - RFC 4918 Section 20.1: Authentication of Clients.
    - RFC 9110 Section 5.6.4: Quoted-string escaping.
"""

from __future__ import annotations

import asyncio
import secrets
from collections.abc import AsyncIterable, Mapping, Sequence
from contextlib import AsyncExitStack
from dataclasses import dataclass

import aiohttp
from yarl import URL

from icaldav.webdav.auth import (
    AuthChallenge,
    DigestAlgorithm,
    escape_quoted_string,
    hash_digest_hex,
    parse_www_authenticate,
)
from icaldav.webdav.client.redirects import (
    BuildRequestKwargs,
    send_with_safe_redirects,
    url_origin,
)
from icaldav.webdav.protocol import HttpHeader, HttpMethod

_MAX_NC = 0xFFFFFFFF
_MAX_DIGEST_RETRIES = 4
_ALGORITHM_PRIORITY: tuple[DigestAlgorithm, ...] = (
    DigestAlgorithm.SHA256,
    DigestAlgorithm.MD5,
)


def _has_ctl(value: str) -> bool:
    """Return True if `value` contains HTTP control characters (CTL)."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _request_target(url: str | URL) -> str:
    """Return origin-form `raw_path_qs` matching what aiohttp transmits on the wire."""
    parsed = url if isinstance(url, URL) else URL(url)
    return parsed.raw_path_qs


def _replace_auth_header(
    headers: Mapping[str, str], auth_header: str
) -> dict[str, str]:
    """Return a copy of `headers` with any prior `Authorization` replaced."""
    updated = {k: v for k, v in headers.items() if k.lower() != "authorization"}
    updated[HttpHeader.AUTHORIZATION] = auth_header
    return updated


def _parse_supported_algorithm(params: dict[str, str]) -> DigestAlgorithm | None:
    """Resolve challenge algorithm (omitted defaults to MD5 per RFC 7616 §3.3)."""
    raw = params.get("algorithm")
    if raw is None:
        return DigestAlgorithm.MD5
    token = raw.lower()
    for alg in _ALGORITHM_PRIORITY:
        if alg.value.lower() == token:
            return alg
    return None


def _supports_qop_auth(params: dict[str, str]) -> bool:
    """Return True iff challenge explicitly advertises `qop` containing `auth`."""
    raw_qop = params.get("qop")
    if raw_qop is None:
        return False
    tokens = {tok.strip().lower() for tok in raw_qop.split(",") if tok.strip()}
    return "auth" in tokens


def _validate_challenge(
    challenge: AuthChallenge,
) -> tuple[DigestAlgorithm, str, str, str | None] | None:
    """Validate a parsed Digest challenge and return `(algorithm, realm, nonce, opaque)`."""
    if challenge.scheme.lower() != "digest":
        return None
    params = challenge.params
    alg = _parse_supported_algorithm(params)
    if alg is None:
        return None
    charset = params.get("charset")
    if charset is not None and charset.lower() != "utf-8":
        return None
    if not _supports_qop_auth(params):
        return None
    realm = params.get("realm")
    nonce = params.get("nonce")
    opaque = params.get("opaque")
    if realm is None or _has_ctl(realm):
        return None
    if not nonce or _has_ctl(nonce):
        return None
    if opaque is not None and _has_ctl(opaque):
        return None
    return alg, realm, nonce, opaque


def _select_best_challenge(
    parsed: Sequence[AuthChallenge],
) -> tuple[DigestAlgorithm, str, str, str | None] | None:
    """Choose the strongest valid `Digest` challenge (`SHA-256` before `MD5`)."""
    candidates = [
        validated
        for challenge in parsed
        if (validated := _validate_challenge(challenge)) is not None
    ]
    for preferred in _ALGORITHM_PRIORITY:
        for candidate in candidates:
            if candidate[0] is preferred:
                return candidate
    return None


def _is_stale_challenge(parsed: Sequence[AuthChallenge]) -> bool:
    """Return True if any Digest challenge in `parsed` signals `stale=true`."""
    return any(
        challenge.scheme.lower() == "digest"
        and challenge.params.get("stale", "").lower() == "true"
        for challenge in parsed
    )


@dataclass
class _CachedChallenge:
    algorithm: DigestAlgorithm
    realm: str
    nonce: str
    opaque: str | None
    nc: int = 0


class DigestAuth:
    """HTTP Digest authentication provider supporting RFC 7616 `SHA-256` and `MD5` (`qop=auth`).

    Caches server challenges per origin (`scheme`, `host`, `port`) and handles
    challenge-response retries and `stale=true` nonce rotation transparently
    through `WebDavTransport`.
    """

    def __init__(self, username: str, password: str = "") -> None:
        """Initialize Digest credentials, rejecting empty usernames, `:`, or control chars."""
        if (
            not username
            or not username.strip()
            or ":" in username
            or _has_ctl(username)
        ):
            raise ValueError(
                "Digest username must be non-empty and must not contain ':' or control characters"
            )
        self._username = username
        self._password = password
        self._lock = asyncio.Lock()
        self._challenges: dict[tuple[str, str, int], _CachedChallenge] = {}

    def __repr__(self) -> str:
        return f"DigestAuth(username={self._username!r})"

    async def get_auth_header(
        self, session: aiohttp.ClientSession | None = None
    ) -> str | None:
        """Return `None`; `WebDavTransport` negotiates Digest headers per target URL."""
        return None

    def _format_header(
        self, state: _CachedChallenge, nc: int, method: str, url: str | URL
    ) -> str:
        uri = _request_target(url)
        nc_hex = f"{nc:08x}"
        cnonce = secrets.token_hex(16)
        ha1 = hash_digest_hex(
            state.algorithm, f"{self._username}:{state.realm}:{self._password}"
        )
        ha2 = hash_digest_hex(state.algorithm, f"{method.upper()}:{uri}")
        response = hash_digest_hex(
            state.algorithm, f"{ha1}:{state.nonce}:{nc_hex}:{cnonce}:auth:{ha2}"
        )
        parts = [
            f'Digest username="{escape_quoted_string(self._username)}"',
            f'realm="{escape_quoted_string(state.realm)}"',
            f'nonce="{escape_quoted_string(state.nonce)}"',
            f'uri="{escape_quoted_string(uri)}"',
            f"algorithm={state.algorithm.value}",
            "qop=auth",
            f"nc={nc_hex}",
            f'cnonce="{cnonce}"',
            f'response="{response}"',
        ]
        if state.opaque is not None:
            parts.append(f'opaque="{escape_quoted_string(state.opaque)}"')
        return ", ".join(parts)

    def _issue_header(
        self,
        origin: tuple[str, str, int],
        state: _CachedChallenge,
        method: str,
        url: str | URL,
    ) -> tuple[str, str] | None:
        if state.nc >= _MAX_NC:
            del self._challenges[origin]
            return None
        state.nc += 1
        return self._format_header(state, state.nc, method, url), state.nonce

    async def build_header(self, method: str, url: str | URL) -> tuple[str, str] | None:
        """Return `(Authorization, nonce)` using the cached origin challenge, or None."""
        origin = url_origin(url)
        if origin is None:
            return None
        async with self._lock:
            state = self._challenges.get(origin)
            if state is None:
                return None
            return self._issue_header(origin, state, method, url)

    async def handle_challenge(
        self,
        method: str,
        url: str | URL,
        challenges: Sequence[str],
        *,
        sent_nonce: str | None,
        sent_digest_header: bool,
    ) -> tuple[str, str] | None:
        """Process `WWW-Authenticate` headers from a 401 and return `(Authorization, nonce)` to retry."""
        origin = url_origin(url)
        if origin is None:
            return None
        parsed = parse_www_authenticate(challenges)
        if sent_digest_header and not _is_stale_challenge(parsed):
            return None
        selected = _select_best_challenge(parsed)
        if selected is None:
            return None
        alg, realm, nonce, opaque = selected
        async with self._lock:
            existing = self._challenges.get(origin)
            # Keep a fresher nonce if a concurrent request already rotated `sent_nonce`.
            if (
                sent_digest_header
                and existing is not None
                and existing.nonce != sent_nonce
            ):
                state = existing
            else:
                state = _CachedChallenge(
                    algorithm=alg, realm=realm, nonce=nonce, opaque=opaque
                )
                self._challenges[origin] = state
            return self._issue_header(origin, state, method, url)

    async def send_request(
        self,
        session: aiohttp.ClientSession,
        method: str,
        url: str | URL,
        *,
        headers: Mapping[str, str] | None,
        data: bytes | str | AsyncIterable[bytes] | None,
        allow_redirects: bool,
        replayable: bool,
        build_kwargs: BuildRequestKwargs,
    ) -> tuple[aiohttp.ClientResponse, AsyncExitStack]:
        """Send an HTTP request with preemptive Digest auth and bounded 401/stale retries."""
        initial_origin = url_origin(url)
        cur_method, cur_url, cur_data = method, url, data
        cur_headers = dict(headers) if headers else {}
        sent_nonce: str | None = None
        initial = await self.build_header(cur_method, cur_url)
        if initial is not None:
            auth_header, sent_nonce = initial
            cur_headers = _replace_auth_header(cur_headers, auth_header)

        retries = 0
        initial_retried_targets: set[tuple[str, str]] = set()
        stale_retried = False
        while True:
            resp, attempt_stack = await send_with_safe_redirects(
                session,
                cur_method,
                cur_url,
                headers=cur_headers,
                data=cur_data,
                allow_redirects=allow_redirects,
                build_kwargs=build_kwargs,
            )
            if not _should_retry_digest(
                resp,
                replayable=replayable,
                initial_origin=initial_origin,
                retries=retries,
                stale_retried=stale_retried,
                initial_retried_targets=initial_retried_targets,
            ):
                return resp, attempt_stack.pop_all()

            hop_auth = resp.request_info.headers.get(HttpHeader.AUTHORIZATION, "")
            sent_digest_on_hop = hop_auth.lstrip().lower().startswith("digest ")
            retry_method = resp.request_info.method
            retry_url = resp.url
            retry_auth = await self.handle_challenge(
                retry_method,
                retry_url,
                resp.headers.getall(HttpHeader.WWW_AUTHENTICATE, []),
                sent_nonce=sent_nonce,
                sent_digest_header=sent_digest_on_hop,
            )
            if retry_auth is None:
                return resp, attempt_stack.pop_all()

            await attempt_stack.aclose()
            retries += 1
            if sent_digest_on_hop:
                stale_retried = True
            else:
                initial_retried_targets.add(
                    (retry_method.upper(), _request_target(retry_url))
                )
            if (
                retry_method.upper() == HttpMethod.GET
                and cur_method.upper() != HttpMethod.GET
            ):
                cur_headers = {
                    k: v
                    for k, v in cur_headers.items()
                    if k.lower() not in ("content-length", "content-type")
                }
                cur_data = None
            cur_method, cur_url = retry_method, retry_url
            auth_header, sent_nonce = retry_auth
            cur_headers = _replace_auth_header(cur_headers, auth_header)


def _should_retry_digest(
    resp: aiohttp.ClientResponse,
    *,
    replayable: bool,
    initial_origin: tuple[str, str, int] | None,
    retries: int,
    stale_retried: bool,
    initial_retried_targets: set[tuple[str, str]],
) -> bool:
    if (
        resp.status != 401
        or not replayable
        or retries >= _MAX_DIGEST_RETRIES
        or initial_origin is None
        or url_origin(resp.url) != initial_origin
    ):
        return False
    hop_auth = resp.request_info.headers.get(HttpHeader.AUTHORIZATION, "")
    if hop_auth.lstrip().lower().startswith("digest "):
        return not stale_retried
    target_key = (resp.request_info.method.upper(), _request_target(resp.url))
    return target_key not in initial_retried_targets
