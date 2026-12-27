"""Live RFC 4918 §20.1 / RFC 7616 HTTP Digest and Basic-over-TLS compliance (`I-AUTH-001`)."""

from __future__ import annotations

import base64
import hashlib

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.client.exceptions import parse_www_authenticate
from icaldav.webdav.server.auth import (
    DigestAlgorithm,
    DigestAuthProvider,
    dict_basic_verifier,
    dict_digest_verifier,
)

from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import BACKENDS

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)
_REALM = "CalDAV"
_PASSWORD = "secret"


def _make_store(backend: str) -> MemoryStore | SQLiteStore:
    if backend == "memory":
        return MemoryStore()
    return SQLiteStore(":memory:")


def _digest_header(
    *,
    challenge: str,
    username: str,
    password: str,
    method: str,
    uri: str,
    nc: str,
    cnonce: str,
    nonce_override: str | None = None,
) -> str:
    parsed = parse_www_authenticate([challenge])[0]
    alg = parsed.params.get("algorithm", "MD5")
    nonce = nonce_override if nonce_override is not None else parsed.params["nonce"]
    hash_fn = hashlib.sha256 if alg.upper() == "SHA-256" else hashlib.md5
    ha1 = hash_fn(
        f"{username}:{parsed.params['realm']}:{password}".encode()
    ).hexdigest()
    ha2 = hash_fn(f"{method}:{uri}".encode()).hexdigest()
    response = hash_fn(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}".encode()).hexdigest()
    return (
        f'Digest username="{username}", realm="{parsed.params["realm"]}", '
        f'nonce="{nonce}", uri="{uri}", algorithm={alg}, '
        f'qop=auth, nc={nc}, cnonce="{cnonce}", response="{response}", '
        f'opaque="{parsed.params["opaque"]}"'
    )


def _basic_header(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return f"Basic {token}"


def _build_digest_provider(clock_box: list[float]) -> DigestAuthProvider:
    return DigestAuthProvider(
        dict_digest_verifier({"alice": _PASSWORD}, realm=_REALM),
        realm=_REALM,
        nonce_ttl_seconds=60.0,
        clock=lambda: clock_box[0],
    )


@pytest.mark.spec_invariant("I-AUTH-001")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("method", "path", "expected_status"),
    [
        ("PROPFIND", "/", 207),
        ("OPTIONS", "/", 200),
        ("GET", "/missing.ics", 404),
        ("PUT", "/missing.ics", 405),
        ("DELETE", "/missing.ics", 404),
    ],
)
@pytest.mark.parametrize("algorithm", [DigestAlgorithm.SHA256, DigestAlgorithm.MD5])
async def test_digest_challenge_and_authenticated_matrix(
    backend: str,
    method: str,
    path: str,
    expected_status: int,
    algorithm: DigestAlgorithm,
) -> None:
    """Unauthenticated requests emit Digest 401 before 404/405 and valid creds proceed."""
    clock_box = [100.0]
    app = create_app(
        _make_store(backend),
        principal_store=InMemoryPrincipalStore(principals=[_ALICE]),
        auth=HttpAuthConfig(digest_provider=_build_digest_provider(clock_box)),
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(app)) as client:
        req_headers = {"Depth": "0"} if method == "PROPFIND" else {}
        chal_resp = await client.request(method, path, headers=req_headers)
        challenges = chal_resp.headers.getall("WWW-Authenticate", [])
        assert (
            evaluate_raw(
                "auth_digest_and_basic_tls",
                policy=PolicyConfig(),
                operation={"kind": "digest_challenge"},
                response={
                    "status": chal_resp.status,
                    "cache_control": chal_resp.headers.get("Cache-Control"),
                    "www_authenticate": challenges,
                },
            )
            == []
        )
        selected = next(
            raw
            for raw in challenges
            if parse_www_authenticate([raw])[0].params["algorithm"] == algorithm.value
        )
        auth_hdr = _digest_header(
            challenge=selected,
            username="alice",
            password=_PASSWORD,
            method=method,
            uri=path,
            nc="00000001",
            cnonce="deadbeef01",
        )
        ok_resp = await client.request(
            method, path, headers={**req_headers, "Authorization": auth_hdr}
        )
        assert (
            evaluate_raw(
                "auth_digest_and_basic_tls",
                policy=PolicyConfig(),
                operation={
                    "kind": "digest_authenticated",
                    "expected_status": expected_status,
                },
                response={"status": ok_resp.status},
            )
            == []
        )


@pytest.mark.spec_invariant("I-AUTH-001")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("algorithm", [DigestAlgorithm.SHA256, DigestAlgorithm.MD5])
async def test_digest_rejected_cases_and_stale(
    backend: str, algorithm: DigestAlgorithm
) -> None:
    """Wrong creds/user/URI/method, tampered nonce, and replay omit stale; expired valid creds set stale=true."""
    clock_box = [100.0]
    app = create_app(
        _make_store(backend),
        principal_store=InMemoryPrincipalStore(principals=[_ALICE]),
        auth=HttpAuthConfig(digest_provider=_build_digest_provider(clock_box)),
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(app)) as client:
        chal_resp = await client.request("PROPFIND", "/", headers={"Depth": "0"})
        chal = next(
            raw
            for raw in chal_resp.headers.getall("WWW-Authenticate", [])
            if parse_www_authenticate([raw])[0].params["algorithm"] == algorithm.value
        )
        reject_headers = [
            _digest_header(
                challenge=chal,
                username="alice",
                password="wrong",
                method="PROPFIND",
                uri="/",
                nc="00000001",
                cnonce="c1",
            ),
            _digest_header(
                challenge=chal,
                username="ghost",
                password=_PASSWORD,
                method="PROPFIND",
                uri="/",
                nc="00000001",
                cnonce="c2",
            ),
            _digest_header(
                challenge=chal,
                username="alice",
                password=_PASSWORD,
                method="PROPFIND",
                uri="/other/",
                nc="00000001",
                cnonce="c3",
            ),
            _digest_header(
                challenge=chal,
                username="alice",
                password=_PASSWORD,
                method="GET",
                uri="/",
                nc="00000001",
                cnonce="c4",
            ),
            _digest_header(
                challenge=chal,
                username="alice",
                password=_PASSWORD,
                method="PROPFIND",
                uri="/",
                nc="00000001",
                cnonce="c5",
                nonce_override="1.1.aa.bb",
            ),
        ]
        for hdr in reject_headers:
            resp = await client.request(
                "PROPFIND", "/", headers={"Depth": "0", "Authorization": hdr}
            )
            assert (
                evaluate_raw(
                    "auth_digest_and_basic_tls",
                    policy=PolicyConfig(),
                    operation={"kind": "digest_rejected", "expect_stale": False},
                    response={
                        "status": resp.status,
                        "cache_control": resp.headers.get("Cache-Control"),
                        "www_authenticate": resp.headers.getall("WWW-Authenticate", []),
                    },
                )
                == []
            )

        good_hdr = _digest_header(
            challenge=chal,
            username="alice",
            password=_PASSWORD,
            method="PROPFIND",
            uri="/",
            nc="00000001",
            cnonce="c6",
        )
        assert (
            await client.request(
                "PROPFIND", "/", headers={"Depth": "0", "Authorization": good_hdr}
            )
        ).status == 207
        replay_resp = await client.request(
            "PROPFIND", "/", headers={"Depth": "0", "Authorization": good_hdr}
        )
        assert (
            evaluate_raw(
                "auth_digest_and_basic_tls",
                policy=PolicyConfig(),
                operation={"kind": "digest_rejected", "expect_stale": False},
                response={
                    "status": replay_resp.status,
                    "cache_control": replay_resp.headers.get("Cache-Control"),
                    "www_authenticate": replay_resp.headers.getall(
                        "WWW-Authenticate", []
                    ),
                },
            )
            == []
        )

        clock_box[0] = 200.0
        stale_hdr = _digest_header(
            challenge=chal,
            username="alice",
            password=_PASSWORD,
            method="PROPFIND",
            uri="/",
            nc="00000002",
            cnonce="c7",
        )
        stale_resp = await client.request(
            "PROPFIND", "/", headers={"Depth": "0", "Authorization": stale_hdr}
        )
        assert (
            evaluate_raw(
                "auth_digest_and_basic_tls",
                policy=PolicyConfig(),
                operation={"kind": "digest_rejected", "expect_stale": True},
                response={
                    "status": stale_resp.status,
                    "cache_control": stale_resp.headers.get("Cache-Control"),
                    "www_authenticate": stale_resp.headers.getall(
                        "WWW-Authenticate", []
                    ),
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-AUTH-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_basic_only_over_insecure_http_blocked(backend: str) -> None:
    """Basic-only server with require_tls_for_basic=True blocks plaintext HTTP with 403 and no Basic challenge."""
    app = create_app(
        _make_store(backend),
        principal_store=InMemoryPrincipalStore(principals=[_ALICE]),
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": _PASSWORD}),
            require_tls_for_basic=True,
        ),
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(app)) as client:
        for hdrs in (
            {"Depth": "0"},
            {"Depth": "0", "Authorization": _basic_header("alice", _PASSWORD)},
        ):
            resp = await client.request("PROPFIND", "/", headers=hdrs)
            assert (
                evaluate_raw(
                    "auth_digest_and_basic_tls",
                    policy=PolicyConfig(),
                    operation={"kind": "basic_insecure_blocked"},
                    response={
                        "status": resp.status,
                        "cache_control": resp.headers.get("Cache-Control"),
                        "www_authenticate": resp.headers.getall("WWW-Authenticate", []),
                    },
                )
                == []
            )


@pytest.mark.spec_invariant("I-AUTH-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_basic_plus_digest_over_insecure_http_omits_basic_and_allows_digest(
    backend: str,
) -> None:
    """Dual Basic+Digest over HTTP omits Basic challenges, rejects Basic, allows Digest, and enforces CUP 401."""
    clock_box = [100.0]
    app = create_app(
        _make_store(backend),
        principal_store=InMemoryPrincipalStore(principals=[_ALICE]),
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": _PASSWORD}),
            digest_provider=_build_digest_provider(clock_box),
            require_tls_for_basic=True,
            allow_anonymous=True,
        ),
        owner_href=_ALICE.principal_path,
    )
    cup_body = b'<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-principal/></D:prop></D:propfind>'
    async with TestClient(TestServer(app)) as client:
        cup_resp = await client.request(
            "PROPFIND", "/", headers={"Depth": "0"}, data=cup_body
        )
        assert (
            evaluate_raw(
                "auth_digest_and_basic_tls",
                policy=PolicyConfig(),
                operation={"kind": "basic_insecure_blocked"},
                response={
                    "status": cup_resp.status,
                    "cache_control": cup_resp.headers.get("Cache-Control"),
                    "www_authenticate": cup_resp.headers.getall("WWW-Authenticate", []),
                },
            )
            == []
        )

        basic_resp = await client.request(
            "PROPFIND",
            "/",
            headers={"Depth": "0", "Authorization": _basic_header("alice", _PASSWORD)},
        )
        assert (
            evaluate_raw(
                "auth_digest_and_basic_tls",
                policy=PolicyConfig(),
                operation={"kind": "basic_insecure_blocked"},
                response={
                    "status": basic_resp.status,
                    "cache_control": basic_resp.headers.get("Cache-Control"),
                    "www_authenticate": basic_resp.headers.getall(
                        "WWW-Authenticate", []
                    ),
                },
            )
            == []
        )

        sha_chal = basic_resp.headers.getall("WWW-Authenticate")[0]
        digest_hdr = _digest_header(
            challenge=sha_chal,
            username="alice",
            password=_PASSWORD,
            method="PROPFIND",
            uri="/",
            nc="00000001",
            cnonce="c-dual",
        )
        ok_resp = await client.request(
            "PROPFIND", "/", headers={"Depth": "0", "Authorization": digest_hdr}
        )
        assert (
            evaluate_raw(
                "auth_digest_and_basic_tls",
                policy=PolicyConfig(),
                operation={"kind": "digest_authenticated", "expected_status": 207},
                response={"status": ok_resp.status},
            )
            == []
        )
