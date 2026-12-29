"""Live wire compliance suite for `I-DIGEST-001` .. `I-DIGEST-006` (RFC 7616)."""

from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import replace
from urllib.parse import quote

import pytest

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import MemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, PrincipalInfo
from icaldav.webdav.auth import parse_www_authenticate
from icaldav.webdav.protocol import HttpHeader
from icaldav.webdav.server.auth import (
    DigestAlgorithm,
    DigestAuthProvider,
    dict_digest_verifier,
)

from ..caldav_bridge import CalDavWireBridge, StoreBackend
from ..invariant_registry import evaluate_raw
from ..oracle_policy import DigestUriMismatchStatusMode, PolicyConfig
from ..wire_helpers import BACKENDS

_REALM = "icaldav-spec"
_PASSWORD = "s3cr3t-password"
_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)
_UTF8_USER_NFC = "j\u00e9r\u00f4me"
_UTF8_USER_NFD = unicodedata.normalize("NFD", _UTF8_USER_NFC)
_UTF8_PASS_NFC = "r\u00e9sum\u00e9-pass"
_UTF8_PASS_NFD = unicodedata.normalize("NFD", _UTF8_PASS_NFC)
_JEROME = PrincipalInfo(
    user_id=_UTF8_USER_NFC,
    principal_path="/principals/jerome/",
    calendar_home_path="/",
    email="mailto:jerome@example.com",
    display_name="Jerome",
)


def _make_store(backend: StoreBackend) -> CalendarStore:
    if backend == "memory":
        return MemoryStore()
    return SQLiteStore(":memory:")


def _make_provider(
    clock_box: list[float],
    users: dict[str, str] | None = None,
) -> DigestAuthProvider:
    creds = users if users is not None else {"alice": _PASSWORD}
    return DigestAuthProvider(
        dict_digest_verifier(creds, realm=_REALM),
        realm=_REALM,
        nonce_ttl_seconds=60.0,
        clock=lambda: clock_box[0],
    )


def _hash(algorithm: str, value: str) -> str:
    fn = hashlib.sha256 if algorithm.upper() == "SHA-256" else hashlib.md5
    return fn(value.encode("utf-8")).hexdigest()


def _digest_response(
    *,
    algorithm: str,
    username: str,
    realm: str,
    password: str,
    method: str,
    uri: str,
    nonce: str,
    nc: str,
    cnonce: str,
    qop: str = "auth",
) -> str:
    ha1 = _hash(algorithm, f"{username}:{realm}:{password}")
    ha2 = _hash(algorithm, f"{method}:{uri}")
    return _hash(algorithm, f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")


def _pick_challenge(www_headers: list[str], algorithm: str) -> dict[str, str]:
    for ch in parse_www_authenticate(www_headers):
        if ch.scheme.lower() != "digest":
            continue
        alg = ch.params.get("algorithm", "MD5").upper()
        if alg == algorithm.upper():
            return ch.params
    raise AssertionError(f"No {algorithm} Digest challenge in {www_headers!r}")


def _build_auth_header(
    *,
    username: str | None = None,
    username_star: str | None = None,
    realm: str,
    nonce: str,
    uri: str,
    response: str,
    opaque: str | None,
    algorithm: str | None,
    qop: str | None = "auth",
    nc: str | None = "00000001",
    cnonce: str | None = "c1a2b3",
    userhash: bool | None = None,
) -> str:
    parts: list[str] = [
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{uri}"',
        f'response="{response}"',
    ]
    optional_quoted = (
        ("username", username),
        ("cnonce", cnonce),
        ("opaque", opaque),
    )
    optional_unquoted = (
        ("username*", username_star),
        ("algorithm", algorithm),
        ("qop", qop),
        ("nc", nc),
        ("userhash", None if userhash is None else ("true" if userhash else "false")),
    )
    parts.extend(f'{k}="{v}"' for k, v in optional_quoted if v is not None)
    parts.extend(f"{k}={v}" for k, v in optional_unquoted if v is not None)
    return "Digest " + ", ".join(parts)


@pytest.mark.spec_invariant("I-DIGEST-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_digest_001_challenge_syntax_and_order(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-001: 401 WWW-Authenticate: Digest quoting, mandatory SHA-256, and preference order."""
    clock_box = [100.0]
    app = create_app(
        _make_store(backend),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request("OPTIONS", "/")
        violations = evaluate_raw(
            "digest_challenge_syntax_and_negotiation",
            operation={"kind": "challenge_syntax_and_order"},
            response={
                "status": resp.status,
                "www_authenticate": list(resp.headers_all(HttpHeader.WWW_AUTHENTICATE)),
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-001")
async def test_i_digest_001_stale_flag_semantics(
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-001: stale=true only on expired nonce with valid creds; absent on wrong password/replay."""
    clock_box = [100.0]
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request("OPTIONS", "/")
        ch = _pick_challenge(
            list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE)), "SHA-256"
        )

        # Wrong password -> no stale=true
        bad_pw_resp = _digest_response(
            algorithm="SHA-256",
            username="alice",
            realm=_REALM,
            password="wrong",
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000001",
            cnonce="c1",
        )
        r_bad = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=bad_pw_resp,
                    opaque=ch.get("opaque"),
                    algorithm="SHA-256",
                    nc="00000001",
                    cnonce="c1",
                )
            },
        )
        violations = evaluate_raw(
            "digest_challenge_syntax_and_negotiation",
            operation={"kind": "stale_flag_semantics", "scenario": "wrong_password"},
            response={
                "status": r_bad.status,
                "www_authenticate": list(
                    r_bad.headers_all(HttpHeader.WWW_AUTHENTICATE)
                ),
            },
            policy=spec_policy,
        )
        assert not violations, violations

        # Valid request then replay same nc -> no stale=true
        good_resp = _digest_response(
            algorithm="SHA-256",
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000001",
            cnonce="c1",
        )
        auth_hdr = _build_auth_header(
            username="alice",
            realm=_REALM,
            nonce=ch["nonce"],
            uri="/",
            response=good_resp,
            opaque=ch.get("opaque"),
            algorithm="SHA-256",
            nc="00000001",
            cnonce="c1",
        )
        first = await bridge.request(
            "OPTIONS", "/", headers={HttpHeader.AUTHORIZATION: auth_hdr}
        )
        assert first.status == 200
        replay = await bridge.request(
            "OPTIONS", "/", headers={HttpHeader.AUTHORIZATION: auth_hdr}
        )
        violations = evaluate_raw(
            "digest_challenge_syntax_and_negotiation",
            operation={"kind": "stale_flag_semantics", "scenario": "replayed_nc"},
            response={
                "status": replay.status,
                "www_authenticate": list(
                    replay.headers_all(HttpHeader.WWW_AUTHENTICATE)
                ),
            },
            policy=spec_policy,
        )
        assert not violations, violations

        # Advance clock past TTL with valid creds + fresh nc -> stale=true
        clock_box[0] = 200.0
        expired_resp = _digest_response(
            algorithm="SHA-256",
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000002",
            cnonce="c2",
        )
        stale_r = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=expired_resp,
                    opaque=ch.get("opaque"),
                    algorithm="SHA-256",
                    nc="00000002",
                    cnonce="c2",
                )
            },
        )
        violations = evaluate_raw(
            "digest_challenge_syntax_and_negotiation",
            operation={
                "kind": "stale_flag_semantics",
                "scenario": "expired_nonce_valid_creds",
            },
            response={
                "status": stale_r.status,
                "www_authenticate": list(
                    stale_r.headers_all(HttpHeader.WWW_AUTHENTICATE)
                ),
            },
            policy=spec_policy,
        )
        assert not violations, violations

        # Unknown user with expired nonce -> must NOT set stale=true (no user enumeration)
        unknown_resp = _digest_response(
            algorithm="SHA-256",
            username="nonexistent",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000003",
            cnonce="c3",
        )
        r_unknown = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="nonexistent",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=unknown_resp,
                    opaque=ch.get("opaque"),
                    algorithm="SHA-256",
                    nc="00000003",
                    cnonce="c3",
                )
            },
        )
        violations = evaluate_raw(
            "digest_challenge_syntax_and_negotiation",
            operation={"kind": "stale_flag_semantics", "scenario": "unknown_user"},
            response={
                "status": r_unknown.status,
                "www_authenticate": list(
                    r_unknown.headers_all(HttpHeader.WWW_AUTHENTICATE)
                ),
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-002")
@pytest.mark.parametrize(
    ("scenario", "algorithm"),
    [
        ("valid_sha256", DigestAlgorithm.SHA256),
        ("valid_md5", DigestAlgorithm.MD5),
    ],
)
async def test_i_digest_002_valid_and_preemptive_and_rejected(
    scenario: str,
    algorithm: DigestAlgorithm,
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-002: Valid SHA-256/MD5, preemptive nc=2, replay 401, wrong password 401, missing qop 4xx."""
    clock_box = [100.0]
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request("OPTIONS", "/")
        ch = _pick_challenge(
            list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE)), algorithm.value
        )

        resp1 = _digest_response(
            algorithm=algorithm.value,
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000001",
            cnonce="c1",
        )
        hdr1 = _build_auth_header(
            username="alice",
            realm=_REALM,
            nonce=ch["nonce"],
            uri="/",
            response=resp1,
            opaque=ch.get("opaque"),
            algorithm=algorithm.value,
            nc="00000001",
            cnonce="c1",
        )
        r1 = await bridge.request(
            "OPTIONS", "/", headers={HttpHeader.AUTHORIZATION: hdr1}
        )
        violations = evaluate_raw(
            "digest_authorization_and_verification",
            operation={"kind": "digest_auth_roundtrip", "scenario": scenario},
            response={"status": r1.status},
            policy=spec_policy,
        )
        assert not violations, violations

        resp2 = _digest_response(
            algorithm=algorithm.value,
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000002",
            cnonce="c2",
        )
        r2 = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=resp2,
                    opaque=ch.get("opaque"),
                    algorithm=algorithm.value,
                    nc="00000002",
                    cnonce="c2",
                )
            },
        )
        violations = evaluate_raw(
            "digest_authorization_and_verification",
            operation={
                "kind": "digest_auth_roundtrip",
                "scenario": "preemptive_incrementing_nc",
            },
            response={"status": r2.status},
            policy=spec_policy,
        )
        assert not violations, violations

        r_replay = await bridge.request(
            "OPTIONS", "/", headers={HttpHeader.AUTHORIZATION: hdr1}
        )
        violations = evaluate_raw(
            "digest_authorization_and_verification",
            operation={"kind": "digest_auth_roundtrip", "scenario": "replayed_nc"},
            response={"status": r_replay.status},
            policy=spec_policy,
        )
        assert not violations, violations

        bad_pw_hex = _digest_response(
            algorithm=algorithm.value,
            username="alice",
            realm=_REALM,
            password="wrong-password",
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000003",
            cnonce="c3",
        )
        r_bad_pw = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=bad_pw_hex,
                    opaque=ch.get("opaque"),
                    algorithm=algorithm.value,
                    nc="00000003",
                    cnonce="c3",
                )
            },
        )
        violations = evaluate_raw(
            "digest_authorization_and_verification",
            operation={"kind": "digest_auth_roundtrip", "scenario": "wrong_password"},
            response={"status": r_bad_pw.status},
            policy=spec_policy,
        )
        assert not violations, violations

        r_missing_qop = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=resp1,
                    opaque=ch.get("opaque"),
                    algorithm=algorithm.value,
                    qop=None,
                    nc=None,
                    cnonce=None,
                )
            },
        )
        violations = evaluate_raw(
            "digest_authorization_and_verification",
            operation={
                "kind": "digest_auth_roundtrip",
                "scenario": "missing_qop_or_nc_or_cnonce",
            },
            response={"status": r_missing_qop.status},
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-002")
@pytest.mark.parametrize(
    ("qop", "nc", "cnonce"),
    [
        (None, "00000001", "c1"),
        ("auth-int", "00000001", "c1"),
        ("auth", None, "c1"),
        ("auth", "1", "c1"),
        ("auth", "00000001", None),
        ("auth", "00000001", ""),
    ],
    ids=[
        "missing-qop",
        "unadvertised-qop",
        "missing-nc",
        "short-nc",
        "missing-cnonce",
        "empty-cnonce",
    ],
)
async def test_i_digest_002_individual_malformed_params_rejected(
    qop: str | None,
    nc: str | None,
    cnonce: str | None,
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-002: Missing/invalid qop, nc, or cnonce individually rejected with 4xx."""
    clock_box = [100.0]
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request("OPTIONS", "/")
        ch = _pick_challenge(
            list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE)), "SHA-256"
        )
        resp_hex = _digest_response(
            algorithm="SHA-256",
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc=nc or "00000001",
            cnonce=cnonce or "c1",
            qop=qop or "auth",
        )
        r = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=resp_hex,
                    opaque=ch.get("opaque"),
                    algorithm="SHA-256",
                    qop=qop,
                    nc=nc,
                    cnonce=cnonce,
                )
            },
        )
        violations = evaluate_raw(
            "digest_authorization_and_verification",
            operation={
                "kind": "digest_auth_roundtrip",
                "scenario": "missing_qop_or_nc_or_cnonce",
            },
            response={"status": r.status},
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-002")
async def test_i_digest_002_ha1_only_lookup_and_omitted_algorithm_defaults_md5(
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-002: H(A1)-only credential store verifies SHA-256 and omitted algorithm defaults to MD5."""
    clock_box = [100.0]
    ha1_table = {
        ("alice", _REALM, DigestAlgorithm.SHA256): _hash(
            "SHA-256", f"alice:{_REALM}:{_PASSWORD}"
        ),
        ("alice", _REALM, DigestAlgorithm.MD5): _hash(
            "MD5", f"alice:{_REALM}:{_PASSWORD}"
        ),
    }

    async def _ha1_only_lookup(
        username: str, realm: str, algorithm: DigestAlgorithm
    ) -> str | None:
        return ha1_table.get((username, realm, algorithm))

    provider = DigestAuthProvider(
        _ha1_only_lookup,
        realm=_REALM,
        nonce_ttl_seconds=60.0,
        clock=lambda: clock_box[0],
    )
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=provider, realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request("OPTIONS", "/")
        www = list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE))

        ch_sha = _pick_challenge(www, "SHA-256")
        resp_sha = _digest_response(
            algorithm="SHA-256",
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch_sha["nonce"],
            nc="00000001",
            cnonce="c1",
        )
        r_sha = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch_sha["nonce"],
                    uri="/",
                    response=resp_sha,
                    opaque=ch_sha.get("opaque"),
                    algorithm="SHA-256",
                    nc="00000001",
                    cnonce="c1",
                )
            },
        )
        violations = evaluate_raw(
            "digest_authorization_and_verification",
            operation={"kind": "digest_auth_roundtrip", "scenario": "valid_sha256"},
            response={"status": r_sha.status},
            policy=spec_policy,
        )
        assert not violations, violations

        ch_md5 = _pick_challenge(www, "MD5")
        resp_md5 = _digest_response(
            algorithm="MD5",
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch_md5["nonce"],
            nc="00000001",
            cnonce="c2",
        )
        r_md5 = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch_md5["nonce"],
                    uri="/",
                    response=resp_md5,
                    opaque=ch_md5.get("opaque"),
                    algorithm=None,
                    nc="00000001",
                    cnonce="c2",
                )
            },
        )
        violations = evaluate_raw(
            "digest_authorization_and_verification",
            operation={"kind": "digest_auth_roundtrip", "scenario": "valid_md5"},
            response={"status": r_md5.status},
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-003")
@pytest.mark.xfail(
    strict=True,
    reason="RFC 7616 §3.4: DigestAuthProvider._parse_header ignores username* when username is also present (Phase 4)",
)
async def test_i_digest_003_duplicate_username_and_username_star(
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-003: Sending both username and username* in Authorization MUST return 4xx."""
    clock_box = [100.0]
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request("OPTIONS", "/")
        ch = _pick_challenge(
            list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE)), "SHA-256"
        )
        resp_hex = _digest_response(
            algorithm="SHA-256",
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000001",
            cnonce="c1",
        )
        r = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    username_star="UTF-8''alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=resp_hex,
                    opaque=ch.get("opaque"),
                    algorithm="SHA-256",
                    nc="00000001",
                    cnonce="c1",
                )
            },
        )
        violations = evaluate_raw(
            "digest_duplicate_username_and_uri_binding",
            operation={"kind": "duplicate_username_and_username_star"},
            response={"status": r.status},
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-003")
async def test_i_digest_003_uri_mismatch_rejected_control(
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-003 passing security control: mismatched uri on PROPFIND MUST be rejected (not 2xx)."""
    clock_box = [100.0]
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request(
            "PROPFIND", "/principals/alice/", headers={HttpHeader.DEPTH: "0"}
        )
        ch = _pick_challenge(
            list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE)), "SHA-256"
        )
        mismatched_uri = "/principals/bob/"
        resp_hex = _digest_response(
            algorithm="SHA-256",
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="PROPFIND",
            uri=mismatched_uri,
            nonce=ch["nonce"],
            nc="00000001",
            cnonce="c1",
        )
        r = await bridge.request(
            "PROPFIND",
            "/principals/alice/",
            headers={
                HttpHeader.DEPTH: "0",
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri=mismatched_uri,
                    response=resp_hex,
                    opaque=ch.get("opaque"),
                    algorithm="SHA-256",
                    nc="00000001",
                    cnonce="c1",
                ),
            },
        )
        violations = evaluate_raw(
            "digest_duplicate_username_and_uri_binding",
            operation={"kind": "uri_mismatch"},
            response={
                "status": r.status,
                "www_authenticate": list(r.headers_all(HttpHeader.WWW_AUTHENTICATE)),
            },
            policy=replace(
                spec_policy,
                digest_uri_mismatch_status_mode=DigestUriMismatchStatusMode.MAY_RETURN_401,
            ),
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-003")
@pytest.mark.xfail(
    strict=True,
    reason="RFC 7616 §3.4.6: mismatched Digest uri currently returns 401 instead of 400 Bad Request (Phase 4)",
)
async def test_i_digest_003_uri_mismatch_returns_400(
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-003: Cryptographically valid digest over mismatched uri MUST return 400 under RETURN_400."""
    clock_box = [100.0]
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request("OPTIONS", "/")
        ch = _pick_challenge(
            list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE)), "SHA-256"
        )
        mismatched_uri = "/other-path/"
        resp_hex = _digest_response(
            algorithm="SHA-256",
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri=mismatched_uri,
            nonce=ch["nonce"],
            nc="00000001",
            cnonce="c1",
        )
        r = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri=mismatched_uri,
                    response=resp_hex,
                    opaque=ch.get("opaque"),
                    algorithm="SHA-256",
                    nc="00000001",
                    cnonce="c1",
                )
            },
        )
        violations = evaluate_raw(
            "digest_duplicate_username_and_uri_binding",
            operation={"kind": "uri_mismatch"},
            response={
                "status": r.status,
                "www_authenticate": list(r.headers_all(HttpHeader.WWW_AUTHENTICATE)),
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-004")
@pytest.mark.xfail(
    strict=True,
    reason="RFC 7616 §3.4.4: userhash=true not yet implemented (Phase 4)",
)
async def test_i_digest_004_userhash_challenge_and_auth(
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-004: Server advertises userhash=true and accepts H(username:realm) hashed auth."""
    clock_box = [100.0]
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request("OPTIONS", "/")
        www = list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE))
        ch = _pick_challenge(www, "SHA-256")
        hashed_user = _hash("SHA-256", f"alice:{_REALM}")
        resp_hex = _digest_response(
            algorithm="SHA-256",
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000001",
            cnonce="c1",
        )
        r = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username=hashed_user,
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=resp_hex,
                    opaque=ch.get("opaque"),
                    algorithm="SHA-256",
                    nc="00000001",
                    cnonce="c1",
                    userhash=True,
                )
            },
        )
        violations = evaluate_raw(
            "digest_userhash_semantics",
            operation={"kind": "userhash_challenge_and_auth"},
            response={
                "challenge_status": unauth.status,
                "www_authenticate": www,
                "hashed_auth_status": r.status,
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-004")
async def test_i_digest_004_userhash_with_username_star_rejected(
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-004: Combining userhash=true with username* MUST return 4xx."""
    clock_box = [100.0]
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request("OPTIONS", "/")
        ch = _pick_challenge(
            list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE)), "SHA-256"
        )
        resp_hex = _digest_response(
            algorithm="SHA-256",
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000001",
            cnonce="c1",
        )
        r = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username_star="UTF-8''alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=resp_hex,
                    opaque=ch.get("opaque"),
                    algorithm="SHA-256",
                    nc="00000001",
                    cnonce="c1",
                    userhash=True,
                )
            },
        )
        violations = evaluate_raw(
            "digest_userhash_semantics",
            operation={"kind": "userhash_with_username_star_rejected"},
            response={"status": r.status},
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-005")
@pytest.mark.xfail(
    strict=True,
    reason="RFC 7616 §3.5: Authentication-Info response header not yet implemented (Phase 4)",
)
@pytest.mark.parametrize("algorithm", ["SHA-256", "MD5"])
async def test_i_digest_005_authentication_info_header(
    algorithm: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-005: Authenticated 2xx response includes valid Authentication-Info with rspauth."""
    clock_box = [100.0]
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request("OPTIONS", "/")
        ch = _pick_challenge(
            list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE)), algorithm
        )
        resp_hex = _digest_response(
            algorithm=algorithm,
            username="alice",
            realm=_REALM,
            password=_PASSWORD,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000001",
            cnonce="c1a2b3",
        )
        r = await bridge.request(
            "OPTIONS",
            "/",
            headers={
                HttpHeader.AUTHORIZATION: _build_auth_header(
                    username="alice",
                    realm=_REALM,
                    nonce=ch["nonce"],
                    uri="/",
                    response=resp_hex,
                    opaque=ch.get("opaque"),
                    algorithm=algorithm,
                    nc="00000001",
                    cnonce="c1a2b3",
                )
            },
        )
        violations = evaluate_raw(
            "digest_authentication_info_semantics",
            operation={
                "kind": "authentication_info_header",
                "algorithm": algorithm,
                "username": "alice",
                "realm": _REALM,
                "password": _PASSWORD,
                "nonce": ch["nonce"],
                "nc": "00000001",
                "cnonce": "c1a2b3",
                "uri": "/",
                "qop": "auth",
            },
            response={
                "status": r.status,
                "authentication_info": r.header("Authentication-Info"),
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-006")
async def test_i_digest_006_charset_challenge(
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-006: WWW-Authenticate: Digest challenges advertise charset=UTF-8."""
    clock_box = [100.0]
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(digest_provider=_make_provider(clock_box), realm=_REALM),
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request("OPTIONS", "/")
        violations = evaluate_raw(
            "digest_i18n_and_username_star",
            operation={"kind": "charset_challenge"},
            response={
                "status": resp.status,
                "www_authenticate": list(resp.headers_all(HttpHeader.WWW_AUTHENTICATE)),
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-DIGEST-006")
@pytest.mark.xfail(
    strict=True,
    reason="RFC 7616 §4: RFC 5987 username* and Unicode NFC normalization not yet implemented (Phase 4)",
)
@pytest.mark.parametrize(
    (
        "scenario",
        "use_username_star",
        "server_user",
        "server_pass",
        "client_user",
        "client_pass",
    ),
    [
        (
            "username_star_utf8",
            True,
            _UTF8_USER_NFC,
            _UTF8_PASS_NFC,
            _UTF8_USER_NFC,
            _UTF8_PASS_NFC,
        ),
        (
            "nfd_username_matches_nfc",
            True,
            _UTF8_USER_NFD,
            _UTF8_PASS_NFC,
            _UTF8_USER_NFC,
            _UTF8_PASS_NFC,
        ),
        (
            "nfd_password_matches_nfc",
            False,
            "alice",
            _UTF8_PASS_NFD,
            "alice",
            _UTF8_PASS_NFC,
        ),
        (
            "nfd_username_matches_nfc",
            True,
            _UTF8_USER_NFC,
            "colon:in:pass",
            _UTF8_USER_NFD,
            "colon:in:pass",
        ),
    ],
)
async def test_i_digest_006_username_star_and_nfc_auth(
    scenario: str,
    use_username_star: bool,
    server_user: str,
    server_pass: str,
    client_user: str,
    client_pass: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DIGEST-006: RFC 5987 username* and Unicode NFC normalization for usernames/passwords."""
    clock_box = [100.0]
    principal = _JEROME if server_user != "alice" else _ALICE
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([principal]),
        auth=HttpAuthConfig(
            digest_provider=_make_provider(clock_box, {server_user: server_pass}),
            realm=_REALM,
        ),
        owner_href=principal.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        unauth = await bridge.request("OPTIONS", "/")
        ch = _pick_challenge(
            list(unauth.headers_all(HttpHeader.WWW_AUTHENTICATE)), "SHA-256"
        )
        resp_hex = _digest_response(
            algorithm="SHA-256",
            username=client_user,
            realm=_REALM,
            password=client_pass,
            method="OPTIONS",
            uri="/",
            nonce=ch["nonce"],
            nc="00000001",
            cnonce="c1",
        )
        encoded_user = quote(client_user.encode("utf-8"), safe="")
        hdr = _build_auth_header(
            username=None if use_username_star else client_user,
            username_star=f"UTF-8''{encoded_user}" if use_username_star else None,
            realm=_REALM,
            nonce=ch["nonce"],
            uri="/",
            response=resp_hex,
            opaque=ch.get("opaque"),
            algorithm="SHA-256",
            nc="00000001",
            cnonce="c1",
        )
        r = await bridge.request(
            "OPTIONS", "/", headers={HttpHeader.AUTHORIZATION: hdr}
        )
        violations = evaluate_raw(
            "digest_i18n_and_username_star",
            operation={"kind": "username_star_and_nfc_auth", "scenario": scenario},
            response={"status": r.status},
            policy=spec_policy,
        )
        assert not violations, violations
