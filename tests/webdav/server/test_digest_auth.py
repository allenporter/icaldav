"""Unit and router tests for RFC 7616 `DigestAuthProvider` and `dict_digest_verifier`."""

from __future__ import annotations

import hashlib

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.webdav.auth import parse_www_authenticate
from icaldav.webdav.server.auth import HttpAuthConfig
from icaldav.webdav.server.digest_auth import (
    DigestAlgorithm,
    DigestAuthProvider,
    dict_digest_verifier,
)
from icaldav.webdav.server.router import create_app
from icaldav.webdav.store.memory import MemoryWebDavStore


def _escape_qs(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _ha1(alg: DigestAlgorithm, user: str, realm: str, password: str) -> str:
    h = hashlib.sha256 if alg is DigestAlgorithm.SHA256 else hashlib.md5
    return h(f"{user}:{realm}:{password}".encode()).hexdigest()


def _build_auth_creds(
    challenge: str,
    *,
    username: str,
    password: str,
    method: str,
    uri: str,
    nc: str = "00000001",
    cnonce: str = "abc123",
    algorithm_override: str | None = None,
    omit_algorithm: bool = False,
    realm_override: str | None = None,
    opaque_override: str | None = None,
    nonce_override: str | None = None,
    qop: str = "auth",
    quote_nc: bool = False,
    extra: str = "",
) -> str:
    params = parse_www_authenticate([challenge])[0].params
    alg_str = (
        algorithm_override if algorithm_override is not None else params["algorithm"]
    )
    alg = (
        DigestAlgorithm.SHA256 if alg_str.upper() == "SHA-256" else DigestAlgorithm.MD5
    )
    realm = realm_override if realm_override is not None else params["realm"]
    opaque = opaque_override if opaque_override is not None else params["opaque"]
    nonce = nonce_override if nonce_override is not None else params["nonce"]
    h = hashlib.sha256 if alg is DigestAlgorithm.SHA256 else hashlib.md5
    ha1 = _ha1(alg, username, realm, password)
    ha2 = h(f"{method}:{uri}".encode()).hexdigest()
    resp = h(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()
    nc_part = f'nc="{nc}"' if quote_nc else f"nc={nc}"
    parts = [
        f'username="{_escape_qs(username)}"',
        f'realm="{_escape_qs(realm)}"',
        f'nonce="{_escape_qs(nonce)}"',
        f'uri="{_escape_qs(uri)}"',
        f"qop={qop}",
        nc_part,
        f'cnonce="{_escape_qs(cnonce)}"',
        f'response="{resp}"',
        f'opaque="{_escape_qs(opaque)}"',
    ]
    if not omit_algorithm:
        parts.append(f"algorithm={alg_str}")
    if extra:
        parts.append(extra)
    return ", ".join(parts)


def test_digest_validation_errors() -> None:
    """Reject invalid realm, usernames, algorithms, TTL, and tracking bounds."""
    with pytest.raises(ValueError, match="printable ASCII"):
        dict_digest_verifier({"alice": "pw"}, realm="bad\r\nrealm")
    for bad_user in ("", "   ", "alice:bob"):
        with pytest.raises(ValueError, match="non-empty"):
            dict_digest_verifier({bad_user: "pw"}, realm="WebDAV")
    with pytest.raises(ValueError, match="at least one"):
        dict_digest_verifier({"alice": "pw"}, realm="WebDAV", algorithms=())
    lookup = dict_digest_verifier({"alice": "pw"}, realm="WebDAV")
    with pytest.raises(ValueError, match="positive finite"):
        DigestAuthProvider(lookup, realm="WebDAV", nonce_ttl_seconds=0)
    with pytest.raises(ValueError, match="positive integer"):
        DigestAuthProvider(lookup, realm="WebDAV", max_tracked_nonces=0)
    with pytest.raises(ValueError, match="positive integer"):
        DigestAuthProvider(lookup, realm="WebDAV", max_nc_per_nonce=0)
    with pytest.raises(ValueError, match="control characters"):
        dict_digest_verifier({"alice\r": "pw"}, realm="WebDAV")


async def test_digest_sha256_md5_utf8_and_snapshot_isolation() -> None:
    """Verify SHA-256, MD5 (including omitted algorithm default), UTF-8, and realm escaping."""
    users = {"alice": "pässwörd:1"}
    realm = 'CalDAV "Prod" \\ 1'
    provider = DigestAuthProvider(
        dict_digest_verifier(users, realm=realm),
        realm=realm,
        clock=lambda: 100.0,
    )
    users["alice"] = "mutated"

    challenges = provider.build_challenges()
    assert len(challenges) == 2
    assert "algorithm=SHA-256" in challenges[0]
    assert 'qop="auth"' in challenges[0]
    assert "charset=UTF-8" in challenges[0]
    assert 'realm="CalDAV \\"Prod\\" \\\\ 1"' in challenges[0]
    assert "algorithm=MD5" in challenges[1]

    sha_creds = _build_auth_creds(
        challenges[0],
        username="alice",
        password="pässwörd:1",
        method="PROPFIND",
        uri="/cal/my%20event.ics?a=1",
    )
    res_sha = await provider.authenticate(
        "PROPFIND", "/cal/my%20event.ics?a=1", sha_creds
    )
    assert res_sha.user_id == "alice"
    assert res_sha.stale is False
    assert res_sha.algorithm is DigestAlgorithm.SHA256

    md5_omitted = _build_auth_creds(
        challenges[1],
        username="alice",
        password="pässwörd:1",
        method="GET",
        uri="/cal/",
        omit_algorithm=True,
    )
    res_md5 = await provider.authenticate("GET", "/cal/", md5_omitted)
    assert res_md5.user_id == "alice"
    assert res_md5.algorithm is DigestAlgorithm.MD5


async def test_digest_omitted_algorithm_rejected_when_md5_disabled() -> None:
    """Omitted algorithm defaults to MD5 and is rejected when only SHA-256 is enabled."""
    provider = DigestAuthProvider(
        dict_digest_verifier(
            {"alice": "secret"}, realm="R", algorithms=(DigestAlgorithm.SHA256,)
        ),
        realm="R",
        algorithms=(DigestAlgorithm.SHA256,),
        clock=lambda: 10.0,
    )
    chal = provider.build_challenges()[0]
    creds = _build_auth_creds(
        chal,
        username="alice",
        password="secret",
        method="GET",
        uri="/",
        omit_algorithm=True,
    )
    assert (await provider.authenticate("GET", "/", creds)).user_id is None


async def test_digest_rejects_bad_uri_method_realm_opaque_and_downgrade() -> None:
    """Wrong URI, method, realm, opaque, unknown user, or algorithm-swapped nonce fail without stale."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        clock=lambda: 10.0,
    )
    sha_chal, md5_chal = provider.build_challenges()
    sha_nonce = parse_www_authenticate([sha_chal])[0].params["nonce"]

    cases = [
        (
            "GET",
            "/other",
            _build_auth_creds(
                sha_chal, username="alice", password="secret", method="GET", uri="/"
            ),
        ),
        (
            "PUT",
            "/",
            _build_auth_creds(
                sha_chal, username="alice", password="secret", method="GET", uri="/"
            ),
        ),
        (
            "GET",
            "/",
            _build_auth_creds(
                sha_chal,
                username="alice",
                password="secret",
                method="GET",
                uri="/",
                realm_override="Other",
            ),
        ),
        (
            "GET",
            "/",
            _build_auth_creds(
                sha_chal,
                username="alice",
                password="secret",
                method="GET",
                uri="/",
                opaque_override="bad",
            ),
        ),
        (
            "GET",
            "/",
            _build_auth_creds(
                sha_chal, username="ghost", password="secret", method="GET", uri="/"
            ),
        ),
        (
            "GET",
            "/",
            _build_auth_creds(
                md5_chal,
                username="alice",
                password="secret",
                method="GET",
                uri="/",
                nonce_override=sha_nonce,
            ),
        ),
    ]
    for method, target, creds in cases:
        res = await provider.authenticate(method, target, creds)
        assert res.user_id is None
        assert res.stale is False


@pytest.mark.parametrize(
    ("nc", "quote_nc", "qop", "cnonce", "algorithm_override", "extra"),
    [
        ("00000000", False, "auth", "abc123", None, ""),
        ("0000000A", False, "auth", "abc123", None, ""),
        ("1", False, "auth", "abc123", None, ""),
        ("00000001", True, "auth", "abc123", None, ""),
        ("00000001", False, "auth-int", "abc123", None, ""),
        ("00000001", False, "auth", "", None, ""),
        ("00000001", False, "auth", "abc123", "SHA-512-256", ""),
        ("00000001", False, "auth", "abc123", None, 'realm="R"'),
        ("00000001", False, "auth", "abc123", None, "userhash=true"),
        ("00000001", False, "auth", "abc123", None, "trailing"),
    ],
)
async def test_digest_strict_header_parser_rejects_malformed(
    nc: str,
    quote_nc: bool,
    qop: str,
    cnonce: str,
    algorithm_override: str | None,
    extra: str,
) -> None:
    """Malformed Digest headers (duplicates, quoted/zero/uppercase nc, userhash, bad qop) fail closed."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        clock=lambda: 10.0,
    )
    sha_chal = provider.build_challenges()[0]
    creds = _build_auth_creds(
        sha_chal,
        username="alice",
        password="secret",
        method="GET",
        uri="/",
        nc=nc,
        quote_nc=quote_nc,
        qop=qop,
        cnonce=cnonce,
        algorithm_override=algorithm_override,
        extra=extra,
    )
    res = await provider.authenticate("GET", "/", creds)
    assert res.user_id is None
    assert res.stale is False


async def test_digest_oversized_nonce_rejected_without_overflow() -> None:
    """Oversized forged nonce hex integer is rejected by HMAC before float conversion (no 500)."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        clock=lambda: 10.0,
    )
    sha_chal = provider.build_challenges()[0]
    creds = _build_auth_creds(
        sha_chal,
        username="alice",
        password="secret",
        method="GET",
        uri="/",
        nonce_override=("f" * 400) + ".1.aa.bb",
    )
    res = await provider.authenticate("GET", "/", creds)
    assert res.user_id is None
    assert res.stale is False


async def test_digest_replay_and_max_nc_rotation() -> None:
    """Out-of-order nc succeeds; replay on full nonce yields stale=false; extra nc yields stale=true."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        nonce_ttl_seconds=30.0,
        max_nc_per_nonce=2,
        clock=lambda: 100.0,
    )
    sha_chal = provider.build_challenges()[0]
    c2 = _build_auth_creds(
        sha_chal,
        username="alice",
        password="secret",
        method="GET",
        uri="/",
        nc="00000002",
    )
    c1 = _build_auth_creds(
        sha_chal,
        username="alice",
        password="secret",
        method="GET",
        uri="/",
        nc="00000001",
    )
    c3 = _build_auth_creds(
        sha_chal,
        username="alice",
        password="secret",
        method="GET",
        uri="/",
        nc="00000003",
    )
    assert (await provider.authenticate("GET", "/", c2)).user_id == "alice"
    assert (await provider.authenticate("GET", "/", c1)).user_id == "alice"

    replay_full = await provider.authenticate("GET", "/", c1)
    assert replay_full.user_id is None
    assert replay_full.stale is False

    rotate_full = await provider.authenticate("GET", "/", c3)
    assert rotate_full.user_id is None
    assert rotate_full.stale is True
    assert rotate_full.algorithm is DigestAlgorithm.SHA256


async def test_digest_nonce_expiry_and_future_skew() -> None:
    """Expired valid creds yield stale=true on matching alg only; wrong password and future skew omit stale."""
    now = [100.0]
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        nonce_ttl_seconds=30.0,
        clock=lambda: now[0],
    )
    sha_chal, md5_chal = provider.build_challenges()

    now[0] = 200.0
    expired_md5 = _build_auth_creds(
        md5_chal, username="alice", password="secret", method="GET", uri="/"
    )
    res_exp = await provider.authenticate("GET", "/", expired_md5)
    assert res_exp.user_id is None
    assert res_exp.stale is True
    assert res_exp.algorithm is DigestAlgorithm.MD5
    rechallenges = provider.build_challenges(
        stale=True, stale_algorithm=res_exp.algorithm
    )
    assert "stale=true" not in rechallenges[0]
    assert "stale=true" in rechallenges[1]

    expired_bad = _build_auth_creds(
        md5_chal, username="alice", password="wrong", method="GET", uri="/"
    )
    res_bad = await provider.authenticate("GET", "/", expired_bad)
    assert res_bad.user_id is None
    assert res_bad.stale is False

    now[0] = 90.0
    future_creds = _build_auth_creds(
        sha_chal, username="alice", password="secret", method="GET", uri="/"
    )
    res_future = await provider.authenticate("GET", "/", future_creds)
    assert res_future.user_id is None
    assert res_future.stale is False


async def test_digest_out_of_order_eviction_does_not_poison_tracked_lower_seq() -> None:
    """Evicting a newer-seq nonce does not poison a lower-seq nonce subsequently tracked."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        max_tracked_nonces=1,
        clock=lambda: 50.0,
    )
    chal1 = provider.build_challenges()[0]
    chal2 = provider.build_challenges()[0]
    creds2 = _build_auth_creds(
        chal2, username="alice", password="secret", method="GET", uri="/"
    )
    creds1 = _build_auth_creds(
        chal1, username="alice", password="secret", method="GET", uri="/"
    )
    creds1_next = _build_auth_creds(
        chal1, username="alice", password="secret", method="GET", uri="/", nc="00000002"
    )

    assert (await provider.authenticate("GET", "/", creds2)).user_id == "alice"
    assert (await provider.authenticate("GET", "/", creds1)).user_id == "alice"
    assert (await provider.authenticate("GET", "/", creds1_next)).user_id == "alice"


async def test_digest_eviction_watermark_does_not_poison_same_tick_nonce() -> None:
    """Evicting the oldest nonce on a frozen clock leaves sibling nonces minted in the same tick active."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        max_tracked_nonces=1,
        clock=lambda: 50.0,
    )
    chal1 = provider.build_challenges()[0]
    chal2 = provider.build_challenges()[0]
    creds1 = _build_auth_creds(
        chal1, username="alice", password="secret", method="GET", uri="/"
    )
    creds2 = _build_auth_creds(
        chal2, username="alice", password="secret", method="GET", uri="/"
    )

    assert (await provider.authenticate("GET", "/", creds1)).user_id == "alice"
    assert (await provider.authenticate("GET", "/", creds2)).user_id == "alice"

    evicted_res = await provider.authenticate("GET", "/", creds1)
    assert evicted_res.user_id is None
    assert evicted_res.stale is True

    creds2_next = _build_auth_creds(
        chal2, username="alice", password="secret", method="GET", uri="/", nc="00000002"
    )
    assert (await provider.authenticate("GET", "/", creds2_next)).user_id == "alice"


def test_dict_digest_verifier_rejects_nfc_collision() -> None:
    """Distinct keys normalizing to the same NFC username raise ValueError."""
    with pytest.raises(ValueError, match="Duplicate Digest username"):
        dict_digest_verifier(
            {"j\u00e9r\u00f4me": "p1", "je\u0301ro\u0302me": "p2"},
            realm="R",
        )


@pytest.mark.parametrize(
    "bad_username_star",
    [
        "ISO-8859-1''alice",
        "UTF-8''bad%2",
        "UTF-8''bad%ZZ",
        "UTF-8''null%00byte",
        "UTF-8''has%3Acolon",
        "UTF-8''%FF%FE",
        "UTF-8''%20%20",
        "\"UTF-8''alice\"",
    ],
    ids=[
        "non-utf8",
        "truncated-pct",
        "invalid-hex",
        "nul-byte",
        "colon",
        "invalid-utf8",
        "whitespace-only",
        "quoted-username-star",
    ],
)
async def test_digest_rejects_malformed_username_star(bad_username_star: str) -> None:
    """Malformed RFC 5987 username* values are rejected."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        clock=lambda: 50.0,
    )
    chal = provider.build_challenges()[0]
    parsed = parse_www_authenticate([chal])[0].params
    creds = (
        f"username*={bad_username_star}, "
        f'realm="R", nonce="{parsed["nonce"]}", uri="/", '
        f'algorithm=SHA-256, qop=auth, nc=00000001, cnonce="c1", '
        f'response="{"0" * 64}", opaque="{parsed["opaque"]}"'
    )
    assert (await provider.authenticate("GET", "/", creds)).user_id is None


async def test_digest_accepts_username_star_with_language_tag() -> None:
    """RFC 5987 username* with a non-empty language tag (UTF-8'en'...) authenticates."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"j\u00e9r\u00f4me": "secret"}, realm="R"),
        realm="R",
        clock=lambda: 50.0,
    )
    chal = provider.build_challenges()[0]
    base_creds = _build_auth_creds(
        chal, username="j\u00e9r\u00f4me", password="secret", method="GET", uri="/"
    )
    creds = base_creds.replace(
        'username="j\u00e9r\u00f4me"', "username*=UTF-8'fr'j%C3%A9r%C3%B4me"
    )
    res = await provider.authenticate("GET", "/", creds)
    assert res.user_id == "j\u00e9r\u00f4me"


async def test_digest_rejects_non_ascii_cnonce() -> None:
    """Non-ASCII cnonce is rejected per RFC 7616 §3.4."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        clock=lambda: 50.0,
    )
    chal = provider.build_challenges()[0]
    creds = _build_auth_creds(
        chal,
        username="alice",
        password="secret",
        method="GET",
        uri="/",
        cnonce="c\u00e9nonce",
    )
    assert (await provider.authenticate("GET", "/", creds)).user_id is None


async def test_digest_userhash_unknown_expired_never_sets_stale() -> None:
    """Unknown hashed username with expired nonce never leaks stale=true."""
    clock_box = [100.0]
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        nonce_ttl_seconds=60.0,
        clock=lambda: clock_box[0],
    )
    chal = provider.build_challenges()[0]
    assert "userhash=true" in chal
    clock_box[0] = 200.0
    creds = (
        _build_auth_creds(
            chal, username="0" * 64, password="secret", method="GET", uri="/"
        )
        + ", userhash=true"
    )
    res = await provider.authenticate("GET", "/", creds)
    assert res.user_id is None
    assert res.stale is False


async def test_digest_authentication_info_emitted_on_get_and_head_stream_response() -> (
    None
):
    """Authentication-Info is attached to GET/HEAD StreamResponse and omitted on 404."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="R"),
        realm="R",
        clock=lambda: 100.0,
    )
    app = create_app(
        MemoryWebDavStore(),
        auth=HttpAuthConfig(digest_provider=provider, realm="R"),
    )
    async with TestClient(TestServer(app)) as client:
        unauth = await client.get("/hello.txt")
        chal = unauth.headers.getall("WWW-Authenticate")[0]

        put_creds = _build_auth_creds(
            chal,
            username="alice",
            password="secret",
            method="PUT",
            uri="/hello.txt",
            nc="00000001",
        )
        put_resp = await client.put(
            "/hello.txt",
            data=b"hello",
            headers={"Authorization": f"Digest {put_creds}"},
        )
        assert put_resp.status == 201
        assert put_resp.headers.get("Authentication-Info") is not None

        get_creds = _build_auth_creds(
            chal,
            username="alice",
            password="secret",
            method="GET",
            uri="/hello.txt",
            nc="00000002",
        )
        get_resp = await client.get(
            "/hello.txt",
            headers={"Authorization": f"Digest {get_creds}"},
        )
        assert get_resp.status == 200
        assert await get_resp.read() == b"hello"
        assert get_resp.headers.get("Authentication-Info") is not None

        head_creds = _build_auth_creds(
            chal,
            username="alice",
            password="secret",
            method="HEAD",
            uri="/hello.txt",
            nc="00000003",
        )
        head_resp = await client.head(
            "/hello.txt",
            headers={"Authorization": f"Digest {head_creds}"},
        )
        assert head_resp.status == 200
        assert head_resp.headers.get("Authentication-Info") is not None

        miss_creds = _build_auth_creds(
            chal,
            username="alice",
            password="secret",
            method="GET",
            uri="/missing.txt",
            nc="00000004",
        )
        miss_resp = await client.get(
            "/missing.txt",
            headers={"Authorization": f"Digest {miss_creds}"},
        )
        assert miss_resp.status == 404
        assert miss_resp.headers.get("Authentication-Info") is None
