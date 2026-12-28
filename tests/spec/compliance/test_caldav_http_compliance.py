"""Cross-method HTTP error-precedence, unexpected-body 415, and Cache-Control compliance (`I-HTTP-001`..`003`)."""

from __future__ import annotations

import asyncio
import gzip
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.server.auth import dict_basic_verifier

from ..caldav_bridge import CalDavWireBridge
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import ICS_HEADERS, XML_HEADERS, extract_dav_error_tag, make_ics

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)
_BOB = PrincipalInfo(
    user_id="bob",
    principal_path="/principals/bob/",
    calendar_home_path="/",
    email="mailto:bob@example.com",
    display_name="Bob",
)
_STRICT_AUTH = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({"alice": "secret", "bob": "pw"}),
    allow_anonymous=False,
    require_tls_for_basic=False,
)
_SAMPLE_ICS = make_ics("http-1@example.com", "HTTP Matrix")
_LOCKED_ICS = make_ics("http-locked@example.com", "Locked Event")
_PROPFIND_DISPLAYNAME = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>'
)
_PROPPATCH_NOTE = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:http">'
    b"<D:set><D:prop><X:note>val</X:note></D:prop></D:set>"
    b"</D:propertyupdate>"
)
_LOCK_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>'
    b"<D:locktype><D:write/></D:locktype></D:lockinfo>"
)
_ACL_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/principals/alice/</D:href>'
    b"</D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace></D:acl>"
)
_CALENDAR_QUERY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
    b"</C:calendar-query>"
)
_CALENDAR_MULTIGET = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:prop><D:getetag/></D:prop><D:href>/cal/ev.ics</D:href></C:calendar-multiget>"
)
_SYNC_COLLECTION = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level>'
    b"<D:prop><D:getetag/></D:prop></D:sync-collection>"
)
_EXPAND_PROPERTY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:expand-property xmlns:D="DAV:"><D:property name="current-user-principal"/>'
    b"</D:expand-property>"
)
_ACL_PRINCIPAL_PROP_SET = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl-principal-prop-set xmlns:D="DAV:"><D:prop><D:displayname/></D:prop>'
    b"</D:acl-principal-prop-set>"
)
_PRINCIPAL_MATCH = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-match xmlns:D="DAV:"><D:self/></D:principal-match>'
)
_PRINCIPAL_SEARCH = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-property-search xmlns:D="DAV:">'
    b"<D:property-search><D:prop><D:displayname/></D:prop>"
    b"<D:match>Alice</D:match></D:property-search>"
    b"<D:prop><D:displayname/></D:prop></D:principal-property-search>"
)
_PRINCIPAL_SEARCH_PROP_SET = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-search-property-set xmlns:D="DAV:"/>'
)
_FREE_BUSY_QUERY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b'<C:time-range start="20260715T000000Z" end="20260716T000000Z"/>'
    b"</C:free-busy-query>"
)
_BAD_XML = b"<not-closed"
_GZIP_EMPTY = gzip.compress(b"")
_OVERSIZED_BODY = b"x" * 2048


@dataclass(frozen=True)
class _HttpCase:
    case_id: str
    method: str
    path: str
    headers: dict[str, str]
    body: bytes | None
    expected_authorized_status: int


async def _seed_http_world(
    bridge: CalDavWireBridge,
    *,
    headers: dict[str, str],
) -> str:
    assert (await bridge.request("MKCALENDAR", "/cal/", headers=headers)).status == 201
    assert (await bridge.request("MKCOL", "/ord/", headers=headers)).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**headers, **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/locked.ics",
            headers={**headers, **ICS_HEADERS},
            body=_LOCKED_ICS,
        )
    ).status == 201
    lock_resp = await bridge.request(
        "LOCK",
        "/cal/locked.ics",
        headers={**headers, **XML_HEADERS, "Depth": "0"},
        body=_LOCK_BODY,
    )
    assert lock_resp.status == 200
    token = lock_resp.header("Lock-Token")
    assert token is not None
    return token


_AUTH_PRECEDENCE_CASES: tuple[_HttpCase, ...] = (
    # Read / discovery methods
    _HttpCase("options-existing", "OPTIONS", "/cal/ev.ics", {}, None, 200),
    _HttpCase("get-unmapped", "GET", "/cal/missing.ics", {}, None, 404),
    _HttpCase(
        "get-if-match-bad", "GET", "/cal/ev.ics", {"If-Match": '"bad"'}, None, 412
    ),
    _HttpCase("head-unmapped", "HEAD", "/cal/missing.ics", {}, None, 404),
    _HttpCase("propfind-bad-xml", "PROPFIND", "/cal/", XML_HEADERS, _BAD_XML, 400),
    _HttpCase(
        "propfind-bad-depth",
        "PROPFIND",
        "/cal/",
        {**XML_HEADERS, "Depth": "bogus"},
        _PROPFIND_DISPLAYNAME,
        400,
    ),
    _HttpCase(
        "propfind-gzip",
        "PROPFIND",
        "/",
        {**XML_HEADERS, "Content-Encoding": "gzip"},
        _GZIP_EMPTY,
        415,
    ),
    _HttpCase("propfind-413", "PROPFIND", "/cal/", XML_HEADERS, _OVERSIZED_BODY, 413),
    # Mutating methods against locked, unmapped, malformed, conditional, and unexpected-body targets
    _HttpCase(
        "put-content-range",
        "PUT",
        "/cal/locked.ics",
        {**ICS_HEADERS, "Content-Range": "bytes 0-1/2"},
        _SAMPLE_ICS,
        400,
    ),
    _HttpCase(
        "put-gzip",
        "PUT",
        "/cal/locked.ics",
        {**ICS_HEADERS, "Content-Encoding": "gzip"},
        _GZIP_EMPTY,
        415,
    ),
    _HttpCase("put-locked", "PUT", "/cal/locked.ics", ICS_HEADERS, _SAMPLE_ICS, 423),
    _HttpCase(
        "put-if-match-bad",
        "PUT",
        "/cal/ev.ics",
        {**ICS_HEADERS, "If-Match": '"bad"'},
        _SAMPLE_ICS,
        412,
    ),
    _HttpCase("put-root-405", "PUT", "/", ICS_HEADERS, _SAMPLE_ICS, 405),
    _HttpCase("delete-locked", "DELETE", "/cal/locked.ics", {}, None, 423),
    _HttpCase("delete-missing", "DELETE", "/cal/missing.ics", {}, None, 404),
    _HttpCase("delete-body", "DELETE", "/cal/locked.ics", {}, b"unexpected", 415),
    _HttpCase(
        "delete-if-match-bad", "DELETE", "/cal/ev.ics", {"If-Match": '"bad"'}, None, 412
    ),
    _HttpCase("delete-coll-body", "DELETE", "/cal/", {}, b"unexpected", 415),
    _HttpCase("delete-principal-405", "DELETE", "/principals/alice/", {}, None, 405),
    _HttpCase(
        "proppatch-locked",
        "PROPPATCH",
        "/cal/locked.ics",
        XML_HEADERS,
        _PROPPATCH_NOTE,
        423,
    ),
    _HttpCase(
        "proppatch-missing",
        "PROPPATCH",
        "/cal/missing.ics",
        XML_HEADERS,
        _PROPPATCH_NOTE,
        404,
    ),
    _HttpCase(
        "proppatch-root-405", "PROPPATCH", "/", XML_HEADERS, _PROPPATCH_NOTE, 405
    ),
    _HttpCase("mkcol-exists-405", "MKCOL", "/ord/", {}, None, 405),
    _HttpCase("mkcol-missing-parent-409", "MKCOL", "/no-parent/sub/", {}, None, 409),
    _HttpCase("mkcol-body-415", "MKCOL", "/new-ord/", {}, b"unexpected", 415),
    _HttpCase("mkcalendar-exists-403", "MKCALENDAR", "/cal/", {}, None, 403),
    _HttpCase("mkcalendar-nested-403", "MKCALENDAR", "/cal/sub/", {}, None, 403),
    _HttpCase("copy-no-dest-400", "COPY", "/cal/ev.ics", {}, None, 400),
    _HttpCase(
        "copy-body-415",
        "COPY",
        "/cal/ev.ics",
        {"Destination": "/cal/copy.ics"},
        b"unexpected",
        415,
    ),
    _HttpCase(
        "copy-missing-404",
        "COPY",
        "/cal/missing.ics",
        {"Destination": "/cal/copy.ics"},
        None,
        404,
    ),
    _HttpCase(
        "copy-coll-bad-depth-400",
        "COPY",
        "/ord/",
        {"Destination": "/ord2/", "Depth": "1"},
        None,
        400,
    ),
    _HttpCase(
        "copy-coll-body-415",
        "COPY",
        "/ord/",
        {"Destination": "/ord2/"},
        b"unexpected",
        415,
    ),
    _HttpCase("copy-root-403", "COPY", "/", {"Destination": "/ord2/"}, None, 403),
    _HttpCase(
        "copy-principals-403",
        "COPY",
        "/principals/",
        {"Destination": "/ord2/"},
        None,
        403,
    ),
    _HttpCase(
        "copy-principal-403",
        "COPY",
        "/principals/alice/",
        {"Destination": "/ord2/"},
        None,
        403,
    ),
    _HttpCase(
        "copy-principal-unmapped-403",
        "COPY",
        "/principals/nonexistent/",
        {"Destination": "/ord2/"},
        None,
        403,
    ),
    _HttpCase("move-no-dest-400", "MOVE", "/cal/ev.ics", {}, None, 400),
    _HttpCase(
        "move-body-415",
        "MOVE",
        "/cal/ev.ics",
        {"Destination": "/cal/moved.ics"},
        b"unexpected",
        415,
    ),
    _HttpCase(
        "move-locked-423",
        "MOVE",
        "/cal/locked.ics",
        {"Destination": "/cal/moved.ics"},
        None,
        423,
    ),
    _HttpCase(
        "move-coll-body-415",
        "MOVE",
        "/ord/",
        {"Destination": "/ord2/"},
        b"unexpected",
        415,
    ),
    _HttpCase("move-root-403", "MOVE", "/", {"Destination": "/ord2/"}, None, 403),
    _HttpCase(
        "move-principals-403",
        "MOVE",
        "/principals/",
        {"Destination": "/ord2/"},
        None,
        403,
    ),
    _HttpCase(
        "move-principal-403",
        "MOVE",
        "/principals/alice/",
        {"Destination": "/ord2/"},
        None,
        403,
    ),
    _HttpCase(
        "move-principal-unmapped-403",
        "MOVE",
        "/principals/nonexistent/",
        {"Destination": "/ord2/"},
        None,
        403,
    ),
    _HttpCase(
        "lock-bad-depth-400",
        "LOCK",
        "/cal/ev.ics",
        {**XML_HEADERS, "Depth": "1"},
        _LOCK_BODY,
        400,
    ),
    _HttpCase("lock-bad-xml-400", "LOCK", "/cal/ev.ics", XML_HEADERS, _BAD_XML, 400),
    _HttpCase(
        "lock-gzip-415",
        "LOCK",
        "/cal/ev.ics",
        {**XML_HEADERS, "Content-Encoding": "gzip"},
        _GZIP_EMPTY,
        415,
    ),
    _HttpCase("lock-413", "LOCK", "/cal/ev.ics", XML_HEADERS, _OVERSIZED_BODY, 413),
    _HttpCase("lock-refresh-no-if-400", "LOCK", "/cal/locked.ics", {}, b"", 400),
    _HttpCase(
        "lock-refresh-bad-token-412",
        "LOCK",
        "/cal/locked.ics",
        {"If": "(<urn:uuid:00000000-0000-0000-0000-000000000000>)"},
        b"",
        412,
    ),
    _HttpCase("unlock-no-token-400", "UNLOCK", "/cal/locked.ics", {}, None, 400),
    _HttpCase("unlock-body-415", "UNLOCK", "/cal/locked.ics", {}, b"unexpected", 415),
    _HttpCase(
        "unlock-wrong-token-409",
        "UNLOCK",
        "/cal/locked.ics",
        {"Lock-Token": "<urn:uuid:00000000-0000-0000-0000-000000000000>"},
        None,
        409,
    ),
    _HttpCase(
        "acl-missing-404", "ACL", "/cal/missing.ics", XML_HEADERS, _ACL_BODY, 404
    ),
    _HttpCase("acl-locked-423", "ACL", "/cal/locked.ics", XML_HEADERS, _ACL_BODY, 423),
    # REPORT variants
    _HttpCase("report-empty-400", "REPORT", "/cal/", XML_HEADERS, b"", 400),
    _HttpCase("report-bad-xml-400", "REPORT", "/cal/", XML_HEADERS, _BAD_XML, 400),
    _HttpCase(
        "report-gzip-415",
        "REPORT",
        "/cal/",
        {**XML_HEADERS, "Content-Encoding": "gzip"},
        _GZIP_EMPTY,
        415,
    ),
    _HttpCase("report-413", "REPORT", "/cal/", XML_HEADERS, _OVERSIZED_BODY, 413),
    _HttpCase(
        "report-unknown-403",
        "REPORT",
        "/cal/",
        XML_HEADERS,
        b'<X:nope xmlns:X="urn:example:http"/>',
        403,
    ),
    _HttpCase(
        "report-calquery-bad-depth",
        "REPORT",
        "/cal/",
        {**XML_HEADERS, "Depth": "bad"},
        _CALENDAR_QUERY,
        400,
    ),
    _HttpCase(
        "report-multiget-bad-xml",
        "REPORT",
        "/cal/",
        XML_HEADERS,
        b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav"/>',
        400,
    ),
    _HttpCase(
        "report-sync-bad-depth",
        "REPORT",
        "/cal/",
        {**XML_HEADERS, "Depth": "1"},
        _SYNC_COLLECTION,
        400,
    ),
    _HttpCase(
        "report-expand-bad-depth",
        "REPORT",
        "/cal/",
        {**XML_HEADERS, "Depth": "bad"},
        _EXPAND_PROPERTY,
        400,
    ),
    _HttpCase(
        "report-acl-pps-bad-depth",
        "REPORT",
        "/cal/",
        {**XML_HEADERS, "Depth": "1"},
        _ACL_PRINCIPAL_PROP_SET,
        400,
    ),
    _HttpCase(
        "report-principal-match-bad-depth",
        "REPORT",
        "/cal/",
        {**XML_HEADERS, "Depth": "1"},
        _PRINCIPAL_MATCH,
        400,
    ),
    _HttpCase(
        "report-principal-search-bad-depth",
        "REPORT",
        "/cal/",
        {**XML_HEADERS, "Depth": "1"},
        _PRINCIPAL_SEARCH,
        400,
    ),
    _HttpCase(
        "report-principal-spset-bad-depth",
        "REPORT",
        "/cal/",
        {**XML_HEADERS, "Depth": "1"},
        _PRINCIPAL_SEARCH_PROP_SET,
        400,
    ),
)

_AUTHORIZED_SKIP_IDS = frozenset({"mkcalendar-nested-403", "report-unknown-403"})
_AUTHORIZED_CASES: tuple[_HttpCase, ...] = tuple(
    case for case in _AUTH_PRECEDENCE_CASES if case.case_id not in _AUTHORIZED_SKIP_IDS
)
_ANON_AUTH = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({"alice": "secret"}),
    allow_anonymous=True,
    require_tls_for_basic=False,
)
_READ_ONLY_ACL_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl xmlns:D="DAV:">'
    b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
    b"</D:acl>"
)
_ANON_READ_ACL_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl xmlns:D="DAV:">'
    b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    b"<D:ace><D:principal><D:unauthenticated/></D:principal>"
    b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
    b"</D:acl>"
)
_PROPFIND_ACL = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>'
)
_EXPAND_ACL = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:expand-property xmlns:D="DAV:"><D:property name="acl"/></D:expand-property>'
)


def _extract_content_length(header_bytes: bytes) -> int:
    for line in header_bytes.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            return int(line.split(b":", 1)[1].strip())
    return 0


@pytest.mark.spec_invariant("I-HTTP-001")
async def test_i_http_001_unauthenticated_returns_401_across_methods(
    spec_policy: PolicyConfig,
) -> None:
    """I-HTTP-001: unauthenticated requests return 401 with WWW-Authenticate and no-store."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        store,
        principal_store=ps,
        auth=_STRICT_AUTH,
        owner_href=_ALICE.principal_path,
        client_max_size=1024,
    )
    async with CalDavWireBridge(app=app) as bridge:
        await _seed_http_world(
            bridge, headers={"Authorization": "Basic YWxpY2U6c2VjcmV0"}
        )
        for case in (
            *_AUTH_PRECEDENCE_CASES,
            _HttpCase(
                "report-freebusy", "REPORT", "/cal/", XML_HEADERS, _FREE_BUSY_QUERY, 200
            ),
        ):
            resp = await bridge.request(
                case.method, case.path, headers=case.headers, body=case.body
            )
            assert (
                evaluate_raw(
                    "http_auth_precedence",
                    policy=spec_policy,
                    operation={"kind": "unauthenticated", "method": case.method},
                    response={
                        "status": resp.status,
                        "www_authenticate": resp.header("WWW-Authenticate"),
                        "cache_control": resp.header("Cache-Control"),
                    },
                )
                == []
            ), case.case_id


@pytest.mark.spec_invariant("I-HTTP-001")
async def test_i_http_001_unauthorized_acl_precedence_and_authorized_controls(
    spec_policy: PolicyConfig,
) -> None:
    """I-HTTP-001: unauthorized callers get 403 <DAV:need-privileges/> before non-auth errors."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        store,
        principal_store=ps,
        auth=_STRICT_AUTH,
        owner_href=_ALICE.principal_path,
        client_max_size=1024,
    )
    alice_h = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}
    bob_h = {"Authorization": "Basic Ym9iOnB3"}
    async with CalDavWireBridge(app=app) as bridge:
        await _seed_http_world(bridge, headers=alice_h)
        for case in _AUTH_PRECEDENCE_CASES:
            denied = await bridge.request(
                case.method,
                case.path,
                headers={**bob_h, **case.headers},
                body=case.body,
            )
            assert (
                evaluate_raw(
                    "http_auth_precedence",
                    policy=spec_policy,
                    operation={"kind": "unauthorized", "method": case.method},
                    response={
                        "status": denied.status,
                        "body": denied.body.decode("utf-8", errors="replace"),
                    },
                )
                == []
            ), case.case_id
        ok_bodies: dict[str, bytes] = {}
        for case in _AUTHORIZED_CASES:
            ok = await bridge.request(
                case.method,
                case.path,
                headers={**alice_h, **case.headers},
                body=case.body,
            )
            ok_bodies[case.case_id] = ok.body
            assert (
                evaluate_raw(
                    "http_auth_precedence",
                    policy=spec_policy,
                    operation={
                        "kind": "authorized",
                        "method": case.method,
                        "expected_status": case.expected_authorized_status,
                    },
                    response={"status": ok.status},
                )
                == []
            ), case.case_id
        # Guard against auth regressions masking the authorized 403 precondition check.
        assert (
            extract_dav_error_tag(ok_bodies["mkcalendar-exists-403"])
            == "{DAV:}resource-must-be-null"
        )


@pytest.mark.spec_invariant("I-HTTP-001")
async def test_i_http_001_partial_privilege_read_without_read_acl(
    spec_policy: PolicyConfig,
) -> None:
    """I-HTTP-001: DAV:read without DAV:read-acl still returns 403 <DAV:need-privileges/>."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        store,
        principal_store=ps,
        auth=_STRICT_AUTH,
        owner_href=_ALICE.principal_path,
    )
    alice_h = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}
    bob_h = {"Authorization": "Basic Ym9iOnB3"}
    async with CalDavWireBridge(app=app) as bridge:
        await _seed_http_world(bridge, headers=alice_h)
        assert (
            await bridge.request(
                "ACL",
                "/cal/",
                headers={**alice_h, **XML_HEADERS},
                body=_READ_ONLY_ACL_BODY,
            )
        ).status == 200
        for method, extra, body in (
            ("PROPFIND", {"Depth": "0"}, _PROPFIND_ACL),
            ("REPORT", {"Depth": "0"}, _ACL_PRINCIPAL_PROP_SET),
            ("REPORT", {"Depth": "0"}, _EXPAND_ACL),
        ):
            denied = await bridge.request(
                method, "/cal/", headers={**bob_h, **XML_HEADERS, **extra}, body=body
            )
            assert (
                evaluate_raw(
                    "http_auth_precedence",
                    policy=spec_policy,
                    operation={"kind": "unauthorized", "method": method},
                    response={
                        "status": denied.status,
                        "body": denied.body.decode("utf-8", errors="replace"),
                    },
                )
                == []
            ), (method, body)


@pytest.mark.spec_invariant("I-HTTP-001")
async def test_i_http_001_anonymous_propfind_oversized_defers_413_without_bypass(
    spec_policy: PolicyConfig,
) -> None:
    """Anonymous oversized PROPFIND returns 403 without DAV:read and 413 (not 207) with DAV:read."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        store,
        principal_store=ps,
        auth=_ANON_AUTH,
        owner_href=_ALICE.principal_path,
        client_max_size=512,
    )
    alice_h = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request("MKCALENDAR", "/cal/", headers=alice_h)
        ).status == 201
        denied_fixed = await client.request(
            "PROPFIND", "/cal/", headers=XML_HEADERS, data=_OVERSIZED_BODY
        )
        assert (
            evaluate_raw(
                "http_auth_precedence",
                policy=spec_policy,
                operation={"kind": "unauthorized", "method": "PROPFIND"},
                response={
                    "status": denied_fixed.status,
                    "body": await denied_fixed.text(),
                },
            )
            == []
        )
        denied_chunked = await client.request(
            "PROPFIND",
            "/cal/",
            headers=XML_HEADERS,
            data=_chunked_stream((b"x" * 1024,))(),
        )
        assert (
            evaluate_raw(
                "http_auth_precedence",
                policy=spec_policy,
                operation={"kind": "unauthorized", "method": "PROPFIND"},
                response={
                    "status": denied_chunked.status,
                    "body": await denied_chunked.text(),
                },
            )
            == []
        )
        assert (
            await client.request(
                "ACL",
                "/cal/",
                headers={**alice_h, **XML_HEADERS},
                data=_ANON_READ_ACL_BODY,
            )
        ).status == 200
        too_large_fixed = await client.request(
            "PROPFIND", "/cal/", headers=XML_HEADERS, data=_OVERSIZED_BODY
        )
        assert too_large_fixed.status == 413
        too_large_chunked = await client.request(
            "PROPFIND",
            "/cal/",
            headers=XML_HEADERS,
            data=_chunked_stream((b"x" * 1024,))(),
        )
        assert too_large_chunked.status == 413


@pytest.mark.spec_invariant("I-HTTP-001")
async def test_free_busy_query_preserves_404_opacity_for_unauthorized_and_malformed() -> (
    None
):
    """RFC 4791 §7.10: unauthorized callers get 404 (not 403/400) on free-busy-query."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        store,
        principal_store=ps,
        auth=_STRICT_AUTH,
        owner_href=_ALICE.principal_path,
    )
    alice_h = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}
    bob_h = {"Authorization": "Basic Ym9iOnB3"}
    bad_fb = b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"/>'
    async with CalDavWireBridge(app=app) as bridge:
        await _seed_http_world(bridge, headers=alice_h)
        for path, extra, body in (
            ("/cal/", {}, _FREE_BUSY_QUERY),
            ("/cal/", {"Depth": "bogus"}, _FREE_BUSY_QUERY),
            ("/cal/", {}, bad_fb),
            ("/cal/ev.ics", {}, _FREE_BUSY_QUERY),
            ("/cal/ev.ics", {}, bad_fb),
            ("/missing/", {}, _FREE_BUSY_QUERY),
        ):
            resp = await bridge.request(
                "REPORT", path, headers={**bob_h, **XML_HEADERS, **extra}, body=body
            )
            assert resp.status == 404


def _chunked_stream(chunks: tuple[bytes, ...]) -> Callable[[], AsyncIterator[bytes]]:
    async def _gen() -> AsyncIterator[bytes]:
        for chunk in chunks:
            yield chunk

    return _gen


@pytest.mark.spec_invariant("I-HTTP-002")
async def test_i_http_002_unexpected_body_415_and_empty_body_controls(
    spec_policy: PolicyConfig,
) -> None:
    """I-HTTP-002: DELETE, COPY, MOVE, UNLOCK reject unexpected bodies with 415 preserving state."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        store,
        principal_store=ps,
        auth=None,
        default_user="alice",
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        assert (await client.request("MKCOL", "/ord/")).status == 201
        assert (
            await client.request(
                "PUT", "/cal/ev.ics", headers=ICS_HEADERS, data=_SAMPLE_ICS
            )
        ).status == 201
        lock_resp = await client.request(
            "LOCK", "/ord/", headers={**XML_HEADERS, "Depth": "0"}, data=_LOCK_BODY
        )
        assert lock_resp.status == 200
        tok = lock_resp.headers["Lock-Token"]

        cases = (
            ("DELETE", "/cal/ev.ics", {}, b"body"),
            ("DELETE", "/cal/ev.ics", {}, _chunked_stream((b"c",))()),
            ("DELETE", "/cal/ev.ics", {"Content-Encoding": "gzip"}, _GZIP_EMPTY),
            ("DELETE", "/cal/", {}, b"body"),
            ("COPY", "/cal/ev.ics", {"Destination": "/cal/c1.ics"}, b"body"),
            (
                "COPY",
                "/cal/ev.ics",
                {"Destination": "/cal/c1.ics"},
                _chunked_stream((b"c",))(),
            ),
            (
                "COPY",
                "/cal/ev.ics",
                {"Destination": "/cal/c1.ics", "Content-Encoding": "gzip"},
                _GZIP_EMPTY,
            ),
            ("COPY", "/cal/ev.ics", {}, b"body"),
            ("COPY", "/cal/", {"Destination": "/cal-copy/"}, b"body"),
            ("MOVE", "/cal/ev.ics", {"Destination": "/cal/m1.ics"}, b"body"),
            (
                "MOVE",
                "/cal/ev.ics",
                {"Destination": "/cal/m1.ics"},
                _chunked_stream((b"m",))(),
            ),
            (
                "MOVE",
                "/cal/ev.ics",
                {"Destination": "/cal/m1.ics", "Content-Encoding": "gzip"},
                _GZIP_EMPTY,
            ),
            ("MOVE", "/cal/ev.ics", {}, b"body"),
            ("MOVE", "/cal/", {"Destination": "/cal-move/"}, b"body"),
            ("UNLOCK", "/ord/", {"Lock-Token": tok}, b"body"),
            ("UNLOCK", "/ord/", {"Lock-Token": tok}, _chunked_stream((b"x",))()),
            (
                "UNLOCK",
                "/ord/",
                {"Lock-Token": tok, "Content-Encoding": "gzip"},
                _GZIP_EMPTY,
            ),
            ("UNLOCK", "/ord/", {}, b"body"),
        )
        for method, path, headers, body in cases:
            resp = await client.request(method, path, headers=headers, data=body)
            ev_exists = (await client.request("GET", "/cal/ev.ics")).status == 200
            c1_absent = (await client.request("GET", "/cal/c1.ics")).status == 404
            cal_copy_absent = (
                await client.request(
                    "PROPFIND", "/cal-copy/", headers={**XML_HEADERS, "Depth": "0"}
                )
            ).status == 404
            cal_move_absent = (
                await client.request(
                    "PROPFIND", "/cal-move/", headers={**XML_HEADERS, "Depth": "0"}
                )
            ).status == 404
            ord_locked = (
                await client.request(
                    "PROPPATCH", "/ord/", headers=XML_HEADERS, data=_PROPPATCH_NOTE
                )
            ).status == 423
            assert (
                evaluate_raw(
                    "http_unexpected_body_415",
                    policy=spec_policy,
                    operation={"kind": "nonempty_body", "method": method},
                    response={"status": resp.status},
                    after={
                        "state_unchanged": (
                            ev_exists
                            and c1_absent
                            and cal_copy_absent
                            and cal_move_absent
                            and ord_locked
                        )
                    },
                )
                == []
            ), (method, path, headers)

        assert (await client.request("MKCALENDAR", "/cal2/")).status == 201
        empty_controls = (
            (
                "COPY",
                "/cal/ev.ics",
                {"Destination": "/cal2/c1.ics"},
                _chunked_stream(())(),
                201,
            ),
            (
                "MOVE",
                "/cal2/c1.ics",
                {"Destination": "/cal2/m1.ics"},
                _chunked_stream(())(),
                201,
            ),
            ("DELETE", "/cal2/m1.ics", {}, _chunked_stream(())(), 204),
            ("UNLOCK", "/ord/", {"Lock-Token": tok}, _chunked_stream(())(), 204),
        )
        for method, path, headers, body, expected in empty_controls:
            resp = await client.request(method, path, headers=headers, data=body)
            assert (
                evaluate_raw(
                    "http_unexpected_body_415",
                    policy=spec_policy,
                    operation={
                        "kind": "empty_body",
                        "method": method,
                        "expected_status": expected,
                    },
                    response={"status": resp.status},
                )
                == []
            ), (method, path)


@pytest.mark.spec_invariant("I-HTTP-002")
@pytest.mark.parametrize(
    "delete_request",
    [
        (
            b"DELETE /missing.ics HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Length: 4\r\nConnection: keep-alive\r\n\r\nbody"
        ),
        (
            b"DELETE /missing.ics HTTP/1.1\r\nHost: localhost\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
            b"4\r\nbody\r\n0\r\n\r\n"
        ),
    ],
    ids=["fixed-length", "chunked"],
)
async def test_delete_415_raw_http_keep_alive_connection_stays_usable(
    delete_request: bytes,
) -> None:
    """HTTP/1.1 keep-alive connection stays open across a 415 rejection and serves the next GET."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        store,
        principal_store=ps,
        auth=None,
        default_user="alice",
        owner_href=_ALICE.principal_path,
    )
    server = TestServer(app)
    await server.start_server()
    try:
        reader, writer = await asyncio.open_connection(server.host, server.port)
        try:
            writer.write(delete_request)
            await writer.drain()
            first_head = await reader.readuntil(b"\r\n\r\n")
            assert first_head.startswith(b"HTTP/1.1 415")
            assert b"connection: close" not in first_head.lower()
            await reader.readexactly(_extract_content_length(first_head))
            writer.write(
                b"GET /missing.ics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            await writer.drain()
            rest = await reader.read()
            assert rest.startswith(b"HTTP/1.1 404")
        finally:
            writer.close()
            await writer.wait_closed()
    finally:
        await server.close()


@pytest.mark.spec_invariant("I-HTTP-003")
async def test_i_http_003_non_cacheable_headers_across_methods_and_statuses(
    spec_policy: PolicyConfig,
) -> None:
    """I-HTTP-003: COPY, MOVE, PROPPATCH, MKCOL, LOCK, UNLOCK, MKCALENDAR emit Cache-Control."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        store,
        principal_store=ps,
        auth=_STRICT_AUTH,
        owner_href=_ALICE.principal_path,
        client_max_size=1024,
    )
    alice_h = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}
    bob_h = {"Authorization": "Basic Ym9iOnB3"}
    async with CalDavWireBridge(app=app) as bridge:
        tok = await _seed_http_world(bridge, headers=alice_h)
        assert (
            await bridge.request("MKCALENDAR", "/cal2/", headers=alice_h)
        ).status == 201
        # Single-resource & collection COPY/MOVE, PROPPATCH, MKCOL, LOCK, UNLOCK (2xx/4xx/207)
        non_cacheable_requests = (
            ("COPY", "/cal/ev.ics", {**alice_h, "Destination": "/cal2/c.ics"}, None),
            ("COPY", "/cal/ev.ics", {**alice_h, "Destination": "/cal2/c.ics"}, None),
            (
                "COPY",
                "/cal/ev.ics",
                {**alice_h, "Destination": "/cal2/c.ics", "Overwrite": "F"},
                None,
            ),
            ("COPY", "/cal/ev.ics", alice_h, None),
            ("COPY", "/cal/ev.ics", {"Destination": "/cal2/c2.ics"}, None),
            ("COPY", "/cal/ev.ics", {**bob_h, "Destination": "/cal2/c2.ics"}, None),
            (
                "COPY",
                "/cal/missing.ics",
                {**alice_h, "Destination": "/cal2/c2.ics"},
                None,
            ),
            (
                "COPY",
                "/cal/ev.ics",
                {**alice_h, "Destination": "/cal/locked.ics"},
                None,
            ),
            (
                "COPY",
                "/cal/ev.ics",
                {**alice_h, "Destination": "/cal2/c2.ics"},
                b"body",
            ),
            ("COPY", "/", {**alice_h, "Destination": "/ord2/"}, None),
            ("COPY", "/principals/alice/", {**alice_h, "Destination": "/ord2/"}, None),
            ("COPY", "/.well-known/caldav", {**alice_h, "Destination": "/ord2/"}, None),
            ("MOVE", "/cal2/c.ics", {**alice_h, "Destination": "/cal2/m.ics"}, None),
            ("MOVE", "/cal2/m.ics", {**alice_h, "Destination": "/cal/ev.ics"}, None),
            ("MOVE", "/cal/ev.ics", {**alice_h, "Destination": "/missing/m.ics"}, None),
            (
                "MOVE",
                "/cal/missing.ics",
                {**alice_h, "Destination": "/cal2/m2.ics"},
                None,
            ),
            (
                "MOVE",
                "/cal/locked.ics",
                {**alice_h, "Destination": "/cal2/m2.ics"},
                None,
            ),
            ("MOVE", "/cal/ev.ics", {"Destination": "/cal2/m2.ics"}, None),
            ("MOVE", "/cal/ev.ics", {**bob_h, "Destination": "/cal2/m2.ics"}, None),
            (
                "MOVE",
                "/cal/ev.ics",
                {**alice_h, "Destination": "/cal2/m2.ics"},
                b"body",
            ),
            ("MOVE", "/", {**alice_h, "Destination": "/ord2/"}, None),
            ("PROPPATCH", "/cal/", {**alice_h, **XML_HEADERS}, _PROPPATCH_NOTE),
            ("PROPPATCH", "/cal/ev.ics", {**alice_h, **XML_HEADERS}, _PROPPATCH_NOTE),
            ("PROPPATCH", "/cal/", XML_HEADERS, _PROPPATCH_NOTE),
            ("PROPPATCH", "/cal/", {**bob_h, **XML_HEADERS}, _PROPPATCH_NOTE),
            ("PROPPATCH", "/", {**alice_h, **XML_HEADERS}, _PROPPATCH_NOTE),
            ("PROPPATCH", "/cal/", {**alice_h, **XML_HEADERS}, _OVERSIZED_BODY),
            ("MKCOL", "/ord-new/", alice_h, None),
            ("MKCOL", "/ord-new/", alice_h, None),
            ("MKCOL", "/no-parent/ord-new/", alice_h, None),
            ("MKCOL", "/ord-new2/", {}, None),
            ("MKCOL", "/ord-new2/", alice_h, b"body"),
            ("LOCK", "/ord/", {**alice_h, **XML_HEADERS, "Depth": "0"}, _LOCK_BODY),
            ("LOCK", "/ord/", {**alice_h, **XML_HEADERS, "Depth": "1"}, _LOCK_BODY),
            ("LOCK", "/ord/", {**bob_h, **XML_HEADERS, "Depth": "0"}, _LOCK_BODY),
            (
                "LOCK",
                "/missing/leaf.ics",
                {**alice_h, **XML_HEADERS, "Depth": "0"},
                _LOCK_BODY,
            ),
            (
                "LOCK",
                "/ord/",
                {
                    **alice_h,
                    **XML_HEADERS,
                    "If": "(<urn:uuid:00000000-0000-0000-0000-000000000000>)",
                },
                b"",
            ),
            (
                "LOCK",
                "/ord/",
                {**alice_h, **XML_HEADERS, "Content-Encoding": "gzip"},
                _GZIP_EMPTY,
            ),
            (
                "LOCK",
                "/cal/locked.ics",
                {**alice_h, **XML_HEADERS, "Depth": "0"},
                _LOCK_BODY,
            ),
            ("LOCK", "/ord/", XML_HEADERS, _LOCK_BODY),
            ("LOCK", "/ord/", {**alice_h, **XML_HEADERS}, _OVERSIZED_BODY),
            ("UNLOCK", "/cal/locked.ics", {**alice_h, "Lock-Token": tok}, b"body"),
            ("UNLOCK", "/cal/locked.ics", alice_h, None),
            ("UNLOCK", "/cal/locked.ics", {**bob_h, "Lock-Token": tok}, None),
            ("UNLOCK", "/cal/ev.ics", {**alice_h, "Lock-Token": tok}, None),
            ("UNLOCK", "/cal/locked.ics", {"Lock-Token": tok}, None),
            ("UNLOCK", "/cal/locked.ics", {**alice_h, "Lock-Token": tok}, None),
        )
        for method, path, headers, body in non_cacheable_requests:
            resp = await bridge.request(method, path, headers=headers, body=body)
            assert (
                evaluate_raw(
                    "http_non_cacheable_header",
                    policy=spec_policy,
                    operation={"kind": "non_cacheable_method", "method": method},
                    response={
                        "status": resp.status,
                        "cache_control": resp.header("Cache-Control"),
                    },
                )
                == []
            ), (method, path, resp.status)

        mkcal_requests = (
            ("/cal-new/", alice_h, None),
            ("/cal-new/", {}, None),
            ("/cal-new/", bob_h, None),
            ("/cal-new/", alice_h, None),
            ("/cal-new/", {**alice_h, **XML_HEADERS}, _OVERSIZED_BODY),
        )
        for path, headers, body in mkcal_requests:
            resp = await bridge.request("MKCALENDAR", path, headers=headers, body=body)
            assert (
                evaluate_raw(
                    "http_non_cacheable_header",
                    policy=spec_policy,
                    operation={"kind": "mkcalendar_no_cache", "method": "MKCALENDAR"},
                    response={
                        "status": resp.status,
                        "cache_control": resp.header("Cache-Control"),
                    },
                )
                == []
            ), (path, resp.status)
