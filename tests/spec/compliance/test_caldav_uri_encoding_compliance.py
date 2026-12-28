"""Live wire compliance suite for `I-URI-001` (RFC 4918 §8.3 / RFC 3986 percent-encoding)."""

from __future__ import annotations

import asyncio
import xml.etree.ElementTree as ET

import pytest
from aiohttp import web

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.engine.acl import AccessControlEntry, serialize_acl
from icaldav.webdav.protocol import DAV, DavPrivilege
from icaldav.webdav.server.access import USER_REQUEST_KEY
from icaldav.webdav.store.types import PropertyTag

from ..caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from ..conftest import ANON_AUTH
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import ICS_HEADERS, XML_HEADERS, make_ics

_PROPFIND_ETAG = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>'
)
_CALENDAR_QUERY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:prop><D:getetag/></D:prop>"
    b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
    b"</C:calendar-query>"
)
_LOCK_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:">'
    b"<D:lockscope><D:exclusive/></D:lockscope>"
    b"<D:locktype><D:write/></D:locktype>"
    b"</D:lockinfo>"
)
_EXPAND_DISPLAYNAME = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:expand-property xmlns:D="DAV:">'
    b'<D:property name="getetag"/>'
    b"</D:expand-property>"
)


@web.middleware
async def _user_mw(request: web.Request, handler):
    if user := request.headers.get("X-Test-User"):
        request[USER_REQUEST_KEY] = user
    return await handler(request)


def _multiget_xml(hrefs: list[str]) -> bytes:
    items = "".join(f"<D:href>{h}</D:href>" for h in hrefs)
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop><D:getetag/></D:prop>{items}</C:calendar-multiget>"
    ).encode()


def _sync_xml(token: str = "") -> bytes:
    tok_xml = f"<D:sync-token>{token}</D:sync-token>" if token else "<D:sync-token/>"
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:sync-collection xmlns:D="DAV:">'
        f"{tok_xml}<D:sync-level>1</D:sync-level>"
        "<D:prop><D:getetag/></D:prop></D:sync-collection>"
    ).encode()


@pytest.mark.spec_invariant("I-URI-001")
@pytest.mark.parametrize(
    ("put_path", "expected_href", "expected_decoded", "wrong_path"),
    [
        (
            "/calendar%202/2_2%20a.ics",
            "/calendar%202/2_2%20a.ics",
            "/calendar 2/2_2 a.ics",
            "/calendar%202/2_2%2520a.ics",
        ),
        (
            "/calendar%202/3%2520a.ics",
            "/calendar%202/3%2520a.ics",
            "/calendar 2/3%20a.ics",
            "/calendar%202/3%20a.ics",
        ),
        (
            "/calendar%202/q%3F1.ics",
            "/calendar%202/q%3F1.ics",
            "/calendar 2/q?1.ics",
            "/calendar%202/q",
        ),
        (
            "/calendar%202/h%231.ics",
            "/calendar%202/h%231.ics",
            "/calendar 2/h#1.ics",
            "/calendar%202/h",
        ),
        (
            "/calendar%202/item-%C3%A9.ics",
            "/calendar%202/item-%C3%A9.ics",
            "/calendar 2/item-é.ics",
            "/calendar%202/item-e.ics",
        ),
    ],
    ids=["space", "double-encoded-percent", "question-mark", "hash", "utf8"],
)
async def test_i_uri_001_put_get_propfind_proppatch_lock_expand_roundtrip(
    bridge: CalDavWireBridge,
    put_path: str,
    expected_href: str,
    expected_decoded: str,
    wrong_path: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-URI-001: single-decode ingress and canonical percent-encoded egress across methods."""
    assert (await bridge.request("MKCALENDAR", "/calendar%202/")).status == 201
    assert (
        await bridge.request(
            "PUT", put_path, headers=ICS_HEADERS, body=make_ics("uri-rt-1", "Roundtrip")
        )
    ).status == 201
    assert (await bridge.request("GET", put_path)).status == 200
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={"expected_status": 404},
            response={"status": (await bridge.request("GET", wrong_path)).status},
        )
        == []
    )

    pf = await bridge.request(
        "PROPFIND",
        put_path,
        headers={"Depth": "0", **XML_HEADERS},
        body=_PROPFIND_ETAG,
    )
    pf_ms = parse_multistatus_verbatim(pf.body)
    assert len(pf_ms.entries) == 1
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 207,
                "expected_href": expected_href,
                "expected_decoded": expected_decoded,
                "expected_prefix": "/calendar%202/",
            },
            response={"status": pf.status, "href": pf_ms.entries[0].href},
        )
        == []
    )

    exp = await bridge.request(
        "REPORT",
        put_path,
        headers={"Depth": "0", **XML_HEADERS},
        body=_EXPAND_DISPLAYNAME,
    )
    exp_ms = parse_multistatus_verbatim(exp.body)
    assert len(exp_ms.entries) == 1
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 207,
                "expected_href": expected_href,
                "expected_decoded": expected_decoded,
            },
            response={"status": exp.status, "href": exp_ms.entries[0].href},
        )
        == []
    )

    leaf_mg = await bridge.request(
        "REPORT", put_path, headers=XML_HEADERS, body=_multiget_xml([put_path])
    )
    leaf_ms = parse_multistatus_verbatim(leaf_mg.body)
    assert len(leaf_ms.entries) == 1
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 207,
                "expected_href": expected_href,
                "expected_decoded": expected_decoded,
            },
            response={"status": leaf_mg.status, "href": leaf_ms.entries[0].href},
        )
        == []
    )

    pp = await bridge.request(
        "PROPPATCH",
        put_path,
        headers=XML_HEADERS,
        body=(
            b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
            b'<x:tag xmlns:x="urn:x">v</x:tag></D:prop></D:set></D:propertyupdate>'
        ),
    )
    pp_ms = parse_multistatus_verbatim(pp.body)
    assert len(pp_ms.entries) == 1
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 207,
                "expected_href": expected_href,
                "expected_decoded": expected_decoded,
            },
            response={"status": pp.status, "href": pp_ms.entries[0].href},
        )
        == []
    )

    lk = await bridge.request(
        "LOCK", put_path, headers={"Depth": "0", **XML_HEADERS}, body=_LOCK_BODY
    )
    lockroot = ET.fromstring(lk.body).findtext(".//{DAV:}lockroot/{DAV:}href")
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 200,
                "expected_href": expected_href,
                "expected_decoded": expected_decoded,
            },
            response={"status": lk.status, "href": lockroot},
        )
        == []
    )
    tok = lk.header("Lock-Token")
    assert tok is not None
    # Tagged If header must match single-decoded Resource-Tag.
    assert (
        await bridge.request("GET", put_path, headers={"If": f"<{put_path}> ({tok})"})
    ).status == 200
    assert (
        await bridge.request("UNLOCK", put_path, headers={"Lock-Token": tok})
    ).status == 204


@pytest.mark.spec_invariant("I-URI-001")
async def test_i_uri_001_copy_move_and_reports_preserve_encoding(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-URI-001: COPY/MOVE Destination (relative + absolute), PROPFIND, multiget, query, sync."""
    assert (await bridge.request("MKCALENDAR", "/calendar/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/calendar%202/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/calendar/2_2%20a.ics",
            headers=ICS_HEADERS,
            body=make_ics("u-space", "Space"),
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/calendar/3%2520a.ics",
            headers=ICS_HEADERS,
            body=make_ics("u-pct", "Pct"),
        )
    ).status == 201

    assert (
        await bridge.request(
            "COPY",
            "/calendar/2_2%20a.ics",
            headers={"Destination": "/calendar%202/2_2%20a.ics"},
        )
    ).status == 201
    assert (
        await bridge.request(
            "MOVE",
            "/calendar/3%2520a.ics",
            headers={"Destination": "/calendar%202/3%2520a.ics"},
        )
    ).status == 201
    assert (await bridge.request("GET", "/calendar/3%2520a.ics")).status == 404
    assert (await bridge.request("GET", "/calendar%202/3%2520a.ics")).status == 200
    assert (await bridge.request("GET", "/calendar%202/3%20a.ics")).status == 404

    expected_members = [
        "/calendar%202/2_2%20a.ics",
        "/calendar%202/3%2520a.ics",
    ]

    pf1 = await bridge.request(
        "PROPFIND",
        "/calendar%202/",
        headers={"Depth": "1", **XML_HEADERS},
        body=_PROPFIND_ETAG,
    )
    pf1_ms = parse_multistatus_verbatim(pf1.body)
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 207,
                "expected_hrefs": ["/calendar%202/", *expected_members],
                "expected_prefix": "/calendar%202/",
            },
            response={
                "status": pf1.status,
                "hrefs": [e.href or "" for e in pf1_ms.entries],
            },
        )
        == []
    )

    # Full Multi-Status (found + valid missing, including absolute same-origin) must share one format.
    assert bridge._client is not None
    abs_missing = str(bridge._client.make_url("/calendar%202/abs%20miss.ics"))
    mg = await bridge.request(
        "REPORT",
        "/calendar%202/",
        headers=XML_HEADERS,
        body=_multiget_xml(
            [
                "/calendar%202/2_2%20a.ics",
                "/calendar%202/3%2520a.ics",
                "/calendar%202/3%20a.ics",
                "/calendar%202/3%2520missing.ics",
                "/calendar%202/2_2%20a.ics/",
                abs_missing,
            ]
        ),
    )
    mg_ms = parse_multistatus_verbatim(mg.body)
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 207,
                "expected_hrefs": [
                    *expected_members,
                    "/calendar%202/3%20a.ics",
                    "/calendar%202/3%2520missing.ics",
                    "/calendar%202/2_2%20a.ics/",
                    "/calendar%202/abs%20miss.ics",
                ],
                "expected_prefix": "/calendar%202/",
            },
            response={
                "status": mg.status,
                "hrefs": [e.href or "" for e in mg_ms.entries],
            },
        )
        == []
    )

    # Leaf calendar-multiget preserves %20 and %2520 hrefs without double-decoding.
    for member_href in expected_members:
        leaf_mg = await bridge.request(
            "REPORT",
            member_href,
            headers=XML_HEADERS,
            body=_multiget_xml([member_href]),
        )
        leaf_mg_ms = parse_multistatus_verbatim(leaf_mg.body)
        assert (
            evaluate_raw(
                "uri_percent_encoding_roundtrip",
                policy=spec_policy,
                operation={
                    "expected_status": 207,
                    "expected_hrefs": [member_href],
                    "expected_prefix": "/calendar%202/",
                },
                response={
                    "status": leaf_mg.status,
                    "hrefs": [e.href or "" for e in leaf_mg_ms.entries],
                },
            )
            == []
        )
        assert len(leaf_mg_ms.entries) == 1
        assert not leaf_mg_ms.entries[0].statuses
        assert any(
            ps.status == "HTTP/1.1 200 OK" for ps in leaf_mg_ms.entries[0].propstats
        )

    # Same-origin absolute Destination with raw spaces fails 400 (RFC 3986 / §10.3).
    raw_abs_dest = (
        f"http://{bridge._client.host}:{bridge._client.port}/calendar 2/2_2 a.ics"
    )
    assert (
        await bridge.request(
            "COPY",
            "/calendar%202/2_2%20a.ics",
            headers={"Destination": raw_abs_dest},
        )
    ).status == 400

    # Same-origin absolute Destination with %20 and %2520 decodes properly.
    abs_dest = str(bridge._client.make_url("/calendar%202/abs%20copy%25201.ics"))
    copy_conflict = await bridge.request(
        "COPY", "/calendar%202/2_2%20a.ics", headers={"Destination": abs_dest}
    )
    assert copy_conflict.status == 403
    assert (
        ET.fromstring(copy_conflict.body).findtext(".//{DAV:}href")
        == "/calendar%202/2_2%20a.ics"
    )
    assert (
        await bridge.request(
            "MOVE",
            "/calendar%202/2_2%20a.ics",
            headers={"Destination": abs_dest},
        )
    ).status == 201
    assert (
        await bridge.request("GET", "/calendar%202/abs%20copy%25201.ics")
    ).status == 200
    assert (
        await bridge.request(
            "MOVE",
            "/calendar%202/abs%20copy%25201.ics",
            headers={"Destination": "/calendar%202/2_2%20a.ics"},
        )
    ).status == 201

    cq = await bridge.request(
        "REPORT",
        "/calendar%202/",
        headers={"Depth": "1", **XML_HEADERS},
        body=_CALENDAR_QUERY,
    )
    cq_ms = parse_multistatus_verbatim(cq.body)
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 207,
                "expected_hrefs": expected_members,
                "expected_prefix": "/calendar%202/",
            },
            response={
                "status": cq.status,
                "hrefs": [e.href or "" for e in cq_ms.entries],
            },
        )
        == []
    )

    sync1 = await bridge.request(
        "REPORT", "/calendar%202/", headers=XML_HEADERS, body=_sync_xml()
    )
    sync1_ms = parse_multistatus_verbatim(sync1.body)
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 207,
                "expected_hrefs": expected_members,
                "expected_prefix": "/calendar%202/",
            },
            response={
                "status": sync1.status,
                "hrefs": [e.href or "" for e in sync1_ms.entries],
            },
        )
        == []
    )
    assert sync1_ms.sync_token is not None

    assert (await bridge.request("DELETE", "/calendar%202/3%2520a.ics")).status == 204
    sync2 = await bridge.request(
        "REPORT",
        "/calendar%202/",
        headers=XML_HEADERS,
        body=_sync_xml(sync1_ms.sync_token),
    )
    sync2_ms = parse_multistatus_verbatim(sync2.body)
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 207,
                "expected_hrefs": ["/calendar%202/3%2520a.ics"],
                "expected_prefix": "/calendar%202/",
            },
            response={
                "status": sync2.status,
                "hrefs": [e.href or "" for e in sync2_ms.entries],
            },
        )
        == []
    )
    assert sync2_ms.entries[0].statuses == ("HTTP/1.1 404 Not Found",)

    conflict = await bridge.request(
        "PUT",
        "/calendar%202/dup.ics",
        headers=ICS_HEADERS,
        body=make_ics("u-space", "Dup"),
    )
    assert conflict.status == 403
    conflict_href = ET.fromstring(conflict.body).findtext(".//{DAV:}href")
    assert conflict_href == "/calendar%202/2_2%20a.ics"


@pytest.mark.spec_invariant("I-URI-001")
@pytest.mark.parametrize(
    "bad_href",
    [
        "https://evil.example/calendar%202/2_2%20a.ics",
        "//evil.example/calendar%202/2_2%20a.ics",
        "/calendar%202/q%3F1.ics?bogus=1",
        "/calendar%202/../calendar/2_2%20a.ics",
        "/calendar%202/a%2Fb.ics",
        "/calendar%202/bad%80.ics",
        "/calendar%202/a%00b.ics",
        "/calendar%202/a b.ics",
    ],
    ids=[
        "cross-origin",
        "scheme-relative",
        "query",
        "dot-dot",
        "encoded-slash",
        "bad-utf8",
        "encoded-nul",
        "raw-space",
    ],
)
async def test_i_uri_001_multiget_rejects_invalid_hrefs_with_400(
    bridge: CalDavWireBridge, bad_href: str
) -> None:
    """I-URI-001: collection calendar-multiget rejects malformed/cross-origin hrefs with 400."""
    assert (await bridge.request("MKCALENDAR", "/calendar%202/")).status == 201
    resp = await bridge.request(
        "REPORT",
        "/calendar%202/",
        headers=XML_HEADERS,
        body=_multiget_xml([bad_href]),
    )
    assert resp.status == 400


@pytest.mark.spec_invariant("I-URI-001")
@pytest.mark.parametrize(
    "bad_dest",
    [
        "/calendar%202/a%00b.ics",
        "/calendar%202/a%7Fb.ics",
        "/calendar%202/a%2Fb.ics",
        "/calendar%202/bad%80.ics",
        "/calendar%202/%2e%2e/other.ics",
        "/calendar 2/2_2 a.ics",
    ],
    ids=[
        "encoded-nul",
        "encoded-del",
        "encoded-slash",
        "bad-utf8",
        "encoded-dot-dot",
        "raw-space",
    ],
)
async def test_i_uri_001_destination_rejects_encoded_control_and_traversal(
    bridge: CalDavWireBridge, bad_dest: str
) -> None:
    """I-URI-001: COPY Destination rejects raw spaces, percent-encoded control chars, slashes, and traversal."""
    assert (await bridge.request("MKCALENDAR", "/calendar%202/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/calendar%202/src.ics",
            headers=ICS_HEADERS,
            body=make_ics("dest-sec", "Sec"),
        )
    ).status == 201
    resp = await bridge.request(
        "COPY", "/calendar%202/src.ics", headers={"Destination": bad_dest}
    )
    assert resp.status == 400


@pytest.mark.spec_invariant("I-URI-001")
async def test_i_uri_001_collection_copymove_mkcol_and_root_propfind(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-URI-001: encoded MKCOL, collection COPY/MOVE, and root PROPFIND Depth:1."""
    assert (await bridge.request("MKCOL", "/folder%20one/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal%20src/")).status == 201
    assert (
        await bridge.request(
            "COPY", "/cal%20src/", headers={"Destination": "/cal%20copy/"}
        )
    ).status == 201
    assert (
        await bridge.request(
            "MOVE", "/cal%20src/", headers={"Destination": "/cal%20moved/"}
        )
    ).status == 201

    root_pf = await bridge.request(
        "PROPFIND", "/", headers={"Depth": "1", **XML_HEADERS}, body=_PROPFIND_ETAG
    )
    root_ms = parse_multistatus_verbatim(root_pf.body)
    assert (
        evaluate_raw(
            "uri_percent_encoding_roundtrip",
            policy=spec_policy,
            operation={
                "expected_status": 207,
                "expected_hrefs": [
                    "/",
                    "/cal%20copy/",
                    "/cal%20moved/",
                    "/folder%20one/",
                    "/principals/",
                ],
                "expected_prefix": "/",
            },
            response={
                "status": root_pf.status,
                "hrefs": [e.href or "" for e in root_ms.entries],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-URI-001")
async def test_i_uri_001_acl_encoded_principal_and_need_privileges_href(
    spec_policy: PolicyConfig,
) -> None:
    """I-URI-001: encoded principal ACL grant matches and 403 need-privileges encodes href."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="owner",
                principal_path="/principals/owner/",
                calendar_home_path="/",
                email="mailto:owner@example.com",
                display_name="Owner",
            ),
            PrincipalInfo(
                user_id="alice smith",
                principal_path="/principals/alice smith/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
                display_name="Alice Smith",
            ),
        ]
    )
    app = create_app(
        store,
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href="/principals/owner/",
    )
    app.middlewares.insert(0, _user_mw)
    async with CalDavWireBridge(app=app) as bridge:
        assert (
            await bridge.request(
                "MKCALENDAR", "/cal%202/", headers={"X-Test-User": "owner"}
            )
        ).status == 201
        assert (
            await bridge.request(
                "PUT",
                "/cal%202/3%2520a.ics",
                headers={"X-Test-User": "owner", **ICS_HEADERS},
                body=make_ics("acl-uri-1", "ACL"),
            )
        ).status == 201

        # Anonymous access fails 403 with percent-encoded <DAV:href>.
        denied = await bridge.request("GET", "/cal%202/3%2520a.ics")
        assert denied.status == 403
        assert (
            ET.fromstring(denied.body).findtext(".//{DAV:}resource/{DAV:}href")
            == "/cal%202/3%2520a.ics"
        )

        # Grant DAV:read using percent-encoded principal URL (keeping owner DAV:all).
        acl_body = (
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>/principals/owner/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            b"<D:ace><D:principal><D:href>/principals/alice%20smith/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
            b"</D:acl>"
        )
        assert (
            await bridge.request(
                "ACL",
                "/cal%202/3%2520a.ics",
                headers={"X-Test-User": "owner", **XML_HEADERS},
                body=acl_body,
            )
        ).status == 200
        assert (
            await bridge.request(
                "GET",
                "/cal%202/3%2520a.ics",
                headers={"X-Test-User": "alice smith"},
            )
        ).status == 200

        # PROPFIND DAV:acl preserves percent-encoding on principal href egress.
        acl_pf = await bridge.request(
            "PROPFIND",
            "/cal%202/3%2520a.ics",
            headers={"X-Test-User": "owner", "Depth": "0", **XML_HEADERS},
            body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>',
        )
        assert acl_pf.status == 207
        principal_hrefs = [
            el.text
            for el in ET.fromstring(acl_pf.body).findall(
                ".//{DAV:}principal/{DAV:}href"
            )
        ]
        assert "/principals/alice%20smith/" in principal_hrefs

        # PROPFIND and LOCK/UNLOCK on a principal with spaces round-trip cleanly.
        p_pf = await bridge.request(
            "PROPFIND",
            "/principals/alice%20smith/",
            headers={"X-Test-User": "owner", "Depth": "0", **XML_HEADERS},
            body=_PROPFIND_ETAG,
        )
        p_ms = parse_multistatus_verbatim(p_pf.body)
        assert len(p_ms.entries) == 1
        assert (
            evaluate_raw(
                "uri_percent_encoding_roundtrip",
                policy=spec_policy,
                operation={
                    "expected_status": 207,
                    "expected_href": "/principals/alice%20smith/",
                    "expected_decoded": "/principals/alice smith/",
                },
                response={"status": p_pf.status, "href": p_ms.entries[0].href},
            )
            == []
        )
        p_lk = await bridge.request(
            "LOCK",
            "/principals/alice%20smith/",
            headers={"X-Test-User": "owner", "Depth": "0", **XML_HEADERS},
            body=_LOCK_BODY,
        )
        assert p_lk.status == 200
        assert (
            ET.fromstring(p_lk.body).findtext(".//{DAV:}lockroot/{DAV:}href")
            == "/principals/alice%20smith/"
        )
        p_tok = p_lk.header("Lock-Token")
        assert p_tok is not None
        assert (
            await bridge.request(
                "UNLOCK",
                "/principals/alice%20smith/",
                headers={"X-Test-User": "owner", "Lock-Token": p_tok},
            )
        ).status == 204

        # Encoded /%70rincipals/... prefix must resolve to the principal (never `/`).
        assert (
            await bridge.request(
                "ACL",
                "/",
                headers={"X-Test-User": "owner", **XML_HEADERS},
                body=(
                    b'<D:acl xmlns:D="DAV:"><D:ace>'
                    b"<D:principal><D:all/></D:principal>"
                    b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
                    b"</D:ace></D:acl>"
                ),
            )
        ).status == 200
        assert (
            await bridge.request(
                "ACL",
                "/principals/alice%20smith/",
                headers={"X-Test-User": "owner", **XML_HEADERS},
                body=(
                    b'<D:acl xmlns:D="DAV:">'
                    b"<D:ace><D:principal><D:href>/principals/owner/</D:href></D:principal>"
                    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
                    b"<D:ace><D:principal><D:href>/principals/alice%20smith/</D:href></D:principal>"
                    b"<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>"
                    b"</D:acl>"
                ),
            )
        ).status == 200

        # Send raw HTTP so client-side URL normalization cannot collapse `..` or `%70`.
        assert bridge._client is not None
        for enc_req, expected_code in (
            (
                "PROPFIND /%70rincipals/alice%20smith/ HTTP/1.1\r\n"
                "Host: localhost\r\nX-Test-User: alice smith\r\n"
                "Depth: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                " 403 ",
            ),
            (
                "ACL /%70rincipals/alice%20smith/ HTTP/1.1\r\n"
                "Host: localhost\r\nX-Test-User: owner\r\n"
                "Content-Type: application/xml\r\n"
                f"Content-Length: {len(acl_body)}\r\nConnection: close\r\n\r\n"
                f"{acl_body.decode()}",
                " 200 ",
            ),
        ):
            reader, writer = await asyncio.open_connection(
                bridge._client.host, bridge._client.port
            )
            try:
                writer.write(enc_req.encode("ascii"))
                await writer.drain()
                raw_resp = await reader.read()
            finally:
                writer.close()
                await writer.wait_closed()
            status_line = raw_resp.split(b"\r\n", 1)[0].decode("ascii")
            assert expected_code in status_line, status_line

        # Anonymous PROPFIND / still returns 207 (proving root DAV:all ACL stayed intact),
        # and alice smith can now read her principal (proving ACL targeted the principal).
        assert (
            await bridge.request(
                "PROPFIND",
                "/",
                headers={"Depth": "0", **XML_HEADERS},
                body=_PROPFIND_ETAG,
            )
        ).status == 207
        assert (
            await bridge.request(
                "PROPFIND",
                "/principals/alice%20smith/",
                headers={"X-Test-User": "alice smith", "Depth": "0", **XML_HEADERS},
                body=_PROPFIND_ETAG,
            )
        ).status == 207

        for bad_principal in (
            "/principals/a%2Fb/",
            "/principals/a/../b/",
            "/principals/a%80b/",
            "/principals/a%00b/",
        ):
            for method in ("PROPFIND", "REPORT", "ACL", "LOCK", "UNLOCK"):
                reader, writer = await asyncio.open_connection(
                    bridge._client.host, bridge._client.port
                )
                try:
                    req = (
                        f"{method} {bad_principal} HTTP/1.1\r\n"
                        "Host: localhost\r\nX-Test-User: owner\r\n"
                        "Connection: close\r\n\r\n"
                    )
                    writer.write(req.encode("ascii"))
                    await writer.drain()
                    raw_resp = await reader.read()
                finally:
                    writer.close()
                    await writer.wait_closed()
                status_line = raw_resp.split(b"\r\n", 1)[0].decode("ascii")
                assert (
                    " 400 " in status_line
                ), f"{method} {bad_principal} -> {status_line}"


@pytest.mark.spec_invariant("I-URI-001")
async def test_i_uri_001_acl_isolation_principal_reports_and_expand_property() -> None:
    """Decoded principal hrefs with spaces/?/%20 do not bypass ACLs and expand without double-encoding."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        [
            PrincipalInfo(
                user_id="owner",
                principal_path="/principals/owner/",
                calendar_home_path="/",
                email="mailto:owner@example.com",
                display_name="Owner",
            ),
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
                display_name="Alice",
            ),
            PrincipalInfo(
                user_id="alice_q",
                principal_path="/principals/alice?bob/",
                calendar_home_path="/",
                email="mailto:aliceq@example.com",
                display_name="Alice Query",
            ),
            PrincipalInfo(
                user_id="alice_sp",
                principal_path="/principals/alice smith/",
                calendar_home_path="/",
                email="mailto:alicesp@example.com",
                display_name="Alice Smith",
            ),
            PrincipalInfo(
                user_id="alice_pct",
                principal_path="/principals/alice%20smith/",
                calendar_home_path="/",
                email="mailto:alicepct@example.com",
                display_name="Alice Literal Pct",
            ),
        ]
    )
    app = create_app(
        store,
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href="/principals/alice smith/",
    )
    app.middlewares.insert(0, _user_mw)
    async with CalDavWireBridge(app=app) as bridge:
        assert (
            await bridge.request(
                "MKCALENDAR", "/cal%202/", headers={"X-Test-User": "alice_sp"}
            )
        ).status == 201
        assert (
            await bridge.request(
                "PUT",
                "/cal%202/ev%201.ics",
                headers={"X-Test-User": "alice_sp", **ICS_HEADERS},
                body=make_ics("exp-uri-1", "Expand"),
            )
        ).status == 201

        # Grant DAV:read only to /principals/alice?bob/ and /principals/alice%20smith/ (literal %20).
        acl_body = (
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>/principals/alice%20smith/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            b"<D:ace><D:principal><D:href>/principals/alice%3Fbob/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
            b"<D:ace><D:principal><D:href>/principals/alice%2520smith/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
            b"</D:acl>"
        )
        assert (
            await bridge.request(
                "ACL",
                "/cal%202/ev%201.ics",
                headers={"X-Test-User": "alice_sp", **XML_HEADERS},
                body=acl_body,
            )
        ).status == 200

        # /principals/alice/ must NOT match the /principals/alice?bob/ ACE (no `?` truncation).
        assert (
            await bridge.request(
                "GET", "/cal%202/ev%201.ics", headers={"X-Test-User": "alice"}
            )
        ).status == 403
        assert (
            await bridge.request(
                "GET", "/cal%202/ev%201.ics", headers={"X-Test-User": "alice_q"}
            )
        ).status == 200
        assert (
            await bridge.request(
                "GET", "/cal%202/ev%201.ics", headers={"X-Test-User": "alice_pct"}
            )
        ).status == 200

        # Grant read on principals so alice_sp can query reports.
        for p_wire in (
            "/principals/alice%20smith/",
            "/principals/alice%3Fbob/",
            "/principals/alice%2520smith/",
        ):
            assert (
                await bridge.request(
                    "ACL",
                    p_wire,
                    headers={"X-Test-User": "alice_sp", **XML_HEADERS},
                    body=(
                        b'<D:acl xmlns:D="DAV:">'
                        b"<D:ace><D:principal><D:all/></D:principal>"
                        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
                        b"</D:acl>"
                    ),
                )
            ).status == 200

        # acl-principal-prop-set resolves decoded ACE principals with spaces/?/%20 to 200 OK.
        apps_resp = await bridge.request(
            "REPORT",
            "/cal%202/ev%201.ics",
            headers={"X-Test-User": "alice_sp", "Depth": "0", **XML_HEADERS},
            body=(
                b'<D:acl-principal-prop-set xmlns:D="DAV:">'
                b"<D:prop><D:displayname/></D:prop>"
                b"</D:acl-principal-prop-set>"
            ),
        )
        assert apps_resp.status == 207
        apps_ms = parse_multistatus_verbatim(apps_resp.body)
        assert {e.href for e in apps_ms.entries} == {
            "/principals/alice%20smith/",
            "/principals/alice%3Fbob/",
            "/principals/alice%2520smith/",
        }
        assert all(
            not e.statuses and any(ps.status == "HTTP/1.1 200 OK" for ps in e.propstats)
            for e in apps_ms.entries
        )

        # principal-match on DAV:owner matches /principals/alice smith/.
        pm_resp = await bridge.request(
            "REPORT",
            "/cal%202/",
            headers={"X-Test-User": "alice_sp", "Depth": "0", **XML_HEADERS},
            body=(
                b'<D:principal-match xmlns:D="DAV:">'
                b"<D:principal-property><D:owner/></D:principal-property>"
                b"<D:prop><D:displayname/></D:prop>"
                b"</D:principal-match>"
            ),
        )
        assert pm_resp.status == 207
        pm_ms = parse_multistatus_verbatim(pm_resp.body)
        assert "/cal%202/ev%201.ics" in {e.href for e in pm_ms.entries}

        # Store a dead property with a wire-encoded <D:href> and expand both DAV:owner and it.
        assert (
            await bridge.request(
                "PROPPATCH",
                "/cal%202/ev%201.ics",
                headers={"X-Test-User": "alice_sp", **XML_HEADERS},
                body=(
                    b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:test">'
                    b"<D:set><D:prop>"
                    b"<X:ref><D:href>/cal%202/ev%201.ics</D:href></X:ref>"
                    b"</D:prop></D:set></D:propertyupdate>"
                ),
            )
        ).status == 207
        exp_resp = await bridge.request(
            "REPORT",
            "/cal%202/ev%201.ics",
            headers={"X-Test-User": "alice_sp", "Depth": "0", **XML_HEADERS},
            body=(
                b'<D:expand-property xmlns:D="DAV:" xmlns:X="urn:test">'
                b'<D:property name="owner"><D:property name="displayname"/></D:property>'
                b'<D:property name="ref" namespace="urn:test">'
                b'<D:property name="getetag"/>'
                b"</D:property>"
                b"</D:expand-property>"
            ),
        )
        assert exp_resp.status == 207
        exp_root = ET.fromstring(exp_resp.body)
        assert (
            exp_root.findtext(".//{DAV:}owner/{DAV:}response/{DAV:}href")
            == "/principals/alice%20smith/"
        )
        assert (
            exp_root.findtext(".//{urn:test}ref/{DAV:}response/{DAV:}href")
            == "/cal%202/ev%201.ics"
        )


@pytest.mark.spec_invariant("I-URI-001")
async def test_i_uri_001_acl_principal_prop_set_cross_origin_uniform_hrefs(
    spec_policy: PolicyConfig,
) -> None:
    """I-URI-001: seeded cross-origin ACE in acl-principal-prop-set emits uniform absolute Multi-Status hrefs."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        [
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                display_name="Alice",
            )
        ]
    )
    app = create_app(
        store,
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href="/principals/alice/",
    )
    app.middlewares.insert(0, _user_mw)
    async with CalDavWireBridge(app=app) as bridge:
        assert bridge._client is not None
        assert (
            await bridge.request(
                "MKCALENDAR", "/cal%201/", headers={"X-Test-User": "alice"}
            )
        ).status == 201
        await store.set_acl(
            "/cal 1",
            serialize_acl(
                [
                    AccessControlEntry(
                        principal_href="/principals/alice/",
                        grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                    ),
                    AccessControlEntry(
                        principal_href="https://other.example/principals/bob/",
                        grant=(PropertyTag(DAV, DavPrivilege.READ),),
                    ),
                ]
            ),
        )
        resp = await bridge.request(
            "REPORT",
            "/cal%201/",
            headers={"X-Test-User": "alice", "Depth": "0", **XML_HEADERS},
            body=(
                b'<D:acl-principal-prop-set xmlns:D="DAV:">'
                b"<D:prop><D:displayname/></D:prop>"
                b"</D:acl-principal-prop-set>"
            ),
        )
        assert resp.status == 207
        ms = parse_multistatus_verbatim(resp.body)
        origin_base = str(bridge._client.make_url("")).rstrip("/")
        hrefs = [e.href for e in ms.entries if e.href is not None]
        assert (
            evaluate_raw(
                "uri_percent_encoding_roundtrip",
                policy=spec_policy,
                operation={
                    "expected_status": 207,
                    "expected_hrefs": [
                        f"{origin_base}/principals/alice/",
                        "https://other.example/principals/bob/",
                    ],
                },
                response={"status": resp.status, "hrefs": hrefs},
            )
            == []
        )
        cross_entry = next(
            e for e in ms.entries if e.href == "https://other.example/principals/bob/"
        )
        assert cross_entry.statuses == ("HTTP/1.1 404 Not Found",)
