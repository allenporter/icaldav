"""Live wire compliance suite for `I-PROPFIND-001` .. `I-PROPFIND-003` (RFC 4918 §9.1, §14.8, §14.20, §14.22, §15.2/§15.6/§15.9)."""

from __future__ import annotations

import asyncio
import xml.etree.ElementTree as ET
from typing import Any

import pytest

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, PrincipalInfo
from icaldav.webdav.engine.acl import AccessControlEntry, serialize_acl
from icaldav.webdav.protocol import DAV, DavPrivilege
from icaldav.webdav.server.auth import dict_basic_verifier
from icaldav.webdav.store.types import PropertyTag

from .caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimMultiStatusEntry,
    parse_multistatus_verbatim,
)
from .conftest import ANON_AUTH, user_header_middleware
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .predicates.common import parse_rfc3339_timestamp
from .wire_helpers import (
    BACKENDS,
    ICS_HEADERS,
    XML_HEADERS,
    require_http_status_code,
    user_headers,
)

_SAMPLE_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:pf-1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\nSUMMARY:Meet\r\n"
    b"END:VEVENT\r\nEND:VCALENDAR\r\n"
)


def _entry_to_response(
    status: int, content_type: str | None, entry: VerbatimMultiStatusEntry
) -> dict[str, Any]:
    return {
        "status": status,
        "content_type": content_type,
        "href": entry.href,
        "propstats": [
            {
                "status": require_http_status_code(ps.status),
                "props": [
                    {"tag": p.tag, "text": p.text, "child_tags": list(p.child_tags)}
                    for p in ps.props
                ],
            }
            for ps in entry.propstats
        ],
    }


def _find_entry(
    body: bytes, href: str, *, expected_count: int = 1
) -> VerbatimMultiStatusEntry:
    ms = parse_multistatus_verbatim(body)
    assert (
        len(ms.entries) == expected_count
    ), f"Expected {expected_count} response(s), got {[e.href for e in ms.entries]!r}"
    matches = [e for e in ms.entries if e.href == href]
    assert (
        len(matches) == 1
    ), f"Expected 1 entry for {href!r}, got {[e.href for e in ms.entries]!r}"
    return matches[0]


@pytest.mark.spec_invariant("I-PROPFIND-001")
async def test_i_propfind_001_explicit_prop_200_and_404_across_resource_kinds(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-001: explicit PROPFIND groups found (200) and missing (404) without duplicates."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCOL", "/folder/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=_SAMPLE_ICS
        )
    ).status == 201

    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:X="urn:example:ns">'
        b"<D:prop><D:resourcetype/><D:resourcetype/><X:nonexistent/></D:prop>"
        b"</D:propfind>"
    )
    for path in ("/", "/principals/user/", "/cal/", "/folder/", "/cal/ev.ics"):
        resp = await bridge.request(
            "PROPFIND", path, headers={"Depth": "0", **XML_HEADERS}, body=body
        )
        entry = _find_entry(resp.body, path)
        assert (
            evaluate_raw(
                "propfind_multistatus_and_grammar",
                policy=spec_policy,
                operation={
                    "kind": "explicit_prop",
                    "expected_href": path,
                    "expected_found": ["{DAV:}resourcetype"],
                    "expected_not_found": ["{urn:example:ns}nonexistent"],
                },
                response=_entry_to_response(
                    resp.status, resp.header("Content-Type"), entry
                ),
            )
            == []
        )

    assert (
        await bridge.request(
            "PROPFIND",
            "/cal/missing.ics",
            headers={"Depth": "0", **XML_HEADERS},
            body=body,
        )
    ).status == 404
    assert (
        await bridge.request(
            "PROPFIND",
            "/principals/nobody/",
            headers={"Depth": "0", **XML_HEADERS},
            body=body,
        )
    ).status == 404


@pytest.mark.spec_invariant("I-PROPFIND-001", "I-PROPFIND-003")
async def test_i_propfind_001_empty_body_allprop_include_and_propname(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-001: empty body == allprop, allprop+include (both orders), and propname."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    patch_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:custom">'
        b"<D:set><D:prop><X:tag>v1</X:tag></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    assert (
        await bridge.request("PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch_body)
    ).status == 207

    # Empty body and bare <D:allprop/> both omit excluded props and emit zero 404 propstats.
    allprop_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
    )
    for req_body in (b"", allprop_body):
        resp = await bridge.request(
            "PROPFIND", "/cal/", headers={"Depth": "0", **XML_HEADERS}, body=req_body
        )
        entry = _find_entry(resp.body, "/cal/")
        assert (
            evaluate_raw(
                "propfind_multistatus_and_grammar",
                policy=spec_policy,
                operation={
                    "kind": "allprop_and_include",
                    "expected_href": "/cal/",
                    "bare_allprop": True,
                    "must_include_200": [
                        "{DAV:}resourcetype",
                        "{urn:example:custom}tag",
                    ],
                    "must_omit_200": [
                        "{DAV:}owner",
                        "{urn:ietf:params:xml:ns:caldav}max-resource-size",
                    ],
                },
                response=_entry_to_response(
                    resp.status, resp.header("Content-Type"), entry
                ),
            )
            == []
        )

    # DAV:allprop + DAV:include (both element orders) merges excluded props and puts missing in 404.
    inc_bodies = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:example:custom">'
        b"<D:allprop/><D:include><D:owner/><C:max-resource-size/><D:resourcetype/><X:absent/></D:include>"
        b"</D:propfind>",
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:example:custom">'
        b"<D:include><D:owner/><C:max-resource-size/><X:absent/></D:include><D:allprop/>"
        b"</D:propfind>",
    )
    for inc_body in inc_bodies:
        resp = await bridge.request(
            "PROPFIND", "/cal/", headers={"Depth": "0", **XML_HEADERS}, body=inc_body
        )
        entry = _find_entry(resp.body, "/cal/")
        assert (
            evaluate_raw(
                "propfind_multistatus_and_grammar",
                policy=spec_policy,
                operation={
                    "kind": "allprop_and_include",
                    "expected_href": "/cal/",
                    "bare_allprop": False,
                    "must_include_200": [
                        "{DAV:}resourcetype",
                        "{DAV:}owner",
                        "{urn:ietf:params:xml:ns:caldav}max-resource-size",
                        "{urn:example:custom}tag",
                    ],
                    "must_include_404": ["{urn:example:custom}absent"],
                },
                response=_entry_to_response(
                    resp.status, resp.header("Content-Type"), entry
                ),
            )
            == []
        )

    # DAV:propname returns empty property tags across calendar, ordinary collection, and leaf resource.
    assert (await bridge.request("MKCOL", "/folder/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=_SAMPLE_ICS
        )
    ).status == 201
    propname_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
    )
    for target, required in (
        (
            "/cal/",
            ["{DAV:}resourcetype", "{DAV:}displayname", "{urn:example:custom}tag"],
        ),
        ("/folder/", ["{DAV:}resourcetype", "{DAV:}displayname"]),
        ("/cal/ev.ics", ["{DAV:}resourcetype", "{DAV:}getetag"]),
    ):
        pn_resp = await bridge.request(
            "PROPFIND",
            target,
            headers={"Depth": "0", "Content-Type": "text/xml; charset=utf-8"},
            body=propname_body,
        )
        pn_entry = _find_entry(pn_resp.body, target)
        assert (
            evaluate_raw(
                "propfind_propname_and_core_metadata",
                policy=spec_policy,
                operation={
                    "kind": "propname",
                    "expected_href": target,
                    "must_include": required,
                },
                response=_entry_to_response(
                    pn_resp.status, pn_resp.header("Content-Type"), pn_entry
                ),
            )
            == []
        )


@pytest.mark.spec_invariant("I-PROPFIND-003")
async def test_i_propfind_003_core_live_metadata_and_displayname_roundtrip(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-003: DAV:resourcetype, DAV:getetag, and DAV:displayname across resource kinds."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCOL", "/folder/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=_SAMPLE_ICS
        )
    ).status == 201

    # Set DAV:displayname via PROPPATCH on calendar, ordinary collection, and leaf resource.
    for path, name in (
        ("/cal/", "Work Calendar"),
        ("/folder/", "Docs"),
        ("/cal/ev.ics", "Standup"),
    ):
        patch = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
            f"<D:displayname>{name}</D:displayname>"
            "</D:prop></D:set></D:propertyupdate>"
        ).encode()
        assert (
            await bridge.request("PROPPATCH", path, headers=XML_HEADERS, body=patch)
        ).status == 207

    get_resp = await bridge.request("GET", "/cal/ev.ics")
    assert get_resp.status == 200
    meta_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:">'
        b"<D:prop><D:resourcetype/><D:displayname/><D:getetag/></D:prop>"
        b"</D:propfind>"
    )
    cases: list[tuple[str, list[str], bool, str | None, str | None]] = [
        ("/", ["{DAV:}collection"], False, None, "root"),
        (
            "/principals/user/",
            ["{DAV:}collection", "{DAV:}principal"],
            False,
            None,
            None,
        ),
        (
            "/cal/",
            ["{DAV:}collection", "{urn:ietf:params:xml:ns:caldav}calendar"],
            False,
            None,
            "Work Calendar",
        ),
        ("/folder/", ["{DAV:}collection"], False, None, "Docs"),
        ("/cal/ev.ics", [], True, get_resp.header("ETag"), "Standup"),
    ]
    for path, exp_rt, exp_etag, get_etag, exp_dn in cases:
        resp = await bridge.request(
            "PROPFIND", path, headers={"Depth": "0", **XML_HEADERS}, body=meta_body
        )
        entry = _find_entry(resp.body, path)
        op: dict[str, Any] = {
            "kind": "core_metadata",
            "expected_href": path,
            "expected_resourcetype": exp_rt,
            "expect_getetag": exp_etag,
        }
        if get_etag is not None:
            op["get_etag"] = get_etag
        if exp_dn is not None:
            op["expected_displayname"] = exp_dn
        assert (
            evaluate_raw(
                "propfind_propname_and_core_metadata",
                policy=spec_policy,
                operation=op,
                response=_entry_to_response(
                    resp.status, resp.header("Content-Type"), entry
                ),
            )
            == []
        )


@pytest.mark.spec_invariant("I-PROPFIND-001", "I-PROPFIND-003")
async def test_i_propfind_001_acl_propname_omission_and_child_403_include(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-001: ACL roles on propname, allprop+include target 403, and Depth:1 child 403."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/cal/ev.ics", headers={**ICS_HEADERS, **alice}, body=_SAMPLE_ICS
        )
    ).status == 201

    propname_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
    )
    # Anonymous and ungranted bob are denied with 403 without leaking properties.
    for caller in ({}, bob):
        denied = await multi_user_bridge.request(
            "PROPFIND",
            "/cal/",
            headers={"Depth": "0", **XML_HEADERS, **caller},
            body=propname_body,
        )
        assert denied.status == 403

    # Grant bob DAV:read (not DAV:read-acl) on /cal/ and /cal/ev.ics -> propname omits DAV:acl.
    alice_ace = (
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    )
    bob_read = (
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        + alice_ace
        + b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
    )
    for path in ("/cal/", "/cal/ev.ics"):
        assert (
            await multi_user_bridge.request(
                "ACL", path, headers={**XML_HEADERS, **alice}, body=bob_read
            )
        ).status == 200

    pn_bob = await multi_user_bridge.request(
        "PROPFIND",
        "/cal/",
        headers={"Depth": "0", **XML_HEADERS, **bob},
        body=propname_body,
    )
    assert (
        evaluate_raw(
            "propfind_propname_and_core_metadata",
            policy=spec_policy,
            operation={
                "kind": "propname",
                "expected_href": "/cal/",
                "must_include": ["{DAV:}resourcetype"],
                "must_omit": ["{DAV:}acl", "{DAV:}current-user-privilege-set"],
            },
            response=_entry_to_response(
                pn_bob.status,
                pn_bob.header("Content-Type"),
                _find_entry(pn_bob.body, "/cal/"),
            ),
        )
        == []
    )

    # Add a second event where bob is explicitly denied DAV:read.
    secret_ics = _SAMPLE_ICS.replace(b"pf-1@example.com", b"pf-secret@example.com")
    assert (
        await multi_user_bridge.request(
            "PUT", "/cal/secret.ics", headers={**ICS_HEADERS, **alice}, body=secret_ics
        )
    ).status == 201
    bob_deny = (
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        + alice_ace
        + b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace></D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL", "/cal/secret.ics", headers={**XML_HEADERS, **alice}, body=bob_deny
        )
    ).status == 200

    inc_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:allprop/><D:include><D:acl/></D:include></D:propfind>'
    )
    # Without DAV:read-acl on /cal/, target allprop+include <D:acl/> returns 403.
    assert (
        await multi_user_bridge.request(
            "PROPFIND",
            "/cal/",
            headers={"Depth": "0", **XML_HEADERS, **bob},
            body=inc_acl,
        )
    ).status == 403

    # Grant bob DAV:read-acl on /cal/ only (still DAV:read-only on /cal/ev.ics, denied on /cal/secret.ics) ->
    # Depth: 1 allprop+include <D:acl/> returns exactly 2 entries: 200 for /cal/ and 403 propstat on /cal/ev.ics.
    bob_read_acl = (
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        + alice_ace
        + b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:read-acl/></D:privilege></D:grant></D:ace></D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL", "/cal/", headers={**XML_HEADERS, **alice}, body=bob_read_acl
        )
    ).status == 200

    d1_bob = await multi_user_bridge.request(
        "PROPFIND", "/cal/", headers={"Depth": "1", **XML_HEADERS, **bob}, body=inc_acl
    )
    assert (
        evaluate_raw(
            "propfind_multistatus_and_grammar",
            policy=spec_policy,
            operation={
                "kind": "allprop_and_include",
                "expected_href": "/cal/",
                "bare_allprop": False,
                "must_include_200": ["{DAV:}resourcetype", "{DAV:}acl"],
            },
            response=_entry_to_response(
                d1_bob.status,
                d1_bob.header("Content-Type"),
                _find_entry(d1_bob.body, "/cal/", expected_count=2),
            ),
        )
        == []
    )
    assert (
        evaluate_raw(
            "propfind_multistatus_and_grammar",
            policy=spec_policy,
            operation={
                "kind": "allprop_and_include",
                "expected_href": "/cal/ev.ics",
                "bare_allprop": False,
                "must_include_200": ["{DAV:}resourcetype"],
                "must_include_403": ["{DAV:}acl"],
            },
            response=_entry_to_response(
                d1_bob.status,
                d1_bob.header("Content-Type"),
                _find_entry(d1_bob.body, "/cal/ev.ics", expected_count=2),
            ),
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPFIND-001")
@pytest.mark.parametrize(
    ("body", "malformed_xml"),
    [
        pytest.param(b"<D:propfind>", True, id="malformed-xml"),
        pytest.param(b'<D:propfind xmlns:D="DAV:"/>', False, id="empty-propfind"),
        pytest.param(
            b'<D:propfind xmlns:D="DAV:"><D:include><D:owner/></D:include></D:propfind>',
            False,
            id="include-without-allprop",
        ),
        pytest.param(
            b'<D:propfind xmlns:D="DAV:"><D:propname/><D:allprop/></D:propfind>',
            False,
            id="propname-and-allprop",
        ),
        pytest.param(
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:displayname>val</D:displayname></D:prop></D:propfind>',
            False,
            id="prop-with-value",
        ),
        pytest.param(
            b'<D:propfind xmlns:D="DAV:"><D:allprop/><D:include>text<D:owner/></D:include></D:propfind>',
            False,
            id="include-mixed-text",
        ),
        pytest.param(
            b'<D:propfind xmlns:D="DAV:"><D:allprop>bad</D:allprop></D:propfind>',
            False,
            id="non-empty-allprop",
        ),
    ],
)
async def test_i_propfind_001_invalid_propfind_bodies_rejected_400(
    bridge: CalDavWireBridge,
    body: bytes,
    malformed_xml: bool,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-001: malformed XML returns 400 and invalid <DAV:propfind> grammar returns 400/422."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request(
        "PROPFIND", "/cal/", headers={"Depth": "0", **XML_HEADERS}, body=body
    )
    assert (
        evaluate_raw(
            "propfind_multistatus_and_grammar",
            policy=spec_policy,
            operation={"kind": "invalid_request", "malformed_xml": malformed_xml},
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPFIND-002")
async def test_i_propfind_002_standard_live_metadata_header_parity_and_protection(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-002: GET/HEAD parity (multibyte UTF-8), propname, collection 404s, and getcontentlength 403."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCOL", "/folder/")).status == 201
    utf8_ics = _SAMPLE_ICS.replace(b"SUMMARY:Meet", "SUMMARY:Café 📅".encode())
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=utf8_ics)
    ).status == 201

    get_resp = await bridge.request("GET", "/cal/ev.ics")
    assert get_resp.status == 200
    assert get_resp.body == utf8_ics
    head_resp = await bridge.request("HEAD", "/cal/ev.ics")
    assert head_resp.status == 200
    assert head_resp.body == b""
    assert head_resp.header("Content-Type") == get_resp.header("Content-Type")
    assert head_resp.header("Content-Length") == get_resp.header("Content-Length")
    assert head_resp.header("Last-Modified") == get_resp.header("Last-Modified")

    meta_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop>'
        b"<D:creationdate/><D:getcontentlength/><D:getcontenttype/><D:getlastmodified/>"
        b"</D:prop></D:propfind>"
    )
    allprop_resp = await bridge.request(
        "PROPFIND", "/cal/ev.ics", headers={"Depth": "0", **XML_HEADERS}, body=b""
    )
    pf_resp = await bridge.request(
        "PROPFIND", "/cal/ev.ics", headers={"Depth": "0", **XML_HEADERS}, body=meta_body
    )
    for resp in (pf_resp, allprop_resp):
        entry = _find_entry(resp.body, "/cal/ev.ics")
        assert (
            evaluate_raw(
                "standard_live_metadata",
                policy=spec_policy,
                operation={
                    "kind": "header_parity",
                    "expected_href": "/cal/ev.ics",
                    "get_content_length": get_resp.header("Content-Length"),
                    "get_content_type": get_resp.header("Content-Type"),
                    "get_last_modified": get_resp.header("Last-Modified"),
                },
                response=_entry_to_response(
                    resp.status, resp.header("Content-Type"), entry
                ),
            )
            == []
        )

    # DAV:propname lists all four live metadata properties as empty elements.
    pn_resp = await bridge.request(
        "PROPFIND",
        "/cal/ev.ics",
        headers={"Depth": "0", **XML_HEADERS},
        body=b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>',
    )
    pn_entry = _find_entry(pn_resp.body, "/cal/ev.ics")
    assert (
        evaluate_raw(
            "propfind_propname_and_core_metadata",
            policy=spec_policy,
            operation={
                "kind": "propname",
                "expected_href": "/cal/ev.ics",
                "must_include": [
                    "{DAV:}creationdate",
                    "{DAV:}getcontentlength",
                    "{DAV:}getcontenttype",
                    "{DAV:}getlastmodified",
                ],
            },
            response=_entry_to_response(
                pn_resp.status, pn_resp.header("Content-Type"), pn_entry
            ),
        )
        == []
    )

    # Collections report explicit 404 for leaf-only metadata (never None text or silent omission).
    for coll_path in ("/", "/principals/user/", "/cal/", "/folder/"):
        c_resp = await bridge.request(
            "PROPFIND",
            coll_path,
            headers={"Depth": "0", **XML_HEADERS},
            body=meta_body,
        )
        c_entry = _find_entry(c_resp.body, coll_path)
        assert (
            evaluate_raw(
                "standard_live_metadata",
                policy=spec_policy,
                operation={
                    "kind": "header_parity",
                    "expected_href": coll_path,
                    "creationdate_optional": True,
                    "require_creationdate_tag": True,
                    "expected_not_found": [
                        "{DAV:}getcontentlength",
                        "{DAV:}getcontenttype",
                        "{DAV:}getlastmodified",
                    ],
                },
                response=_entry_to_response(
                    c_resp.status, c_resp.header("Content-Type"), c_entry
                ),
            )
            == []
        )

    # DAV:getcontentlength is computed and unconditionally protected (403 + sibling 424).
    patch_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:ns">'
        b"<D:set><D:prop><D:getcontentlength>1</D:getcontentlength><X:note>no</X:note></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    patch_resp = await bridge.request(
        "PROPPATCH", "/cal/ev.ics", headers=XML_HEADERS, body=patch_body
    )
    patch_entry = _find_entry(patch_resp.body, "/cal/ev.ics")
    prop_statuses: dict[str, int] = {}
    for ps in patch_entry.propstats:
        code = require_http_status_code(ps.status)
        for p in ps.props:
            assert p.tag not in prop_statuses, f"Duplicate tag {p.tag!r} in PROPPATCH"
            prop_statuses[p.tag] = code
    assert (
        evaluate_raw(
            "standard_live_metadata",
            policy=spec_policy,
            operation={
                "kind": "getcontentlength_protected",
                "sibling_props": ["{urn:example:ns}note"],
            },
            response={"status": patch_resp.status, "prop_statuses": prop_statuses},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPFIND-002")
async def test_i_propfind_002_metadata_denied_for_anonymous_and_ungranted_caller(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-PROPFIND-002 (security guard): denied callers get 403 without leaking metadata."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/cal/ev.ics", headers={**ICS_HEADERS, **alice}, body=_SAMPLE_ICS
        )
    ).status == 201
    meta_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop>'
        b"<D:creationdate/><D:getcontentlength/><D:getcontenttype/><D:getlastmodified/>"
        b"</D:prop></D:propfind>"
    )
    for caller in ({}, bob):
        denied = await multi_user_bridge.request(
            "PROPFIND",
            "/cal/ev.ics",
            headers={"Depth": "0", **XML_HEADERS, **caller},
            body=meta_body,
        )
        assert denied.status == 403
        assert b"getcontentlength" not in denied.body
        assert b"creationdate" not in denied.body


@pytest.mark.spec_invariant("I-PROPFIND-002")
async def test_i_propfind_002_creationdate_and_contenttype_copy_move_delete_lifecycle(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-002: COPY re-initializes creationdate, MOVE preserves it, DELETE+PUT resets it."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/archive/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=_SAMPLE_ICS
        )
    ).status == 201
    meta_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop>'
        b"<D:creationdate/><D:getcontenttype/><D:getcontentlength/><D:getlastmodified/>"
        b"</D:prop></D:propfind>"
    )

    async def _fetch_metadata(path: str) -> dict[str, str | None]:
        resp = await bridge.request(
            "PROPFIND", path, headers={"Depth": "0", **XML_HEADERS}, body=meta_body
        )
        assert resp.status == 207
        ct = (resp.header("Content-Type") or "").split(";", 1)[0].strip().lower()
        assert ct in ("application/xml", "text/xml")
        entry = _find_entry(resp.body, path)
        values: dict[str, str | None] = {}
        seen: set[str] = set()
        for ps in entry.propstats:
            code = require_http_status_code(ps.status)
            for prop in ps.props:
                assert prop.tag not in seen, f"Duplicate tag {prop.tag!r} for {path}"
                seen.add(prop.tag)
                if code == 200:
                    values[prop.tag] = prop.text
        return values

    src_meta = await _fetch_metadata("/cal/ev.ics")
    src_cd = src_meta["{DAV:}creationdate"]
    src_ct = src_meta["{DAV:}getcontenttype"]
    assert src_cd is not None and src_ct is not None

    # Advance past SQLite CURRENT_TIMESTAMP 1-second resolution before COPY, MOVE, and re-PUT.
    await asyncio.sleep(1.1)

    copy_resp = await bridge.request(
        "COPY",
        "/cal/ev.ics",
        headers={"Destination": "/archive/copied.ics", "Overwrite": "F"},
    )
    assert copy_resp.status == 201
    copied_meta = await _fetch_metadata("/archive/copied.ics")
    assert copied_meta["{DAV:}getcontenttype"] == src_ct
    assert (
        evaluate_raw(
            "standard_live_metadata",
            policy=spec_policy,
            operation={"kind": "copy_new_creationdate", "source_creationdate": src_cd},
            response={"dest_creationdate": copied_meta["{DAV:}creationdate"]},
        )
        == []
    )

    move_resp = await bridge.request(
        "MOVE",
        "/cal/ev.ics",
        headers={"Destination": "/cal/moved.ics", "Overwrite": "F"},
    )
    assert move_resp.status == 201
    moved_meta = await _fetch_metadata("/cal/moved.ics")
    assert moved_meta["{DAV:}getcontenttype"] == src_ct
    assert (
        evaluate_raw(
            "standard_live_metadata",
            policy=spec_policy,
            operation={"kind": "move_creationdate", "source_creationdate": src_cd},
            response={"dest_creationdate": moved_meta["{DAV:}creationdate"]},
        )
        == []
    )

    # DELETE followed by re-PUT creates a new resource with a fresh creationdate.
    assert (await bridge.request("DELETE", "/cal/moved.ics")).status == 204
    assert (
        await bridge.request(
            "PUT", "/cal/moved.ics", headers=ICS_HEADERS, body=_SAMPLE_ICS
        )
    ).status == 201
    recreated_meta = await _fetch_metadata("/cal/moved.ics")
    src_ts = parse_rfc3339_timestamp(src_cd)
    recreated_ts = parse_rfc3339_timestamp(recreated_meta["{DAV:}creationdate"])
    assert src_ts is not None and recreated_ts is not None
    assert recreated_ts > src_ts


_DAV_NS_HREF = "{DAV:}href"
_PRINCIPALS_PROPFIND_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"'
    b' xmlns:X="urn:example">'
    b"<D:prop>"
    b"<D:resourcetype/><D:displayname/><D:principal-URL/>"
    b"<C:calendar-home-set/><D:group-member-set/><D:group-membership/>"
    b"<X:dept/><X:missing/>"
    b"</D:prop></D:propfind>"
)
_ALLPROP_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)
_PROPNAME_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
)
_ALLPROP_INCLUDE_ACL_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/><D:include><D:acl/></D:include></D:propfind>'
)
_ACL_PROPFIND_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>'
)


def _extract_prop_hrefs(prop_xml: str) -> list[str]:
    elem = ET.fromstring(prop_xml)
    return [h.text or "" for h in elem.findall(_DAV_NS_HREF)]


def _entries_for_principals(body: bytes) -> list[dict[str, Any]]:
    ms = parse_multistatus_verbatim(body)
    return [
        {
            "href": entry.href or "",
            "propstats": [
                {
                    "status": require_http_status_code(ps.status),
                    "props": [
                        {
                            "tag": p.tag,
                            "text": p.text,
                            "child_tags": list(p.child_tags),
                            "hrefs": _extract_prop_hrefs(p.xml),
                        }
                        for p in ps.props
                    ],
                }
                for ps in entry.propstats
            ],
        }
        for entry in ms.entries
    ]


def _make_backend_store(backend: StoreBackend) -> CalendarStore:
    return MemoryStore() if backend == "memory" else SQLiteStore(":memory:")


async def _seed_principal_acls(store: CalendarStore) -> None:
    read_priv = PropertyTag(DAV, DavPrivilege.READ)
    read_acl_priv = PropertyTag(DAV, DavPrivilege.READ_ACL)
    acl_table = {
        "/principals/": [
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(read_priv, read_acl_priv),
            ),
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(read_priv, read_acl_priv),
            ),
        ],
        "/principals/alice/": [
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(read_priv, read_acl_priv),
            ),
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(read_priv,),
            ),
        ],
        "/principals/bob/": [
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(read_priv, read_acl_priv),
            ),
        ],
        "/principals/secret-bob/": [
            AccessControlEntry(
                principal_href="/principals/secret-bob/",
                grant=(read_priv, read_acl_priv),
            ),
        ],
    }
    for path, aces in acl_table.items():
        await store.set_acl(path, serialize_acl(aces))


def _make_acl_principals_app(
    store: CalendarStore,
) -> tuple[Any, InMemoryPrincipalStore]:
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                display_name="Alice",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                display_name="Bob",
            ),
            PrincipalInfo(
                user_id="secret",
                principal_path="/principals/secret-bob/",
                display_name="Secret Bob",
            ),
        ]
    )
    app = create_app(
        store,
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href="/principals/alice/",
    )
    app.middlewares.insert(0, user_header_middleware)
    return app, p_store


@pytest.mark.spec_invariant("I-PROPFIND-005")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_propfind_005_principals_depth1_members_and_props(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-005: PROPFIND /principals/ Depth: 1 enumerates direct encoded members with live/dead/group props."""
    store = _make_backend_store(backend)
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice smith/",
                calendar_home_path="/home/alice/",
                display_name="Alice Smith",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/",
                display_name=None,
            ),
            PrincipalInfo(
                user_id="team",
                principal_path="/principals/team/",
                calendar_home_path="/",
                display_name="Team",
                group_members=(
                    "/principals/alice smith/",
                    "/principals/bob/",
                    "/principals/ghost/",
                ),
            ),
            PrincipalInfo(
                user_id="nested",
                principal_path="/principals/team/sub/",
                calendar_home_path="/",
                display_name="Nested Sub",
            ),
            PrincipalInfo(
                user_id="external",
                principal_path="/other/ext/",
                calendar_home_path="/",
                display_name="External",
            ),
        ]
    )
    await store.set_properties(
        "/principals/alice smith/",
        {PropertyTag("urn:example", "dept"): "eng"},
    )
    expected_hrefs = [
        "/principals/",
        "/principals/alice%20smith/",
        "/principals/bob/",
        "/principals/team/",
    ]
    app = create_app(store, principal_store=p_store, default_user="alice")
    async with CalDavWireBridge(app=app) as wire:
        d1 = await wire.request(
            "PROPFIND",
            "/principals/",
            headers={**XML_HEADERS, "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth1",
                    "expected_hrefs": expected_hrefs,
                    "member_checks": [
                        {
                            "href": "/principals/alice%20smith/",
                            "require_principal_resourcetype": True,
                            "expected_displayname": "Alice Smith",
                            "expected_href_props": {
                                "{DAV:}principal-URL": ["/principals/alice%20smith/"],
                                "{urn:ietf:params:xml:ns:caldav}calendar-home-set": [
                                    "/home/alice/"
                                ],
                                "{DAV:}group-membership": ["/principals/team/"],
                            },
                            "expected_text_props": {"{urn:example}dept": "eng"},
                        },
                        {
                            "href": "/principals/bob/",
                            "require_principal_resourcetype": True,
                            "expected_displayname": "bob",
                            "expected_href_props": {
                                "{DAV:}principal-URL": ["/principals/bob/"],
                                "{urn:ietf:params:xml:ns:caldav}calendar-home-set": [
                                    "/"
                                ],
                                "{DAV:}group-membership": ["/principals/team/"],
                            },
                        },
                        {
                            "href": "/principals/team/",
                            "require_principal_resourcetype": True,
                            "expected_displayname": "Team",
                            "expected_href_props": {
                                "{DAV:}group-member-set": [
                                    "/principals/alice%20smith/",
                                    "/principals/bob/",
                                ],
                            },
                        },
                    ],
                },
                response={
                    "status": d1.status,
                    "content_type": d1.header("Content-Type") or "",
                    "entries": _entries_for_principals(d1.body),
                },
            )
            == []
        )

        # Bare allprop, empty body (allprop), and slashless /principals all enumerate the same 4 hrefs.
        for path, body in (
            ("/principals/", _ALLPROP_BODY),
            ("/principals/", b""),
            ("/principals", _ALLPROP_BODY),
        ):
            resp = await wire.request(
                "PROPFIND",
                path,
                headers={**XML_HEADERS, "Depth": "1"},
                body=body,
            )
            assert (
                evaluate_raw(
                    "propfind_principals_enumeration",
                    policy=spec_policy,
                    operation={
                        "kind": "principals_depth1",
                        "expected_hrefs": expected_hrefs,
                    },
                    response={
                        "status": resp.status,
                        "content_type": resp.header("Content-Type") or "",
                        "entries": _entries_for_principals(resp.body),
                    },
                )
                == []
            )

        d0 = await wire.request(
            "PROPFIND",
            "/principals/",
            headers={**XML_HEADERS, "Depth": "0"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={"kind": "principals_depth0"},
                response={
                    "status": d0.status,
                    "content_type": d0.header("Content-Type") or "",
                    "entries": _entries_for_principals(d0.body),
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-PROPFIND-005", "I-PROPFIND-003")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_propfind_005_principals_depth1_acl_filtering(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-005: Depth: 1 filters unauthorized principals and respects per-member DAV:read-acl."""
    store = _make_backend_store(backend)
    await _seed_principal_acls(store)
    app, _ = _make_acl_principals_app(store)
    async with CalDavWireBridge(app=app) as wire:
        bob_d1 = await wire.request(
            "PROPFIND",
            "/principals/",
            headers={**XML_HEADERS, **user_headers("bob"), "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth1",
                    "expected_hrefs": [
                        "/principals/",
                        "/principals/alice/",
                        "/principals/bob/",
                    ],
                },
                response={
                    "status": bob_d1.status,
                    "content_type": bob_d1.header("Content-Type") or "",
                    "entries": _entries_for_principals(bob_d1.body),
                },
            )
            == []
        )

        # Requesting explicit DAV:acl requires DAV:read-acl on each member, omitting alice for bob.
        bob_acl = await wire.request(
            "PROPFIND",
            "/principals/",
            headers={**XML_HEADERS, **user_headers("bob"), "Depth": "1"},
            body=_ACL_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth1",
                    "expected_hrefs": ["/principals/", "/principals/bob/"],
                },
                response={
                    "status": bob_acl.status,
                    "content_type": bob_acl.header("Content-Type") or "",
                    "entries": _entries_for_principals(bob_acl.body),
                },
            )
            == []
        )

        # allprop+include <DAV:acl/> keeps readable alice and reports 403 propstat for DAV:acl.
        bob_inc = await wire.request(
            "PROPFIND",
            "/principals/",
            headers={**XML_HEADERS, **user_headers("bob"), "Depth": "1"},
            body=_ALLPROP_INCLUDE_ACL_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth1",
                    "expected_hrefs": [
                        "/principals/",
                        "/principals/alice/",
                        "/principals/bob/",
                    ],
                },
                response={
                    "status": bob_inc.status,
                    "content_type": bob_inc.header("Content-Type") or "",
                    "entries": _entries_for_principals(bob_inc.body),
                },
            )
            == []
        )
        alice_inc = _entries_for_principals(bob_inc.body)[1]
        assert alice_inc["href"] == "/principals/alice/"
        assert [
            p["tag"]
            for ps in alice_inc["propstats"]
            if ps["status"] == 403
            for p in ps["props"]
        ] == ["{DAV:}acl"]

        # propname follows PropnameRestrictedPropMode (via I-PROPFIND-003) on readable alice.
        bob_pn = await wire.request(
            "PROPFIND",
            "/principals/",
            headers={**XML_HEADERS, **user_headers("bob"), "Depth": "1"},
            body=_PROPNAME_BODY,
        )
        pn_ms = parse_multistatus_verbatim(bob_pn.body)
        assert [e.href for e in pn_ms.entries] == [
            "/principals/",
            "/principals/alice/",
            "/principals/bob/",
        ]
        assert (
            evaluate_raw(
                "propfind_propname_and_core_metadata",
                policy=spec_policy,
                operation={
                    "kind": "propname",
                    "expected_href": "/principals/alice/",
                    "must_include": ["{DAV:}resourcetype", "{DAV:}displayname"],
                    "must_omit": ["{DAV:}acl"],
                },
                response=_entry_to_response(
                    bob_pn.status, bob_pn.header("Content-Type"), pn_ms.entries[1]
                ),
            )
            == []
        )


@pytest.mark.spec_invariant("I-PROPFIND-005")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("caller_headers", [{}, user_headers("secret")])
async def test_i_propfind_005_principals_depth1_forbidden_403(
    backend: StoreBackend,
    caller_headers: dict[str, str],
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-005: anonymous and unauthorized callers lacking /principals/ read get 403 without leaks."""
    store = _make_backend_store(backend)
    await _seed_principal_acls(store)
    app, _ = _make_acl_principals_app(store)
    async with CalDavWireBridge(app=app) as wire:
        denied = await wire.request(
            "PROPFIND",
            "/principals/",
            headers={**XML_HEADERS, **caller_headers, "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_access_denied",
                    "expected_status": 403,
                    "forbidden_tokens": [
                        "/principals/alice/",
                        "/principals/bob/",
                        "/principals/secret-bob/",
                        "Secret Bob",
                    ],
                },
                response={
                    "status": denied.status,
                    "body": denied.body.decode("utf-8"),
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-PROPFIND-005")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_propfind_005_principals_unauthenticated_401(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-005: unauthenticated PROPFIND /principals/ Depth: 1 returns 401 with challenge."""
    store = _make_backend_store(backend)
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="secret",
                principal_path="/principals/secret-bob/",
                display_name="Secret Bob",
            ),
        ]
    )
    app = create_app(
        store,
        principal_store=p_store,
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"secret": "pw"}),
            allow_anonymous=False,
            require_tls_for_basic=False,
        ),
        owner_href="/principals/secret-bob/",
    )
    async with CalDavWireBridge(app=app) as wire:
        resp = await wire.request(
            "PROPFIND",
            "/principals/",
            headers={**XML_HEADERS, "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_access_denied",
                    "expected_status": 401,
                    "forbidden_tokens": ["/principals/secret-bob/", "Secret Bob"],
                },
                response={
                    "status": resp.status,
                    "www_authenticate": resp.header("WWW-Authenticate") or "",
                    "body": resp.body.decode("utf-8"),
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-PROPFIND-005")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_propfind_005_virtual_intermediate_principal_collections(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-005: virtual intermediate principal collections synthesize cleanly and honor prefix boundaries."""
    store = _make_backend_store(backend)
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="user01",
                principal_path="/principals/users/user01/",
                display_name="User One",
            ),
            PrincipalInfo(
                user_id="admin",
                principal_path="/principals/groups/admins/",
                display_name="Admins",
            ),
            PrincipalInfo(
                user_id="deep",
                principal_path="/principals/org/eng/alice/",
                display_name="Deep Alice",
            ),
            PrincipalInfo(
                user_id="spaced",
                principal_path="/principals/my group/carol smith/",
                display_name="Carol Smith",
            ),
            PrincipalInfo(
                user_id="team",
                principal_path="/principals/team/",
                display_name="Team",
            ),
            PrincipalInfo(
                user_id="nested",
                principal_path="/principals/team/sub/",
                display_name="Nested Sub",
            ),
            PrincipalInfo(
                user_id="flat",
                principal_path="/principals/user01/",
                display_name="Flat User",
            ),
        ]
    )
    await store.set_properties(
        "/principals/users/",
        {
            PropertyTag(DAV, "displayname"): "Users",
            PropertyTag("urn:example", "dept"): "directory",
        },
    )
    app = create_app(store, principal_store=p_store, default_user="user01")
    async with CalDavWireBridge(app=app) as wire:
        # /principals/ Depth: 1 lists virtual intermediate collections alongside direct/prefix principals.
        root_d1 = await wire.request(
            "PROPFIND",
            "/principals/",
            headers={**XML_HEADERS, "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth1",
                    "expected_hrefs": [
                        "/principals/",
                        "/principals/groups/",
                        "/principals/my%20group/",
                        "/principals/org/",
                        "/principals/team/",
                        "/principals/user01/",
                        "/principals/users/",
                    ],
                    "member_checks": [
                        {
                            "href": "/principals/users/",
                            "require_collection_resourcetype": True,
                            "forbid_principal_resourcetype": True,
                        },
                        {
                            "href": "/principals/my%20group/",
                            "require_collection_resourcetype": True,
                            "forbid_principal_resourcetype": True,
                        },
                        {
                            "href": "/principals/team/",
                            "require_collection_resourcetype": True,
                            "require_principal_resourcetype": True,
                        },
                    ],
                },
                response={
                    "status": root_d1.status,
                    "content_type": root_d1.header("Content-Type") or "",
                    "entries": _entries_for_principals(root_d1.body),
                },
            )
            == []
        )

        # /principals/users/ Depth: 0 returns only the virtual collection (non-principal).
        users_d0 = await wire.request(
            "PROPFIND",
            "/principals/users/",
            headers={**XML_HEADERS, "Depth": "0"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth0",
                    "expected_href": "/principals/users/",
                    "member_checks": [
                        {
                            "href": "/principals/users/",
                            "require_collection_resourcetype": True,
                            "forbid_principal_resourcetype": True,
                            "expected_displayname": "Users",
                            "expected_text_props": {"{urn:example}dept": "directory"},
                        }
                    ],
                },
                response={
                    "status": users_d0.status,
                    "content_type": users_d0.header("Content-Type") or "",
                    "entries": _entries_for_principals(users_d0.body),
                },
            )
            == []
        )

        # Arbitrarily nested prefix /principals/org/ Depth: 1 enumerates /principals/org/eng/.
        org_d1 = await wire.request(
            "PROPFIND",
            "/principals/org/",
            headers={**XML_HEADERS, "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth1",
                    "expected_hrefs": ["/principals/org/", "/principals/org/eng/"],
                    "member_checks": [
                        {
                            "href": "/principals/org/eng/",
                            "require_collection_resourcetype": True,
                            "forbid_principal_resourcetype": True,
                        }
                    ],
                },
                response={
                    "status": org_d1.status,
                    "content_type": org_d1.header("Content-Type") or "",
                    "entries": _entries_for_principals(org_d1.body),
                },
            )
            == []
        )

        # Registered principal /principals/team/ with child /principals/team/sub/ enumerates on Depth: 1.
        team_d1 = await wire.request(
            "PROPFIND",
            "/principals/team/",
            headers={**XML_HEADERS, "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth1",
                    "expected_hrefs": ["/principals/team/", "/principals/team/sub/"],
                    "member_checks": [
                        {
                            "href": "/principals/team/",
                            "require_principal_resourcetype": True,
                        },
                        {
                            "href": "/principals/team/sub/",
                            "require_principal_resourcetype": True,
                            "expected_displayname": "Nested Sub",
                        },
                    ],
                },
                response={
                    "status": team_d1.status,
                    "content_type": team_d1.header("Content-Type") or "",
                    "entries": _entries_for_principals(team_d1.body),
                },
            )
            == []
        )

        # Percent-encoded intermediate collection enumerates encoded member href.
        spaced_d1 = await wire.request(
            "PROPFIND",
            "/principals/my%20group/",
            headers={**XML_HEADERS, "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth1",
                    "expected_hrefs": [
                        "/principals/my%20group/",
                        "/principals/my%20group/carol%20smith/",
                    ],
                },
                response={
                    "status": spaced_d1.status,
                    "content_type": spaced_d1.header("Content-Type") or "",
                    "entries": _entries_for_principals(spaced_d1.body),
                },
            )
            == []
        )

        # Prefix boundary (/principals/user/ vs /principals/user01/) and unmapped path return 404.
        assert (
            await wire.request(
                "PROPFIND",
                "/principals/user/",
                headers={**XML_HEADERS, "Depth": "0"},
                body=_PRINCIPALS_PROPFIND_BODY,
            )
        ).status == 404
        assert (
            await wire.request(
                "PROPFIND",
                "/principals/nope/",
                headers={**XML_HEADERS, "Depth": "1"},
                body=_PRINCIPALS_PROPFIND_BODY,
            )
        ).status == 404

        # Depth: infinity on virtual intermediate collection returns 403 propfind-finite-depth.
        inf_resp = await wire.request(
            "PROPFIND",
            "/principals/users/",
            headers={**XML_HEADERS, "Depth": "infinity"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert inf_resp.status == 403
        assert b"propfind-finite-depth" in inf_resp.body


@pytest.mark.spec_invariant("I-PROPFIND-005")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_propfind_005_virtual_principal_collections_acl_filtering(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPFIND-005: virtual intermediate collections enforce ACL-before-existence and member filtering."""
    store = _make_backend_store(backend)
    read_priv = PropertyTag(DAV, DavPrivilege.READ)
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/users/alice/",
                display_name="Alice",
            ),
            PrincipalInfo(
                user_id="secret",
                principal_path="/principals/users/secret/",
                display_name="Secret",
            ),
            PrincipalInfo(
                user_id="hidden",
                principal_path="/principals/hidden/admin/",
                display_name="Hidden Admin",
            ),
        ]
    )
    for path, allowed_hrefs in (
        ("/principals/", ["/principals/users/alice/"]),
        ("/principals/users/", ["/principals/users/alice/"]),
        ("/principals/users/alice/", ["/principals/users/alice/"]),
        ("/principals/users/secret/", ["/principals/users/secret/"]),
        ("/principals/hidden/", ["/principals/hidden/admin/"]),
    ):
        await store.set_acl(
            path,
            serialize_acl(
                [
                    AccessControlEntry(principal_href=h, grant=(read_priv,))
                    for h in allowed_hrefs
                ]
            ),
        )
    app = create_app(
        store,
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href="/principals/hidden/admin/",
    )
    app.middlewares.insert(0, user_header_middleware)
    async with CalDavWireBridge(app=app) as wire:
        # Alice sees /principals/users/ but not unreadable /principals/hidden/.
        root_d1 = await wire.request(
            "PROPFIND",
            "/principals/",
            headers={**XML_HEADERS, **user_headers("alice"), "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth1",
                    "expected_hrefs": ["/principals/", "/principals/users/"],
                },
                response={
                    "status": root_d1.status,
                    "content_type": root_d1.header("Content-Type") or "",
                    "entries": _entries_for_principals(root_d1.body),
                },
            )
            == []
        )

        # Alice sees only herself inside /principals/users/ (secret omitted).
        users_d1 = await wire.request(
            "PROPFIND",
            "/principals/users/",
            headers={**XML_HEADERS, **user_headers("alice"), "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_depth1",
                    "expected_hrefs": [
                        "/principals/users/",
                        "/principals/users/alice/",
                    ],
                },
                response={
                    "status": users_d1.status,
                    "content_type": users_d1.header("Content-Type") or "",
                    "entries": _entries_for_principals(users_d1.body),
                },
            )
            == []
        )

        # Unreadable virtual collection and unmapped sibling both return 403 without leaking.
        for path, depth in (
            ("/principals/hidden/", "1"),
            ("/principals/hidden/", "0"),
            ("/principals/nonexistent/", "1"),
        ):
            denied = await wire.request(
                "PROPFIND",
                path,
                headers={**XML_HEADERS, **user_headers("alice"), "Depth": depth},
                body=_PRINCIPALS_PROPFIND_BODY,
            )
            assert (
                evaluate_raw(
                    "propfind_principals_enumeration",
                    policy=spec_policy,
                    operation={
                        "kind": "principals_access_denied",
                        "expected_status": 403,
                        "forbidden_tokens": [
                            "/principals/hidden/admin/",
                            "Hidden Admin",
                        ],
                    },
                    response={
                        "status": denied.status,
                        "body": denied.body.decode("utf-8"),
                    },
                )
                == []
            )

        # Slashless unauthorized virtual collection omits Content-Location (no existence oracle).
        denied_slashless = await wire.request(
            "PROPFIND",
            "/principals/hidden",
            headers={**XML_HEADERS, **user_headers("alice"), "Depth": "0"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert denied_slashless.status == 403
        assert denied_slashless.header("Content-Location") is None

    # Unauthenticated request on virtual intermediate collection returns 401 with challenge.
    store_auth = _make_backend_store(backend)
    app_auth = create_app(
        store_auth,
        principal_store=InMemoryPrincipalStore(
            principals=[
                PrincipalInfo(
                    user_id="secret",
                    principal_path="/principals/users/secret/",
                    display_name="Secret",
                )
            ]
        ),
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"secret": "pw"}),
            allow_anonymous=False,
            require_tls_for_basic=False,
        ),
        owner_href="/principals/users/secret/",
    )
    async with CalDavWireBridge(app=app_auth) as wire_auth:
        unauth = await wire_auth.request(
            "PROPFIND",
            "/principals/users/",
            headers={**XML_HEADERS, "Depth": "1"},
            body=_PRINCIPALS_PROPFIND_BODY,
        )
        assert (
            evaluate_raw(
                "propfind_principals_enumeration",
                policy=spec_policy,
                operation={
                    "kind": "principals_access_denied",
                    "expected_status": 401,
                    "forbidden_tokens": ["/principals/users/secret/", "Secret"],
                },
                response={
                    "status": unauth.status,
                    "www_authenticate": unauth.header("WWW-Authenticate") or "",
                    "body": unauth.body.decode("utf-8"),
                },
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_slashless_collection_content_location_header(
    backend: StoreBackend,
) -> None:
    """RFC 4918 §5.2 SHOULD: emit canonical trailing-slash Content-Location on slashless collections."""
    store = _make_backend_store(backend)
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/users/alice/",
                display_name="Alice",
            ),
        ]
    )
    app = create_app(store, principal_store=p_store, default_user="alice")
    async with CalDavWireBridge(app=app) as wire:
        assert (await wire.request("MKCOL", "/my%20work/")).status == 201
        assert (
            await wire.request(
                "PUT",
                "/my%20work/note.txt",
                headers={"Content-Type": "text/plain"},
                body=b"hello",
            )
        ).status == 201

        for path, expected in (
            ("/my%20work", "/my%20work/"),
            ("/my%20work?foo=1", "/my%20work/"),
            ("/principals", "/principals/"),
            ("/principals/users", "/principals/users/"),
            ("/principals/users/alice", "/principals/users/alice/"),
        ):
            resp = await wire.request(
                "PROPFIND",
                path,
                headers={**XML_HEADERS, "Depth": "0"},
                body=_ALLPROP_BODY,
            )
            assert resp.status == 207
            assert resp.header("Content-Location") == expected

        # Trailing-slash collections, leaf resources, and 404/OPTIONS omit Content-Location.
        for method, path, body in (
            ("PROPFIND", "/my%20work/", _ALLPROP_BODY),
            ("PROPFIND", "/principals/users/", _ALLPROP_BODY),
            ("PROPFIND", "/my%20work/note.txt", _ALLPROP_BODY),
            ("PROPFIND", "/missing", _ALLPROP_BODY),
            ("OPTIONS", "/my%20work", b""),
        ):
            resp = await wire.request(
                method,
                path,
                headers={**XML_HEADERS, "Depth": "0"},
                body=body,
            )
            assert resp.header("Content-Location") is None
