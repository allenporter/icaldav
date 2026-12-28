"""Live wire compliance suite for `I-XML-001`–`I-XML-003` (RFC 4791 §1.2–§1.3, RFC 4918 §14.18, §17)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from ..caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    ICS_HEADERS,
    XML_HEADERS,
    extract_dav_error_tag,
    make_ics,
    require_http_status_code,
)


@pytest.mark.spec_invariant("I-XML-001")
@pytest.mark.parametrize(
    "body",
    [
        b'<evil:calendar-query xmlns:evil="urn:evil"/>',
        b'<evil:calendar-multiget xmlns:evil="urn:evil"/>',
        b'<D:calendar-query xmlns:D="DAV:"/>',
        b"<calendar-query/>",
    ],
    ids=["spoofed-query", "spoofed-multiget", "dav-ns-query", "unqualified-root"],
)
async def test_i_xml_001_spoofed_report_root_rejected(
    bridge: CalDavWireBridge,
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-XML-001: spoofed REPORT root namespaces return 403 <D:supported-report/>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    resp = await bridge.request("REPORT", "/work/", headers=XML_HEADERS, body=body)
    assert (
        evaluate_raw(
            "xml_namespace_and_error_format",
            policy=spec_policy,
            operation={"kind": "spoofed_report_root"},
            response={
                "status": resp.status,
                "error_tag": extract_dav_error_tag(resp.body),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-XML-001")
@pytest.mark.parametrize(
    "body",
    [
        (
            b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
            b"<D:prop><getetag/></D:prop>"
            b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            b"</C:calendar-query>"
        ),
        (
            b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
            b"<D:prop><D:getetag/></D:prop>"
            b"<C:href>/work/a.ics</C:href>"
            b"</C:calendar-multiget>"
        ),
    ],
    ids=["unqualified-prop-child", "caldav-href-instead-of-dav-href"],
)
async def test_i_xml_001_wrong_namespace_child_rejected(
    bridge: CalDavWireBridge,
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-XML-001: unqualified DAV:prop children and wrong-namespace DAV:href fail with 400."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    resp = await bridge.request(
        "REPORT", "/work/", headers={"Depth": "1", **XML_HEADERS}, body=body
    )
    assert (
        evaluate_raw(
            "xml_namespace_and_error_format",
            policy=spec_policy,
            operation={"kind": "bad_namespace_child"},
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-XML-001")
@pytest.mark.parametrize(
    ("body", "forbidden_200_tag"),
    [
        (
            b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" '
            b'xmlns:D="DAV:" xmlns:E="urn:evil">'
            b"<D:prop><E:getetag/></D:prop>"
            b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            b"</C:calendar-query>",
            "{DAV:}getetag",
        ),
        (
            b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
            b"<C:prop><C:calendar-data/></C:prop>"
            b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            b"</C:calendar-query>",
            "{urn:ietf:params:xml:ns:caldav}calendar-data",
        ),
    ],
    ids=["custom-ns-getetag-not-dav-getetag", "caldav-prop-not-dav-prop"],
)
async def test_i_xml_001_foreign_namespace_elements_not_confused(
    bridge: CalDavWireBridge,
    body: bytes,
    forbidden_200_tag: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-XML-001: identically named elements in different namespaces never collide."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("ns-1", "A")
        )
    ).status == 201
    resp = await bridge.request(
        "REPORT", "/work/", headers={"Depth": "1", **XML_HEADERS}, body=body
    )
    leaked: list[str] = []
    if resp.status == 207:
        ms = parse_multistatus_verbatim(resp.body)
        for entry in ms.entries:
            for ps in entry.propstats:
                if require_http_status_code(ps.status) == 200:
                    leaked.extend(p.tag for p in ps.props if p.tag == forbidden_200_tag)
    assert (
        evaluate_raw(
            "xml_namespace_and_error_format",
            policy=spec_policy,
            operation={"kind": "namespace_not_confused"},
            response={"status": resp.status, "leaked_tags": leaked},
        )
        == []
    )


@pytest.mark.spec_invariant("I-XML-001")
async def test_i_xml_001_custom_ns_getetag_404_and_mixed_href_isolation(
    bridge: CalDavWireBridge,
) -> None:
    """I-XML-001: custom-ns getetag lands in 404 propstat and CALDAV:href is ignored in multiget."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("ns-a", "A")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/work/secret.ics",
            headers=ICS_HEADERS,
            body=make_ics("ns-secret", "Secret"),
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", **XML_HEADERS},
        body=(
            b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" '
            b'xmlns:D="DAV:" xmlns:E="urn:evil">'
            b"<D:prop><E:getetag/></D:prop>"
            b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            b"</C:calendar-query>"
        ),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)
    not_found_tags = {
        p.tag
        for entry in ms.entries
        for ps in entry.propstats
        if require_http_status_code(ps.status) == 404
        for p in ps.props
    }
    assert "{urn:evil}getetag" in not_found_tags

    mixed_mg = await bridge.request(
        "REPORT",
        "/work/",
        headers=XML_HEADERS,
        body=(
            b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
            b"<D:prop><D:getetag/></D:prop>"
            b"<D:href>/work/a.ics</D:href><C:href>/work/secret.ics</C:href>"
            b"</C:calendar-multiget>"
        ),
    )
    assert mixed_mg.status == 207
    assert [e.href for e in parse_multistatus_verbatim(mixed_mg.body).entries] == [
        "/work/a.ics"
    ]


@pytest.mark.spec_invariant("I-XML-001")
async def test_i_xml_001_precondition_responses_use_dav_error_element(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-XML-001: 403 and 409 precondition failures wrap the exact tag under <DAV:error>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("dup-1", "A")
        )
    ).status == 201

    bad_filter = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", **XML_HEADERS},
        body=(
            b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
            b"<D:prop><D:getetag/></D:prop>"
            b'<C:filter><C:comp-filter name="VEVENT"/></C:filter>'
            b"</C:calendar-query>"
        ),
    )
    assert (
        evaluate_raw(
            "xml_namespace_and_error_format",
            policy=spec_policy,
            operation={
                "kind": "precondition_error",
                "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}valid-filter",
            },
            response={
                "status": bad_filter.status,
                "error_tag": extract_dav_error_tag(bad_filter.body),
            },
        )
        == []
    )

    uid_conflict = await bridge.request(
        "PUT", "/work/b.ics", headers=ICS_HEADERS, body=make_ics("dup-1", "B")
    )
    assert (
        evaluate_raw(
            "xml_namespace_and_error_format",
            policy=spec_policy,
            operation={
                "kind": "precondition_error",
                "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}no-uid-conflict",
            },
            response={
                "status": uid_conflict.status,
                "error_tag": extract_dav_error_tag(uid_conflict.body),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-XML-002")
@pytest.mark.parametrize(
    ("method", "path", "headers", "baseline_body", "ext_body", "expected_statuses"),
    [
        (
            "PROPFIND",
            "/work/",
            {"Depth": "0", **XML_HEADERS},
            b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>',
            (
                b'<D:propfind xmlns:D="DAV:" xmlns:X="urn:example:ext">'
                b"<X:root-ext><D:propname/></X:root-ext>"
                b"<D:allprop><X:empty-ext/></D:allprop>"
                b"</D:propfind>"
            ),
            [207],
        ),
        (
            "PROPPATCH",
            "/work/",
            XML_HEADERS,
            (
                b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:ext">'
                b"<D:set><D:prop><X:note>ok</X:note></D:prop></D:set>"
                b"</D:propertyupdate>"
            ),
            (
                b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:ext">'
                b"<X:top-ext/>"
                b"<D:set><X:set-ext/><D:prop><X:note>ok</X:note></D:prop></D:set>"
                b"</D:propertyupdate>"
            ),
            [207],
        ),
        (
            "REPORT",
            "/work/",
            {"Depth": "1", **XML_HEADERS},
            (
                b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b"<D:allprop/>"
                b'<C:filter><C:comp-filter name="VCALENDAR">'
                b'<C:comp-filter name="VEVENT">'
                b'<C:time-range start="20260101T000000Z" end="20270101T000000Z"/>'
                b"</C:comp-filter></C:comp-filter></C:filter>"
                b"</C:calendar-query>"
            ),
            (
                b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" '
                b'xmlns:D="DAV:" xmlns:X="urn:example:ext">'
                b"<X:q-ext/><D:allprop><X:ap-ext/></D:allprop>"
                b'<C:filter><X:f-ext/><C:comp-filter name="VCALENDAR">'
                b'<X:cf-ext/><C:comp-filter name="VEVENT">'
                b'<C:time-range start="20260101T000000Z" end="20270101T000000Z"><X:tr-ext/></C:time-range>'
                b"</C:comp-filter></C:comp-filter></C:filter>"
                b"</C:calendar-query>"
            ),
            [207],
        ),
    ],
    ids=[
        "propfind-empty-ext",
        "proppatch-nested-ext",
        "calendar-query-nested-ext",
    ],
)
async def test_i_xml_002_foreign_extensions_ignored_live(
    bridge: CalDavWireBridge,
    method: str,
    path: str,
    headers: dict[str, str],
    baseline_body: bytes,
    ext_body: bytes,
    expected_statuses: list[int],
    spec_policy: PolicyConfig,
) -> None:
    """I-XML-002: foreign extensions yield identical wire responses on /work/."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("ext-1", "A")
        )
    ).status == 201
    baseline = await bridge.request(method, path, headers=headers, body=baseline_body)
    resp = await bridge.request(method, path, headers=headers, body=ext_body)
    assert (
        evaluate_raw(
            "xml_extensibility_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "foreign_extension_ignored",
                "expected_statuses": expected_statuses,
            },
            response={
                "status": resp.status,
                "body_matches_expected": resp.body == baseline.body,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-XML-002")
async def test_i_xml_002_lock_mkcalendar_and_principal_extensions_live(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-XML-002: MKCALENDAR, LOCK, principal-match, and principal-search-property-set ignore extensions."""
    mk_resp = await bridge.request(
        "MKCALENDAR",
        "/work/",
        headers=XML_HEADERS,
        body=(
            b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" '
            b'xmlns:D="DAV:" xmlns:X="urn:example:ext">'
            b"<X:root-ext/>"
            b"<D:set><C:ext/><D:prop><D:displayname>Work</D:displayname></D:prop></D:set>"
            b"</C:mkcalendar>"
        ),
    )
    assert (
        evaluate_raw(
            "xml_extensibility_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "foreign_extension_ignored",
                "expected_statuses": [201],
            },
            response={
                "status": mk_resp.status,
                "body_matches_expected": mk_resp.body == b"",
            },
        )
        == []
    )

    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("ext-lock", "A")
        )
    ).status == 201
    lock_resp = await bridge.request(
        "LOCK",
        "/work/a.ics",
        headers={"Depth": "0", **XML_HEADERS},
        body=(
            b'<D:lockinfo xmlns:D="DAV:" xmlns:X="urn:example:ext">'
            b"<D:lockscope><X:s-ext/><D:exclusive><X:e-ext/></D:exclusive></D:lockscope>"
            b"<D:locktype><X:t-ext/><D:write><X:w-ext/></D:write></D:locktype>"
            b"</D:lockinfo>"
        ),
    )
    lock_root = ET.fromstring(lock_resp.body)
    lock_ok = (
        lock_root.find(".//{DAV:}lockscope/{DAV:}exclusive") is not None
        and lock_root.find(".//{DAV:}locktype/{DAV:}write") is not None
    )
    assert (
        evaluate_raw(
            "xml_extensibility_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "foreign_extension_ignored",
                "expected_statuses": [200],
            },
            response={"status": lock_resp.status, "body_matches_expected": lock_ok},
        )
        == []
    )

    psps_base = await bridge.request(
        "REPORT",
        "/principals/",
        headers={"Depth": "0", **XML_HEADERS},
        body=b'<D:principal-search-property-set xmlns:D="DAV:"/>',
    )
    psps_ext = await bridge.request(
        "REPORT",
        "/principals/",
        headers={"Depth": "0", **XML_HEADERS},
        body=(
            b'<D:principal-search-property-set xmlns:D="DAV:" xmlns:X="urn:example:ext">'
            b"<X:ext/></D:principal-search-property-set>"
        ),
    )
    assert (
        evaluate_raw(
            "xml_extensibility_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "foreign_extension_ignored",
                "expected_statuses": [200],
            },
            response={
                "status": psps_ext.status,
                "body_matches_expected": psps_ext.body == psps_base.body,
            },
        )
        == []
    )

    pm_base = await bridge.request(
        "REPORT",
        "/principals/",
        headers={"Depth": "0", **XML_HEADERS},
        body=(
            b'<D:principal-match xmlns:D="DAV:">'
            b"<D:principal-property><D:owner/></D:principal-property>"
            b"</D:principal-match>"
        ),
    )
    pm_ext = await bridge.request(
        "REPORT",
        "/principals/",
        headers={"Depth": "0", **XML_HEADERS},
        body=(
            b'<D:principal-match xmlns:D="DAV:" xmlns:X="urn:example:ext">'
            b"<D:principal-property><D:owner><X:ext/></D:owner></D:principal-property>"
            b"</D:principal-match>"
        ),
    )
    assert (
        evaluate_raw(
            "xml_extensibility_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "foreign_extension_ignored",
                "expected_statuses": [207],
            },
            response={
                "status": pm_ext.status,
                "body_matches_expected": pm_ext.body == pm_base.body,
            },
        )
        == []
    )

    assert (await bridge.request("MKCALENDAR", "/acl-base/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/acl-ext/")).status == 201
    acl_base = await bridge.request(
        "ACL",
        "/acl-base/",
        headers=XML_HEADERS,
        body=(
            b'<D:acl xmlns:D="DAV:"><D:ace>'
            b"<D:principal><D:all/></D:principal>"
            b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
            b"</D:ace></D:acl>"
        ),
    )
    acl_ext = await bridge.request(
        "ACL",
        "/acl-ext/",
        headers=XML_HEADERS,
        body=(
            b'<D:acl xmlns:D="DAV:" xmlns:X="urn:example:ext"><X:top/><D:ace>'
            b"<D:principal><D:all><X:e/></D:all></D:principal>"
            b"<D:grant><D:privilege><D:read><X:r/></D:read></D:privilege></D:grant>"
            b"</D:ace></D:acl>"
        ),
    )
    assert (
        evaluate_raw(
            "xml_extensibility_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "foreign_extension_ignored",
                "expected_statuses": [200],
            },
            response={
                "status": acl_ext.status,
                "body_matches_expected": acl_ext.body == acl_base.body,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-XML-002")
@pytest.mark.parametrize(
    ("method", "path", "headers", "body"),
    [
        (
            "MKCALENDAR",
            "/mk-bad/",
            XML_HEADERS,
            (
                b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b"<C:bogus/><D:set><D:prop><D:displayname>Bad</D:displayname></D:prop></D:set>"
                b"</C:mkcalendar>"
            ),
        ),
        (
            "PROPPATCH",
            "/work/",
            XML_HEADERS,
            (
                b'<D:propertyupdate xmlns:D="DAV:">'
                b"<D:set><D:bogus/><D:prop><D:displayname>x</D:displayname></D:prop></D:set>"
                b"</D:propertyupdate>"
            ),
        ),
        (
            "REPORT",
            "/work/",
            {"Depth": "0", **XML_HEADERS},
            (
                b'<D:sync-collection xmlns:D="DAV:">'
                b"<D:sync-token/><D:sync-level>1</D:sync-level><D:prop/><D:bogus/>"
                b"</D:sync-collection>"
            ),
        ),
        (
            "REPORT",
            "/work/",
            {"Depth": "1", **XML_HEADERS},
            (
                b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b'<C:time-range start="20260101T000000Z" end="20270101T000000Z"/>'
                b"<C:bogus/></C:free-busy-query>"
            ),
        ),
        (
            "REPORT",
            "/principals/",
            {"Depth": "0", **XML_HEADERS},
            (
                b'<D:principal-property-search xmlns:D="DAV:" '
                b'xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>a</D:match></D:property-search>"
                b"<D:prop/><C:calendar-home-set/><D:displayname/>"
                b"</D:principal-property-search>"
            ),
        ),
    ],
    ids=[
        "mkcalendar-unknown-caldav-child",
        "proppatch-unknown-dav-child",
        "sync-unknown-dav-child",
        "freebusy-unknown-caldav-child",
        "pps-sibling-displayname",
    ],
)
async def test_i_xml_002_reserved_ns_child_rejected_live(
    bridge: CalDavWireBridge,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-XML-002: unexpected reserved-namespace children return 400 Bad Request."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    resp = await bridge.request(method, path, headers=headers, body=body)
    assert (
        evaluate_raw(
            "xml_extensibility_and_ordering",
            policy=spec_policy,
            operation={"kind": "reserved_ns_child_rejected"},
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-XML-003")
@pytest.mark.parametrize(
    ("method", "path", "headers", "body"),
    [
        (
            "PROPFIND",
            "/work/",
            {"Depth": "0", **XML_HEADERS},
            '<D:propfind xmlns:D="DAV:">\u00a0<D:allprop/></D:propfind>'.encode(),
        ),
        (
            "PROPPATCH",
            "/work/",
            XML_HEADERS,
            '<D:propertyupdate xmlns:D="DAV:"><D:set>\u00a0<D:prop/></D:set></D:propertyupdate>'.encode(),
        ),
        (
            "REPORT",
            "/work/",
            {"Depth": "1", **XML_HEADERS},
            (
                '<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                '<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR">'
                "\u00a0</C:comp-filter></C:filter></C:calendar-query>"
            ).encode(),
        ),
    ],
    ids=[
        "propfind-nbsp",
        "proppatch-set-nbsp",
        "comp-filter-nbsp",
    ],
)
async def test_i_xml_003_non_xml_whitespace_or_text_rejected_live(
    bridge: CalDavWireBridge,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-XML-003: non-XML-1.0 whitespace (U+00A0) in element-only containers returns 400."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    resp = await bridge.request(method, path, headers=headers, body=body)
    assert (
        evaluate_raw(
            "xml_element_only_and_pcdata_content",
            policy=spec_policy,
            operation={"kind": "non_xml_whitespace_or_text_rejected"},
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-XML-003")
@pytest.mark.parametrize(
    ("path", "headers", "body"),
    [
        (
            "/work/",
            XML_HEADERS,
            (
                b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" '
                b'xmlns:D="DAV:" xmlns:X="urn:ext">'
                b"<D:prop><D:getetag/></D:prop><D:href>/work/a.ics<X:bad/></D:href>"
                b"</C:calendar-multiget>"
            ),
        ),
        (
            "/work/",
            {"Depth": "1", **XML_HEADERS},
            (
                b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" '
                b'xmlns:D="DAV:" xmlns:X="urn:ext">'
                b'<C:filter><C:comp-filter name="VCALENDAR">'
                b'<C:prop-filter name="SUMMARY"><C:text-match>hi<X:bad/></C:text-match></C:prop-filter>'
                b"</C:comp-filter></C:filter></C:calendar-query>"
            ),
        ),
        (
            "/principals/",
            {"Depth": "0", **XML_HEADERS},
            (
                b'<D:principal-property-search xmlns:D="DAV:" xmlns:X="urn:ext">'
                b"<D:property-search><D:prop><D:displayname/></D:prop>"
                b"<D:match>a<X:bad/></D:match></D:property-search>"
                b"</D:principal-property-search>"
            ),
        ),
    ],
    ids=[
        "multiget-href-child-element",
        "text-match-child-element",
        "principal-match-child-element",
    ],
)
async def test_i_xml_003_pcdata_child_element_rejected_live(
    bridge: CalDavWireBridge,
    path: str,
    headers: dict[str, str],
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-XML-003: child elements inside #PCDATA elements return 400 Bad Request."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    resp = await bridge.request("REPORT", path, headers=headers, body=body)
    assert (
        evaluate_raw(
            "xml_element_only_and_pcdata_content",
            policy=spec_policy,
            operation={"kind": "pcdata_child_element_rejected"},
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-XML-002")
@pytest.mark.parametrize(
    ("method", "path", "headers", "baseline_body", "alt_body", "expected_statuses"),
    [
        (
            "REPORT",
            "/principals/",
            {"Depth": "0", **XML_HEADERS},
            (
                b'<D:principal-property-search xmlns:D="DAV:">'
                b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>a</D:match></D:property-search>"
                b"<D:prop><D:displayname/></D:prop>"
                b"</D:principal-property-search>"
            ),
            (
                b'<D:principal-property-search xmlns:D="DAV:">'
                b"<D:prop><D:displayname/></D:prop>"
                b"<D:property-search><D:match>a</D:match><D:prop><D:displayname/></D:prop></D:property-search>"
                b"</D:principal-property-search>"
            ),
            [207],
        ),
        (
            "REPORT",
            "/principals/",
            {"Depth": "0", **XML_HEADERS},
            (
                b'<D:principal-property-search xmlns:D="DAV:">'
                b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>a</D:match></D:property-search>"
                b"<D:prop/><D:apply-to-principal-collection-set/>"
                b"</D:principal-property-search>"
            ),
            (
                b'<D:principal-property-search xmlns:D="DAV:">'
                b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>a</D:match></D:property-search>"
                b"<D:apply-to-principal-collection-set/><D:prop/>"
                b"</D:principal-property-search>"
            ),
            [207],
        ),
        (
            "PROPFIND",
            "/work/",
            {"Depth": "0", **XML_HEADERS},
            b'<D:propfind xmlns:D="DAV:"><D:prop/></D:propfind>',
            b'<D:propfind xmlns:D="DAV:"><D:prop/></D:propfind>',
            [207],
        ),
    ],
    ids=[
        "pps-prop-and-match-reordered",
        "pps-apply-pcs-before-empty-prop",
        "propfind-empty-prop",
    ],
)
async def test_i_xml_002_valid_order_and_empty_prop_accepted_live(
    bridge: CalDavWireBridge,
    method: str,
    path: str,
    headers: dict[str, str],
    baseline_body: bytes,
    alt_body: bytes,
    expected_statuses: list[int],
    spec_policy: PolicyConfig,
) -> None:
    """I-XML-002: valid element reorderings and empty <DAV:prop/> match baseline responses."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    baseline = await bridge.request(method, path, headers=headers, body=baseline_body)
    resp = await bridge.request(method, path, headers=headers, body=alt_body)
    assert (
        evaluate_raw(
            "xml_extensibility_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "valid_order_and_empty_prop_accepted",
                "expected_statuses": expected_statuses,
            },
            response={
                "status": resp.status,
                "body_matches_expected": (
                    resp.body == baseline.body and b"multistatus" in resp.body
                ),
            },
        )
        == []
    )
