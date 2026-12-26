"""Live wire compliance suite for `I-XML-001` (RFC 4791 §1.2, §1.3)."""

from __future__ import annotations

import pytest

from .caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import (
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
