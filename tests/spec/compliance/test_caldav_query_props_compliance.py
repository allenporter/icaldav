"""Live wire compliance suite for REPORT property selection, `expand-property`, `supported-report-set`, and `calendar-data` attributes (`I-QUERY-005`, `009`, `010`, `017`, `018`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from ..caldav_bridge import (
    CalDavWireBridge,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    CALDAV_DATA,
    DAV_GETETAG,
    ICS_HEADERS,
    XML_HEADERS,
    build_multiget_body,
    extract_dav_error_tag,
    make_component_ics,
    make_ics,
    multiget_ok_entry_dict,
    user_headers,
)


@pytest.mark.spec_invariant("I-QUERY-005")
@pytest.mark.parametrize(
    "target",
    ["/", "/principals/user/", "/work/", "/work/ev.ics"],
    ids=["root", "principal", "calendar", "resource"],
)
async def test_i_query_005_supported_report_set_advertises_expand_property(
    bridge: CalDavWireBridge,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-005: DAV:supported-report-set advertises {DAV:}expand-property on every target kind."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=make_ics("u-exp", "Exp")
        )
    ).status == 201
    rep = await bridge.request(
        "PROPFIND",
        target,
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:supported-report-set/></D:prop></D:propfind>'
        ),
    )
    ms = parse_multistatus_verbatim(rep.body)
    srs_props = ms.entries[0].propstats[0].props_by_tag("{DAV:}supported-report-set")
    assert len(srs_props) == 1
    srs_el = ET.fromstring(srs_props[0].xml)
    reports = [
        rep_child.tag
        for sr in srs_el.findall("{DAV:}supported-report")
        for rep_el in sr.findall("{DAV:}report")
        for rep_child in rep_el
    ]
    assert (
        evaluate_raw(
            "query_expand_property_report",
            policy=spec_policy,
            operation={"kind": "supported_report_set"},
            response={"status": rep.status, "supported_reports": reports},
        )
        == []
    )


def _summarize_expanded_response(resp_el: ET.Element) -> dict[str, object]:
    """Summarize one nested `<DAV:response>` element's status and 200 OK child prop tags."""
    ok_propstats = [
        ps
        for ps in resp_el.findall("{DAV:}propstat")
        if parse_http_status_code(ps.findtext("{DAV:}status")) == 200
    ]
    direct_status = resp_el.findtext("{DAV:}status")
    status = (
        200
        if ok_propstats and direct_status is None
        else parse_http_status_code(direct_status)
    )
    ok_props = [
        p.tag
        for ps in ok_propstats
        for prop_el in ps.findall("{DAV:}prop")
        for p in prop_el
    ]
    return {
        "href": resp_el.findtext("{DAV:}href") or "",
        "status": status,
        "ok_props": ok_props,
    }


@pytest.mark.spec_invariant("I-QUERY-005")
async def test_i_query_005_expand_property_replaces_hrefs_recursively(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-005: DAV:expand-property replaces DAV:href in DAV:owner (2 hops) and DAV:acl."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:expand-property xmlns:D="DAV:">'
        b'  <D:property name="owner">'
        b'    <D:property name="principal-URL">'
        b'      <D:property name="resourcetype"/>'
        b"    </D:property>"
        b"  </D:property>"
        b'  <D:property name="acl">'
        b'    <D:property name="resourcetype"/>'
        b"  </D:property>"
        b"</D:expand-property>"
    )
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=body,
    )
    ms = parse_multistatus_verbatim(rep.body)

    owner_el = ET.fromstring(
        ms.entries[0].propstats[0].props_by_tag("{DAV:}owner")[0].xml
    )
    hop1 = owner_el.find("{DAV:}response")
    assert hop1 is not None
    hop2 = hop1.find(".//{DAV:}principal-URL/{DAV:}response")
    assert hop2 is not None
    for resp_el, expected_child, raw_href_elems in (
        (hop1, ["{DAV:}principal-URL"], owner_el.findall("{DAV:}href")),
        (
            hop2,
            ["{DAV:}resourcetype"],
            hop1.findall(".//{DAV:}principal-URL/{DAV:}href"),
        ),
    ):
        assert (
            evaluate_raw(
                "query_expand_property_report",
                policy=spec_policy,
                operation={
                    "kind": "expand_success",
                    "expected_expanded_hrefs": ["/principals/user/"],
                    "expected_child_props": {"/principals/user/": expected_child},
                },
                response={
                    "status": rep.status,
                    "expanded_response_hrefs": [resp_el.findtext("{DAV:}href") or ""],
                    "expanded_responses": [_summarize_expanded_response(resp_el)],
                    "remaining_hrefs": [
                        el.text or "" for el in raw_href_elems if el.text
                    ],
                },
            )
            == []
        )

    acl_el = ET.fromstring(ms.entries[0].propstats[0].props_by_tag("{DAV:}acl")[0].xml)
    acl_nested = acl_el.findall(".//{DAV:}principal/{DAV:}response")
    assert len(acl_nested) == 1
    assert (
        evaluate_raw(
            "query_expand_property_report",
            policy=spec_policy,
            operation={
                "kind": "expand_success",
                "expected_expanded_hrefs": ["/principals/user/"],
                "expected_child_props": {"/principals/user/": ["{DAV:}resourcetype"]},
            },
            response={
                "status": rep.status,
                "expanded_response_hrefs": [
                    el.findtext("{DAV:}href") or "" for el in acl_nested
                ],
                "expanded_responses": [
                    _summarize_expanded_response(el) for el in acl_nested
                ],
                "remaining_hrefs": [
                    c.text or ""
                    for c in acl_el.findall(".//{DAV:}principal/{DAV:}href")
                    if c.text
                ],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-005")
async def test_i_query_005_expand_property_denies_unauthorized_target(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-005 (security guard): denied expanded target returns 403 and leaks zero properties."""
    acl_body = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    expand_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="owner"><D:property name="displayname"/></D:property>'
        b"</D:expand-property>"
    )
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers={"X-Test-User": "alice"}
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/",
            headers={"X-Test-User": "alice", "Content-Type": "application/xml"},
            body=acl_body,
        )
    ).status == 200
    rep = await multi_user_bridge.request(
        "REPORT",
        "/cal/",
        headers={
            "X-Test-User": "bob",
            "Depth": "0",
            "Content-Type": "application/xml",
        },
        body=expand_body,
    )
    assert ET.fromstring(rep.body).find(".//{DAV:}displayname") is None
    ms = parse_multistatus_verbatim(rep.body)
    owner_xml = ms.entries[0].propstats[0].props_by_tag("{DAV:}owner")[0].xml
    sub_resp = ET.fromstring(owner_xml).find("{DAV:}response")
    assert sub_resp is not None
    target_status = parse_http_status_code(sub_resp.findtext("{DAV:}status"))
    leaked = [
        p.tag
        for ps in sub_resp.findall("{DAV:}propstat")
        if parse_http_status_code(ps.findtext("{DAV:}status")) == 200
        for prop_el in ps.findall("{DAV:}prop")
        for p in prop_el
    ]
    assert (
        evaluate_raw(
            "query_expand_property_report",
            policy=spec_policy,
            operation={"kind": "expand_denied"},
            response={
                "status": rep.status,
                "target_status": target_status,
                "leaked_ok_props": leaked,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-005")
@pytest.mark.parametrize(
    "bad_body",
    [
        b'<D:expand-property xmlns:D="DAV:">unexpected-text</D:expand-property>',
        b'<D:expand-property xmlns:D="DAV:"><D:property/></D:expand-property>',
    ],
    ids=["unexpected-text", "missing-name"],
)
async def test_i_query_005_malformed_expand_property_returns_400(
    bridge: CalDavWireBridge,
    bad_body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-005: malformed DAV:expand-property requests return 400 Bad Request."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=bad_body,
    )
    assert (
        evaluate_raw(
            "query_expand_property_report",
            policy=spec_policy,
            operation={"kind": "invalid_request"},
            response={"status": rep.status},
        )
        == []
    )
    unknown = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=b'<X:expand-property xmlns:X="urn:wrong"/>',
    )
    assert unknown.status == 403
    assert extract_dav_error_tag(unknown.body) == "{DAV:}supported-report"


def _calendar_query_propstat_entries(body: bytes) -> list[dict[str, object]]:
    ms = parse_multistatus_verbatim(body)
    entries: list[dict[str, object]] = []
    for entry in ms.entries:
        ok_props: dict[str, str] = {}
        duplicate_ok_props: list[str] = []
        not_found_props: list[str] = []
        other_statuses: list[int | None] = []
        for ps in entry.propstats:
            code = parse_http_status_code(ps.status)
            if code == 200:
                for prop in ps.props:
                    if prop.tag in ok_props:
                        duplicate_ok_props.append(prop.tag)
                    else:
                        ok_props[prop.tag] = prop.text
            elif code == 404:
                for prop in ps.props:
                    not_found_props.append(prop.tag)
            else:
                other_statuses.append(code)
        entries.append(
            {
                "href": entry.href,
                "ok_props": ok_props,
                "duplicate_ok_props": duplicate_ok_props,
                "not_found_props": not_found_props,
                "other_propstat_statuses": other_statuses,
                "direct_statuses": list(entry.statuses),
            }
        )
    return entries


def _build_props_query_body(props_xml: str, *, comp_name: str = "VEVENT") -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" '
        'xmlns:X="urn:example">'
        f"<D:prop>{props_xml}</D:prop>"
        f'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="{comp_name}"/>'
        "</C:comp-filter></C:filter>"
        "</C:calendar-query>"
    ).encode()


@pytest.mark.spec_invariant("I-QUERY-009")
async def test_i_query_009_requested_live_dead_and_missing_props(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-009: calendar-query returns live/dead props (200), missing props (404), and deduped tags."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    vtodo_ics = make_component_ics("VTODO", "u-todo-p", "TodoProps")
    vjournal_ics = make_component_ics("VJOURNAL", "u-jour-p", "JournalProps")
    for href, body in (
        ("/work/ev.ics", make_ics("u-prop", "Props")),
        ("/work/todo.ics", vtodo_ics),
        ("/work/journal.ics", vjournal_ics),
    ):
        assert (
            await bridge.request("PUT", href, headers=ICS_HEADERS, body=body)
        ).status == 201
    get = await bridge.request("GET", "/work/ev.ics")
    assert get.status == 200
    etag = get.header("ETag")
    assert etag is not None
    patch = await bridge.request(
        "PROPPATCH",
        "/work/ev.ics",
        headers={"Content-Type": "application/xml"},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example">'
            b"<D:set><D:prop><X:color>blue</X:color></D:prop></D:set>"
            b"</D:propertyupdate>"
        ),
    )
    assert patch.status == 207
    # RFC 4791 §9.6: CALDAV:calendar-data is not a WebDAV property and cannot be set via PROPPATCH.
    bad_shadow = await bridge.request(
        "PROPPATCH",
        "/work/ev.ics",
        headers={"Content-Type": "application/xml"},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:set><D:prop><C:calendar-data>SHADOWED</C:calendar-data></D:prop></D:set>"
            b"</D:propertyupdate>"
        ),
    )
    assert bad_shadow.status == 207
    shadow_ms = parse_multistatus_verbatim(bad_shadow.body)
    assert any(
        parse_http_status_code(ps.status) == 403
        for ps in shadow_ms.entries[0].propstats
    )

    mixed_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_props_query_body(
            "<D:getetag/><D:getetag/><C:calendar-data/><X:color/>"
            "<D:displayname/><X:missing/><X:missing/>"
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_requested_props",
            policy=spec_policy,
            operation={
                "expected_href": "/work/ev.ics",
                "expected_200_props": {
                    DAV_GETETAG: etag,
                    CALDAV_DATA: get.body.decode("utf-8").replace("\r\n", "\n"),
                    "{urn:example}color": "blue",
                },
                "expected_404_props": ["{DAV:}displayname", "{urn:example}missing"],
            },
            response={
                "status": mixed_rep.status,
                "entries": _calendar_query_propstat_entries(mixed_rep.body)
                if mixed_rep.status == 207
                else [],
            },
        )
        == []
    )

    missing_only_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_props_query_body("<X:missing/>"),
    )
    assert (
        evaluate_raw(
            "query_calendar_requested_props",
            policy=spec_policy,
            operation={
                "expected_href": "/work/ev.ics",
                "expected_200_props": {},
                "expected_404_props": ["{urn:example}missing"],
            },
            response={
                "status": missing_only_rep.status,
                "entries": _calendar_query_propstat_entries(missing_only_rep.body)
                if missing_only_rep.status == 207
                else [],
            },
        )
        == []
    )

    for comp_name, href in (
        ("VTODO", "/work/todo.ics"),
        ("VJOURNAL", "/work/journal.ics"),
    ):
        comp_get = await bridge.request("GET", href)
        comp_etag = comp_get.header("ETag")
        assert comp_get.status == 200 and comp_etag is not None
        comp_rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=_build_props_query_body(
                "<D:getetag/><X:missing/>", comp_name=comp_name
            ),
        )
        assert (
            evaluate_raw(
                "query_calendar_requested_props",
                policy=spec_policy,
                operation={
                    "expected_href": href,
                    "expected_200_props": {DAV_GETETAG: comp_etag},
                    "expected_404_props": ["{urn:example}missing"],
                },
                response={
                    "status": comp_rep.status,
                    "entries": _calendar_query_propstat_entries(comp_rep.body)
                    if comp_rep.status == 207
                    else [],
                },
            )
            == []
        )

    live_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_props_query_body(
            "<D:getlastmodified/><D:resourcetype/><D:supported-report-set/>"
            "<D:lockdiscovery/><D:owner/><D:current-user-privilege-set/>"
        ),
    )
    assert live_rep.status == 207
    live_entries = _calendar_query_propstat_entries(live_rep.body)
    assert len(live_entries) == 1
    assert live_entries[0]["not_found_props"] == []
    live_ok = live_entries[0]["ok_props"]
    assert isinstance(live_ok, dict)
    assert set(live_ok) == {
        "{DAV:}getlastmodified",
        "{DAV:}resourcetype",
        "{DAV:}supported-report-set",
        "{DAV:}lockdiscovery",
        "{DAV:}owner",
        "{DAV:}current-user-privilege-set",
    }


@pytest.mark.spec_invariant("I-QUERY-009")
async def test_i_query_009_acl_denied_and_mixed_child_allow(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-QUERY-009 (security guard): DAV:acl denies anon/read-only/read-acl-only and filters mixed children."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/aclq/", headers=user_headers("alice")
        )
    ).status == 201
    for href, uid, summary in (
        ("/aclq/pub.ics", "u-pub", "Public"),
        ("/aclq/priv.ics", "u-priv", "Private"),
    ):
        assert (
            await multi_user_bridge.request(
                "PUT",
                href,
                headers={**ICS_HEADERS, **user_headers("alice")},
                body=make_ics(uid, summary),
            )
        ).status == 201
    acl_query = _build_props_query_body("<D:acl/>")
    anon_denied = await multi_user_bridge.request(
        "REPORT",
        "/aclq/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=acl_query,
    )
    assert anon_denied.status == 403
    assert ET.fromstring(anon_denied.body).find("{DAV:}need-privileges") is not None

    for privs in (("<D:read/>",), ("<D:read-acl/>",)):
        grant = "".join(f"<D:privilege>{p}</D:privilege>" for p in privs)
        acl_body = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
            + f"<D:grant>{grant}</D:grant></D:ace></D:acl>".encode()
        )
        assert (
            await multi_user_bridge.request(
                "ACL",
                "/aclq/",
                headers={"Content-Type": "application/xml", **user_headers("alice")},
                body=acl_body,
            )
        ).status == 200
        denied = await multi_user_bridge.request(
            "REPORT",
            "/aclq/",
            headers={
                "Depth": "1",
                "Content-Type": "application/xml",
                **user_headers("bob"),
            },
            body=acl_query,
        )
        assert denied.status == 403
        assert ET.fromstring(denied.body).find("{DAV:}need-privileges") is not None
        assert b"Private" not in denied.body
        assert b"/aclq/priv.ics" not in denied.body

    acl_both = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege>"
        b"<D:privilege><D:read-acl/></D:privilege></D:grant></D:ace></D:acl>"
    )
    acl_read_only = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
    )
    for target, body in (
        ("/aclq/", acl_both),
        ("/aclq/pub.ics", acl_both),
        ("/aclq/priv.ics", acl_read_only),
    ):
        assert (
            await multi_user_bridge.request(
                "ACL",
                target,
                headers={"Content-Type": "application/xml", **user_headers("alice")},
                body=body,
            )
        ).status == 200
    allowed = await multi_user_bridge.request(
        "REPORT",
        "/aclq/",
        headers={
            "Depth": "1",
            "Content-Type": "application/xml",
            **user_headers("bob"),
        },
        body=acl_query,
    )
    assert allowed.status == 207
    assert b"Private" not in allowed.body
    assert b"/aclq/priv.ics" not in allowed.body
    allowed_entries = _calendar_query_propstat_entries(allowed.body)
    assert [e["href"] for e in allowed_entries] == ["/aclq/pub.ics"]
    assert allowed_entries[0]["not_found_props"] == []
    allowed_ok = allowed_entries[0]["ok_props"]
    assert isinstance(allowed_ok, dict)
    assert list(allowed_ok) == ["{DAV:}acl"]


@pytest.mark.spec_invariant("I-QUERY-010")
@pytest.mark.parametrize(
    ("target", "op_kind"),
    [
        ("/srs/", "supported_report_set_collection"),
        ("/srs/ev.ics", "supported_report_set_resource"),
    ],
    ids=["calendar-collection", "calendar-object-resource"],
)
async def test_i_query_010_supported_report_set_by_target(
    bridge: CalDavWireBridge,
    target: str,
    op_kind: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-010: calendar collections and leaf resources advertise exact supported reports without duplicates."""
    assert (await bridge.request("MKCALENDAR", "/srs/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/srs/ev.ics", headers=ICS_HEADERS, body=make_ics("u-srs", "SRS")
        )
    ).status == 201
    rep = await bridge.request(
        "PROPFIND",
        target,
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:supported-report-set/></D:prop></D:propfind>'
        ),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)
    assert len(ms.entries) == 1
    assert len(ms.entries[0].propstats) == 1
    assert parse_http_status_code(ms.entries[0].propstats[0].status) == 200
    srs_props = ms.entries[0].propstats[0].props_by_tag("{DAV:}supported-report-set")
    assert len(srs_props) == 1
    srs_el = ET.fromstring(srs_props[0].xml)
    reports = [
        rep_child.tag
        for sr in srs_el.findall("{DAV:}supported-report")
        for rep_el in sr.findall("{DAV:}report")
        for rep_child in rep_el
    ]
    assert (
        evaluate_raw(
            "query_report_advertisement_and_ordinary_collections",
            policy=spec_policy,
            operation={"kind": op_kind},
            response={"status": rep.status, "supported_reports": reports},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-010")
@pytest.mark.parametrize(
    "target",
    [
        "/",
        "/principals",
        "/principals/",
        "/principals/user",
        "/principals/user/",
        "/plain",
        "/plain/",
    ],
    ids=[
        "root",
        "principals-noslash",
        "principals",
        "principal-user-noslash",
        "principal-user",
        "ordinary-noslash",
        "ordinary-mkcol",
    ],
)
@pytest.mark.parametrize(
    ("report_kind", "depth"),
    [
        ("calendar-query", "0"),
        ("calendar-query", "1"),
        ("calendar-query", "infinity"),
        ("calendar-multiget", "0"),
        ("calendar-multiget", "1"),
        ("calendar-multiget", "infinity"),
        ("sync-collection", "0"),
    ],
)
async def test_i_query_010_ordinary_and_root_reject_calendar_reports(
    bridge: CalDavWireBridge,
    target: str,
    report_kind: str,
    depth: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-010: root, /principals/, mapped principals, and ordinary collections return 403 supported-report."""
    assert (await bridge.request("MKCOL", "/plain/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/secret/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/secret/ev.ics",
            headers=ICS_HEADERS,
            body=make_ics("u-sec", "Secret"),
        )
    ).status == 201
    bodies = {
        "calendar-query": (
            b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            b"</C:calendar-query>"
        ),
        "calendar-multiget": build_multiget_body(
            ["/secret/ev.ics"], props=["<D:getetag/>", "<C:calendar-data/>"]
        ),
        "sync-collection": (
            b'<D:sync-collection xmlns:D="DAV:">'
            b"<D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
            b"</D:sync-collection>"
        ),
    }
    rep = await bridge.request(
        "REPORT",
        target,
        headers={"Depth": depth, "Content-Type": "application/xml"},
        body=bodies[report_kind],
    )
    assert (
        evaluate_raw(
            "query_report_advertisement_and_ordinary_collections",
            policy=spec_policy,
            operation={"kind": "ordinary_collection_report"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )
    assert b"Secret" not in rep.body


@pytest.mark.spec_invariant("I-QUERY-010")
async def test_i_query_010_unmapped_targets_and_acl_roles(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-QUERY-010: unmapped targets return 404 for owners; ACL denials and partial grants enforce privileges."""
    alice_hdrs = user_headers("alice")
    bob_hdrs = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/aclrep/", headers=alice_hdrs)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/aclrep/ev.ics",
            headers={**ICS_HEADERS, **alice_hdrs},
            body=make_ics("u-aclrep", "Private"),
        )
    ).status == 201
    cq_body = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )
    cq_acl_body = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><D:getetag/><D:acl/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )
    mg_body = build_multiget_body(
        ["/aclrep/ev.ics"], props=["<D:getetag/>", "<C:calendar-data/>"]
    )
    for missing in ("/missing/ev.ics", "/principals/missing/"):
        assert (
            await multi_user_bridge.request(
                "REPORT",
                missing,
                headers={"Content-Type": "application/xml", **alice_hdrs},
                body=cq_body,
            )
        ).status == 404

    for target, body in (
        ("/aclrep/ev.ics", cq_body),
        ("/aclrep/ev.ics", mg_body),
        ("/", cq_body),
        ("/", mg_body),
    ):
        for hdrs in ({}, bob_hdrs):
            denied = await multi_user_bridge.request(
                "REPORT",
                target,
                headers={"Content-Type": "application/xml", **hdrs},
                body=body,
            )
            assert denied.status == 403
            root = ET.fromstring(denied.body)
            assert root.find("{DAV:}need-privileges") is not None
            assert root.find("{DAV:}supported-report") is None
            assert b"Private" not in denied.body

    def _acl_xml(priv: str) -> bytes:
        return (
            '<D:acl xmlns:D="DAV:">'
            "<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
            "<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            "<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
            f"<D:grant><D:privilege><D:{priv}/></D:privilege></D:grant></D:ace>"
            "</D:acl>"
        ).encode()

    # Grant Bob DAV:read on '/' -> still 403 supported-report (not need-privileges).
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/",
            headers={"Content-Type": "application/xml", **alice_hdrs},
            body=_acl_xml("read"),
        )
    ).status == 200
    bob_root = await multi_user_bridge.request(
        "REPORT",
        "/",
        headers={"Content-Type": "application/xml", **bob_hdrs},
        body=cq_body,
    )
    assert bob_root.status == 403
    assert ET.fromstring(bob_root.body).find("{DAV:}supported-report") is not None

    # Grant Bob DAV:read only on leaf -> 207 for getetag, 403 need-privileges for DAV:acl.
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/aclrep/ev.ics",
            headers={"Content-Type": "application/xml", **alice_hdrs},
            body=_acl_xml("read"),
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "REPORT",
            "/aclrep/ev.ics",
            headers={"Content-Type": "application/xml", **bob_hdrs},
            body=cq_body,
        )
    ).status == 207
    bob_read_acl = await multi_user_bridge.request(
        "REPORT",
        "/aclrep/ev.ics",
        headers={"Content-Type": "application/xml", **bob_hdrs},
        body=cq_acl_body,
    )
    assert bob_read_acl.status == 403
    assert ET.fromstring(bob_read_acl.body).find("{DAV:}need-privileges") is not None

    # Grant Bob DAV:read-acl only on leaf -> 403 need-privileges (DAV:read still required).
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/aclrep/ev.ics",
            headers={"Content-Type": "application/xml", **alice_hdrs},
            body=_acl_xml("read-acl"),
        )
    ).status == 200
    bob_acl_only = await multi_user_bridge.request(
        "REPORT",
        "/aclrep/ev.ics",
        headers={"Content-Type": "application/xml", **bob_hdrs},
        body=cq_acl_body,
    )
    assert bob_acl_only.status == 403
    assert ET.fromstring(bob_acl_only.body).find("{DAV:}need-privileges") is not None


@pytest.mark.spec_invariant("I-QUERY-017")
@pytest.mark.parametrize("selector", ["<D:allprop/>", "<D:propname/>"])
async def test_i_query_017_allprop_and_propname_query_and_multiget(
    bridge: CalDavWireBridge,
    selector: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-017: calendar-query and calendar-multiget support DAV:allprop and DAV:propname."""
    assert (await bridge.request("MKCALENDAR", "/sel/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/sel/a.ics", headers=ICS_HEADERS, body=make_ics("sel-1", "A")
        )
    ).status == 201

    is_propname = selector == "<D:propname/>"
    forbidden = (
        []
        if is_propname
        else [
            "{DAV:}acl",
            "{DAV:}current-user-privilege-set",
            "{urn:ietf:params:xml:ns:caldav}supported-collation-set",
        ]
    )
    cq = await bridge.request(
        "REPORT",
        "/sel/",
        headers={"Depth": "1", **XML_HEADERS},
        body=(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f'{selector}<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            "</C:calendar-query>"
        ).encode(),
    )
    cq_ms = parse_multistatus_verbatim(cq.body)
    assert (
        evaluate_raw(
            "query_report_prop_selectors_and_hrefs",
            policy=spec_policy,
            operation={
                "kind": "allprop_or_propname",
                "expect_empty_values": is_propname,
                "expected_found_hrefs": ["/sel/a.ics"],
                "expected_missing_hrefs": [],
                "forbidden_tags": forbidden,
            },
            response={
                "status": cq.status,
                "entries": [multiget_ok_entry_dict(e) for e in cq_ms.entries],
            },
        )
        == []
    )

    # Depth:0 on collection returns empty 207 for calendar-query, ignored by calendar-multiget.
    cq0 = await bridge.request(
        "REPORT",
        "/sel/",
        headers={"Depth": "0", **XML_HEADERS},
        body=(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f'{selector}<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            "</C:calendar-query>"
        ).encode(),
    )
    assert cq0.status == 207 and not parse_multistatus_verbatim(cq0.body).entries

    mg = await bridge.request(
        "REPORT",
        "/sel/",
        headers={"Depth": "0", **XML_HEADERS},
        body=(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f"{selector}<D:href>/sel/a.ics</D:href><D:href>/sel/miss.ics</D:href>"
            "</C:calendar-multiget>"
        ).encode(),
    )
    mg_ms = parse_multistatus_verbatim(mg.body)
    assert (
        evaluate_raw(
            "query_report_prop_selectors_and_hrefs",
            policy=spec_policy,
            operation={
                "kind": "allprop_or_propname",
                "expect_empty_values": is_propname,
                "expected_found_hrefs": ["/sel/a.ics"],
                "expected_missing_hrefs": ["/sel/miss.ics"],
                "forbidden_tags": forbidden,
            },
            response={
                "status": mg.status,
                "entries": [multiget_ok_entry_dict(e) for e in mg_ms.entries],
            },
        )
        == []
    )

    leaf_mg = await bridge.request(
        "REPORT",
        "/sel/a.ics",
        headers=XML_HEADERS,
        body=(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f"{selector}<D:href>/sel/a.ics</D:href>"
            "</C:calendar-multiget>"
        ).encode(),
    )
    leaf_ms = parse_multistatus_verbatim(leaf_mg.body)
    assert (
        evaluate_raw(
            "query_report_prop_selectors_and_hrefs",
            policy=spec_policy,
            operation={
                "kind": "allprop_or_propname",
                "expect_empty_values": is_propname,
                "expected_found_hrefs": ["/sel/a.ics"],
                "expected_missing_hrefs": [],
                "forbidden_tags": forbidden,
            },
            response={
                "status": leaf_mg.status,
                "entries": [multiget_ok_entry_dict(e) for e in leaf_ms.entries],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-017")
async def test_i_query_017_propname_omits_restricted_props_for_read_only_user(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-017: DAV:propname omits DAV:acl for a non-owner granted only DAV:read."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/priv/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/priv/a.ics",
            headers={**ICS_HEADERS, **alice},
            body=make_ics("acl-sel-1", "A"),
        )
    ).status == 201
    acl_body = (
        b'<D:acl xmlns:D="DAV:"><D:ace>'
        b"<D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        b"</D:ace></D:acl>"
    )
    for target in ("/priv/", "/priv/a.ics"):
        grant = await multi_user_bridge.request(
            "ACL", target, headers={**XML_HEADERS, **alice}, body=acl_body
        )
        assert grant.status == 200

    rep = await multi_user_bridge.request(
        "REPORT",
        "/priv/",
        headers={"Depth": "1", **XML_HEADERS, **bob},
        body=(
            b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<D:propname/><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            b"</C:calendar-query>"
        ),
    )
    ms = parse_multistatus_verbatim(rep.body)
    assert (
        evaluate_raw(
            "query_report_prop_selectors_and_hrefs",
            policy=spec_policy,
            operation={
                "kind": "allprop_or_propname",
                "expect_empty_values": True,
                "expected_found_hrefs": ["/priv/a.ics"],
                "expected_missing_hrefs": [],
                "forbidden_tags": ["{DAV:}acl", "{DAV:}current-user-privilege-set"],
            },
            response={
                "status": rep.status,
                "entries": [multiget_ok_entry_dict(e) for e in ms.entries],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-017")
@pytest.mark.parametrize(
    "body",
    [
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:allprop/><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>",
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:allprop/><D:include><D:owner/></D:include><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>",
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:allprop/><D:prop><D:getetag/></D:prop><D:href>/selbad/a.ics</D:href>"
        b"</C:calendar-multiget>",
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b"</C:calendar-multiget>",
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop><D:href>   </D:href>"
        b"</C:calendar-multiget>",
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop><D:href>/selbad/a.ics</D:href><D:href>   </D:href>"
        b"</C:calendar-multiget>",
    ],
    ids=[
        "query-mixed",
        "query-include",
        "multiget-mixed",
        "multiget-empty-hrefs",
        "multiget-whitespace-href",
        "multiget-valid-plus-whitespace-href",
    ],
)
async def test_i_query_017_invalid_selectors_and_empty_hrefs_rejected(
    bridge: CalDavWireBridge,
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-017: invalid selectors, DAV:include, and empty multiget href lists return 400."""
    assert (await bridge.request("MKCALENDAR", "/selbad/")).status == 201
    resp = await bridge.request(
        "REPORT", "/selbad/", headers={"Depth": "1", **XML_HEADERS}, body=body
    )
    assert (
        evaluate_raw(
            "query_report_prop_selectors_and_hrefs",
            policy=spec_policy,
            operation={"kind": "invalid_selector_or_empty_hrefs"},
            response={"status": resp.status, "entries": []},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-018")
@pytest.mark.parametrize(
    ("attrs", "supported"),
    [
        ('content-type="text/calendar" version="2.0"', True),
        ('content-type="text/calendar; charset=utf-8"', True),
        ('content-type="text/calendar; charset=us-ascii"', True),
        ('content-type="text/plain"', False),
        ('content-type="text/calendar; charset=latin-1"', False),
        ('content-type=""', False),
        ('version="1.0"', False),
        ('version="3.0"', False),
        ('version=""', False),
    ],
    ids=[
        "valid-both",
        "valid-utf8-charset",
        "valid-us-ascii-charset",
        "text-plain",
        "bad-charset",
        "empty-content-type",
        "version-1-0",
        "version-3-0",
        "empty-version",
    ],
)
async def test_i_query_018_calendar_data_attrs_precondition(
    bridge: CalDavWireBridge,
    attrs: str,
    supported: bool,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-018: calendar-query, calendar-multiget, and sync-collection validate calendar-data attrs."""
    assert (await bridge.request("MKCALENDAR", "/cdattr/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/cdattr/a.ics", headers=ICS_HEADERS, body=make_ics("cd-1", "A")
        )
    ).status == 201
    query_body = (
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop><C:calendar-data {attrs}/></D:prop>"
        '<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        "</C:calendar-query>"
    ).encode()
    requests = (
        ("/cdattr/", "0", query_body),
        ("/cdattr/", "1", query_body),
        (
            "/cdattr/",
            "1",
            (
                '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                f"<D:prop><C:calendar-data {attrs}/></D:prop>"
                "<D:href>/cdattr/a.ics</D:href>"
                "</C:calendar-multiget>"
            ).encode(),
        ),
        (
            "/cdattr/a.ics",
            "0",
            (
                '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                f"<D:prop><C:calendar-data {attrs}/></D:prop>"
                "<D:href>/cdattr/a.ics</D:href>"
                "</C:calendar-multiget>"
            ).encode(),
        ),
        (
            "/cdattr/",
            "0",
            (
                '<D:sync-collection xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                "<D:sync-token/><D:sync-level>1</D:sync-level>"
                f"<D:prop><C:calendar-data {attrs}/></D:prop>"
                "</D:sync-collection>"
            ).encode(),
        ),
    )
    kind = "supported_attrs" if supported else "unsupported_attrs"
    for target, depth, body in requests:
        resp = await bridge.request(
            "REPORT", target, headers={"Depth": depth, **XML_HEADERS}, body=body
        )
        assert (
            evaluate_raw(
                "query_supported_calendar_data_attrs",
                policy=spec_policy,
                operation={"kind": kind},
                response={
                    "status": resp.status,
                    "error_tag": extract_dav_error_tag(resp.body),
                },
            )
            == []
        )
    if not supported:
        miss = await bridge.request(
            "REPORT",
            "/missing/",
            headers={"Depth": "1", **XML_HEADERS},
            body=query_body,
        )
        assert miss.status == 404
