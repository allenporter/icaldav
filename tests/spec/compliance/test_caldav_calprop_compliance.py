"""Live wire compliance suite for `I-CALPROP-001` .. `I-CALPROP-005` (RFC 4791 §5.2)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator

import pytest

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.store.types import CollectionPath, ResourcePath

from ..caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimMultiStatusEntry,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    BACKENDS,
    ICS_HEADERS,
    XML_HEADERS,
    extract_dav_error_tag,
    make_ics,
    require_http_status_code,
    user_headers,
)

_CALDAV_NS = "urn:ietf:params:xml:ns:caldav"
_XML_LANG_ATTR = "{http://www.w3.org/XML/1998/namespace}lang"
_DESC_TAG = f"{{{_CALDAV_NS}}}calendar-description"
_TZ_TAG = f"{{{_CALDAV_NS}}}calendar-timezone"
_COMP_SET_TAG = f"{{{_CALDAV_NS}}}supported-calendar-component-set"
_SUPP_DATA_TAG = f"{{{_CALDAV_NS}}}supported-calendar-data"
_CAL_DATA_TAG = f"{{{_CALDAV_NS}}}calendar-data"
_MAX_SIZE_TAG = f"{{{_CALDAV_NS}}}max-resource-size"
_COMP_TAG = f"{{{_CALDAV_NS}}}comp"
_SUPPORTED_COMP_ERR = f"{{{_CALDAV_NS}}}supported-calendar-component"
_SUPPORTED_DATA_ERR = f"{{{_CALDAV_NS}}}supported-calendar-data"
_MAX_SIZE_ERR = f"{{{_CALDAV_NS}}}max-resource-size"

_NY_VTIMEZONE = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Spec//EN\r\n"
    "BEGIN:VTIMEZONE\r\n"
    "TZID:America/New_York\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19701101T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"
    "TZOFFSETFROM:-0400\r\n"
    "TZOFFSETTO:-0500\r\n"
    "END:STANDARD\r\n"
    "BEGIN:DAYLIGHT\r\n"
    "DTSTART:19700308T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"
    "TZOFFSETFROM:-0500\r\n"
    "TZOFFSETTO:-0400\r\n"
    "END:DAYLIGHT\r\n"
    "END:VTIMEZONE\r\n"
    "END:VCALENDAR\r\n"
)

_VEVENT_WITH_VTIMEZONE = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
    b"BEGIN:DAYLIGHT\r\nDTSTART:19700308T020000\r\n"
    b"TZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nEND:DAYLIGHT\r\n"
    b"END:VTIMEZONE\r\n"
    b"BEGIN:VEVENT\r\nUID:tz-ev-1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
    b"DTSTART;TZID=America/New_York:20260715T100000\r\n"
    b"DTEND;TZID=America/New_York:20260715T110000\r\nSUMMARY:NY Event\r\n"
    b"END:VEVENT\r\nEND:VCALENDAR\r\n"
)

_VTODO_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VTODO\r\nUID:todo-1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
    b"SUMMARY:Ship spec\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
)

_VJOURNAL_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VJOURNAL\r\nUID:journal-1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
    b"SUMMARY:Notes\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n"
)

_VFREEBUSY_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VFREEBUSY\r\nUID:fb-1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
    b"END:VFREEBUSY\r\nEND:VCALENDAR\r\n"
)


def _single_entry(body: bytes) -> VerbatimMultiStatusEntry:
    ms = parse_multistatus_verbatim(body)
    assert len(ms.entries) == 1, f"Expected 1 multistatus entry, got {len(ms.entries)}"
    return ms.entries[0]


def _prop_info(
    entry: VerbatimMultiStatusEntry, clark_tag: str
) -> tuple[int, str, list[str]]:
    """Return `(prop_status, prop_xml, error_conditions)` for `clark_tag`."""
    for ps in entry.propstats:
        code = require_http_status_code(ps.status)
        matches = ps.props_by_tag(clark_tag)
        if matches:
            assert len(matches) == 1
            err_tags = [
                child.tag for err_xml in ps.errors for child in ET.fromstring(err_xml)
            ]
            return code, matches[0].xml, err_tags
    raise AssertionError(f"Property {clark_tag!r} missing from multistatus response")


def _prop_200_tags(entry: VerbatimMultiStatusEntry) -> list[str]:
    return [
        prop.tag
        for ps in entry.propstats
        if require_http_status_code(ps.status) == 200
        for prop in ps.props
    ]


def _extract_error_conditions(body: bytes) -> list[str]:
    tag = extract_dav_error_tag(body)
    return [tag] if tag is not None else []


def _parse_vtimezone_info(ics_text: str) -> tuple[str | None, int]:
    """Count VTIMEZONE blocks and extract the first TZID from an iCalendar string."""
    tzid: str | None = None
    count = 0
    in_vtz = False
    for raw_line in ics_text.replace("\r\n", "\n").splitlines():
        line = raw_line.strip()
        if line == "BEGIN:VTIMEZONE":
            in_vtz = True
            count += 1
        elif line == "END:VTIMEZONE":
            in_vtz = False
        elif in_vtz and tzid is None and line.startswith("TZID:"):
            tzid = line.removeprefix("TZID:")
    return tzid, count


def _parse_component_set(xml_str: str) -> tuple[list[str], list[str]]:
    elem = ET.fromstring(xml_str)
    comps: list[str] = []
    non_comp: list[str] = []
    for child in elem:
        if child.tag == _COMP_TAG and "name" in child.attrib:
            comps.append(child.attrib["name"])
        else:
            non_comp.append(child.tag)
    return comps, non_comp


async def _propfind_prop(
    bridge: CalDavWireBridge,
    path: str,
    prop_elem_xml: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, VerbatimMultiStatusEntry]:
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        f"<D:prop>{prop_elem_xml}</D:prop>"
        "</D:propfind>"
    ).encode()
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={"Depth": "0", **XML_HEADERS, **(headers or {})},
        body=body,
    )
    return resp.status, _single_entry(resp.body)


@pytest.fixture(params=BACKENDS)
async def small_limit_bridge(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[CalDavWireBridge]:
    """Yield a bridge configured with `max_resource_size=512` and a pre-seeded >512B source."""
    backend: StoreBackend = request.param
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    src_coll = CollectionPath("/src")
    await store.create_collection(src_coll, kind=CollectionKind.CALENDAR)
    oversized_ics = make_ics("big-copy@example.com", "X" * 600).decode("utf-8")
    assert len(oversized_ics.encode("utf-8")) > 512
    await store.save_resource(
        CalendarResource(
            path=ResourcePath("/src/big.ics"),
            etag="seed-big-etag",
            ics_data=oversized_ics,
            uid="big-copy@example.com",
        )
    )
    app = create_app(store, default_user="user", max_resource_size=512)
    try:
        async with CalDavWireBridge(app=app) as wire_bridge:
            yield wire_bridge
    finally:
        await store.close()


@pytest.mark.spec_invariant("I-CALPROP-001")
async def test_i_calprop_001_description_mkcalendar_proppatch_xml_lang_and_remove(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-001: CALDAV:calendar-description round-trips text and xml:lang across MKCALENDAR/PROPPATCH."""
    mk_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<C:mkcalendar xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop>"
        '<C:calendar-description xml:lang="fr-CA">Calendrier de Mathilde</C:calendar-description>'
        "</D:prop></D:set></C:mkcalendar>"
    ).encode()
    assert (
        await bridge.request("MKCALENDAR", "/cal/", headers=XML_HEADERS, body=mk_body)
    ).status == 201

    status, entry = await _propfind_prop(bridge, "/cal/", "<C:calendar-description/>")
    prop_status, prop_xml, _ = _prop_info(entry, _DESC_TAG)
    elem = ET.fromstring(prop_xml)
    assert (
        evaluate_raw(
            "calprop_calendar_description",
            policy=spec_policy,
            operation={
                "kind": "description_roundtrip",
                "expected_text": "Calendrier de Mathilde",
                "expected_xml_lang": "fr-CA",
            },
            response={
                "status": status,
                "prop_status": prop_status,
                "text": elem.text or "",
                "xml_lang": elem.attrib.get(_XML_LANG_ATTR),
                "has_child_elements": len(elem) > 0,
            },
        )
        == []
    )

    # Update via PROPPATCH with a new xml:lang.
    patch_set = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop>"
        '<C:calendar-description xml:lang="en-US">Team Schedule</C:calendar-description>'
        "</D:prop></D:set></D:propertyupdate>"
    ).encode()
    patch_resp = await bridge.request(
        "PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch_set
    )
    p_status, _, p_errs = _prop_info(_single_entry(patch_resp.body), _DESC_TAG)
    assert (
        evaluate_raw(
            "calprop_calendar_description",
            policy=spec_policy,
            operation={"kind": "description_proppatch", "action": "set"},
            response={
                "status": patch_resp.status,
                "prop_status": p_status,
                "error_conditions": p_errs,
            },
        )
        == []
    )

    status, entry = await _propfind_prop(bridge, "/cal/", "<C:calendar-description/>")
    prop_status, prop_xml, _ = _prop_info(entry, _DESC_TAG)
    elem = ET.fromstring(prop_xml)
    assert (
        evaluate_raw(
            "calprop_calendar_description",
            policy=spec_policy,
            operation={
                "kind": "description_roundtrip",
                "expected_text": "Team Schedule",
                "expected_xml_lang": "en-US",
            },
            response={
                "status": status,
                "prop_status": prop_status,
                "text": elem.text or "",
                "xml_lang": elem.attrib.get(_XML_LANG_ATTR),
                "has_child_elements": len(elem) > 0,
            },
        )
        == []
    )

    # Remove via PROPPATCH and confirm 404 on subsequent PROPFIND.
    patch_rm = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:remove><D:prop><C:calendar-description/></D:prop></D:remove>"
        "</D:propertyupdate>"
    ).encode()
    rm_resp = await bridge.request(
        "PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch_rm
    )
    rm_status, _, rm_errs = _prop_info(_single_entry(rm_resp.body), _DESC_TAG)
    assert (
        evaluate_raw(
            "calprop_calendar_description",
            policy=spec_policy,
            operation={"kind": "description_proppatch", "action": "remove"},
            response={
                "status": rm_resp.status,
                "prop_status": rm_status,
                "error_conditions": rm_errs,
            },
        )
        == []
    )

    status, entry = await _propfind_prop(bridge, "/cal/", "<C:calendar-description/>")
    prop_status, _, _ = _prop_info(entry, _DESC_TAG)
    assert (
        evaluate_raw(
            "calprop_calendar_description",
            policy=spec_policy,
            operation={"kind": "description_roundtrip", "removed": True},
            response={"status": status, "prop_status": prop_status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-CALPROP-004")
@pytest.mark.parametrize(
    "bad_tz_inner_xml",
    [
        "NOT-VALID-ICALENDAR",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        "BEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20260715T000000Z\r\n"
        "DTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:TZ1\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
        "TZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:TZ2\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
        "TZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
        "END:VCALENDAR\r\n",
        "<X:nested xmlns:X='urn:example'/>",
    ],
)
async def test_i_calprop_004_timezone_invalid_proppatch_and_mkcalendar_rejected(
    bridge: CalDavWireBridge,
    bad_tz_inner_xml: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-004: RFC 4791 §5.2.10 rejects invalid calendar-timezone with 403 valid-calendar-data."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    patch = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{bad_tz_inner_xml}</C:calendar-timezone>"
        "</D:prop></D:set></D:propertyupdate>"
    ).encode()
    resp = await bridge.request("PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch)
    prop_status, _, err_tags = _prop_info(_single_entry(resp.body), _TZ_TAG)
    _, after_entry = await _propfind_prop(bridge, "/cal/", "<C:calendar-timezone/>")
    after_status, _, _ = _prop_info(after_entry, _TZ_TAG)
    assert (
        evaluate_raw(
            "calprop_calendar_timezone",
            policy=spec_policy,
            operation={"kind": "timezone_write", "valid": False},
            response={
                "status": resp.status,
                "prop_status": prop_status,
                "error_conditions": err_tags,
            },
            after={"persisted": after_status == 200},
        )
        == []
    )

    mk_bad = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<C:mkcalendar xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{bad_tz_inner_xml}</C:calendar-timezone>"
        "</D:prop></D:set></C:mkcalendar>"
    ).encode()
    mk_resp = await bridge.request(
        "MKCALENDAR", "/bad-tz/", headers=XML_HEADERS, body=mk_bad
    )
    mk_prop_status, _, mk_errs = _prop_info(_single_entry(mk_resp.body), _TZ_TAG)
    root_pf = await bridge.request(
        "PROPFIND", "/", headers={"Depth": "1", **XML_HEADERS}, body=b""
    )
    root_hrefs = {e.href for e in parse_multistatus_verbatim(root_pf.body).entries}
    assert (
        evaluate_raw(
            "calprop_calendar_timezone",
            policy=spec_policy,
            operation={"kind": "timezone_write", "valid": False},
            response={
                "status": mk_resp.status,
                "prop_status": mk_prop_status,
                "error_conditions": mk_errs,
            },
            after={"persisted": "/bad-tz/" in root_hrefs},
        )
        == []
    )


@pytest.mark.spec_invariant("I-CALPROP-004")
async def test_i_calprop_004_timezone_roundtrip_and_floating_date_query_resolution(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-004: CALDAV:calendar-timezone persists and resolves floating/DATE calendar-query."""
    assert (await bridge.request("MKCALENDAR", "/tzcal/")).status == 201
    patch = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{_NY_VTIMEZONE}</C:calendar-timezone>"
        "</D:prop></D:set></D:propertyupdate>"
    ).encode()
    resp = await bridge.request("PROPPATCH", "/tzcal/", headers=XML_HEADERS, body=patch)
    prop_status, _, _ = _prop_info(_single_entry(resp.body), _TZ_TAG)

    _, pf_entry = await _propfind_prop(bridge, "/tzcal/", "<C:calendar-timezone/>")
    pf_status, pf_xml, _ = _prop_info(pf_entry, _TZ_TAG)
    assert pf_status == 200
    tzid, vtz_count = _parse_vtimezone_info(ET.fromstring(pf_xml).text or "")
    assert (
        evaluate_raw(
            "calprop_calendar_timezone",
            policy=spec_policy,
            operation={
                "kind": "timezone_write",
                "valid": True,
                "expected_tzid": "America/New_York",
            },
            response={
                "status": resp.status,
                "prop_status": prop_status,
                "returned_tzid": tzid,
                "vtimezone_count": vtz_count,
            },
        )
        == []
    )

    # America/New_York in July is UTC-4:
    # - floating-in (2026-07-15T22:00..23:00 local) -> 2026-07-16T02:00..03:00Z (IN range)
    # - floating-out (2026-07-16T02:00..03:00 local) -> 2026-07-16T06:00..07:00Z (OUT of range)
    # - allday-in (VALUE=DATE:20260715) -> 2026-07-15T04:00Z..2026-07-16T04:00Z (IN range)
    floating_in = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:fl-in@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
        b"DTSTART:20260715T220000\r\nDTEND:20260715T230000\r\nSUMMARY:Late NY\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    floating_out = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:fl-out@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
        b"DTSTART:20260716T020000\r\nDTEND:20260716T030000\r\nSUMMARY:Early NY\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    allday_in = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:date-in@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
        b"DTSTART;VALUE=DATE:20260715\r\nSUMMARY:All Day NY\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    for path, body in (
        ("/tzcal/floating-in.ics", floating_in),
        ("/tzcal/floating-out.ics", floating_out),
        ("/tzcal/allday-in.ics", allday_in),
    ):
        assert (
            await bridge.request("PUT", path, headers=ICS_HEADERS, body=body)
        ).status == 201

    query_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<C:calendar-query xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:prop><D:getetag/></D:prop>"
        '<C:filter><C:comp-filter name="VCALENDAR">'
        '<C:comp-filter name="VEVENT">'
        '<C:time-range start="20260716T010000Z" end="20260716T040000Z"/>'
        "</C:comp-filter></C:comp-filter></C:filter>"
        "</C:calendar-query>"
    ).encode()
    q_resp = await bridge.request(
        "REPORT", "/tzcal/", headers={"Depth": "1", **XML_HEADERS}, body=query_xml
    )
    matched = [
        e.href for e in parse_multistatus_verbatim(q_resp.body).entries if e.href
    ]
    assert (
        evaluate_raw(
            "calprop_calendar_timezone",
            policy=spec_policy,
            operation={
                "kind": "timezone_query_resolution",
                "expected_matched_hrefs": [
                    "/tzcal/floating-in.ics",
                    "/tzcal/allday-in.ics",
                ],
                "expected_excluded_hrefs": ["/tzcal/floating-out.ics"],
            },
            response={"status": q_resp.status, "matched_hrefs": matched},
        )
        == []
    )


@pytest.mark.spec_invariant("I-CALPROP-001", "I-CALPROP-004", "I-CALPROP-005")
async def test_i_calprop_allprop_exclusion_and_include(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-001/004/005: bare DAV:allprop omits description/timezone/max-resource-size; include returns them."""
    mk_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<C:mkcalendar xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop>"
        '<C:calendar-description xml:lang="en">Work</C:calendar-description>'
        f"<C:calendar-timezone>{_NY_VTIMEZONE}</C:calendar-timezone>"
        "</D:prop></D:set></C:mkcalendar>"
    ).encode()
    assert (
        await bridge.request("MKCALENDAR", "/cal/", headers=XML_HEADERS, body=mk_body)
    ).status == 201

    bare_allprop = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
    )
    for req_body in (b"", bare_allprop):
        resp = await bridge.request(
            "PROPFIND", "/cal/", headers={"Depth": "0", **XML_HEADERS}, body=req_body
        )
        returned_tags = _prop_200_tags(_single_entry(resp.body))
        bare_resp = {"status": resp.status, "returned_200_tags": returned_tags}
        assert (
            evaluate_raw(
                "calprop_calendar_description",
                policy=spec_policy,
                operation={
                    "kind": "allprop_exclusion",
                    "bare_allprop": True,
                    "calprops": [_DESC_TAG],
                },
                response=bare_resp,
            )
            == []
        )
        assert (
            evaluate_raw(
                "calprop_calendar_timezone",
                policy=spec_policy,
                operation={
                    "kind": "allprop_exclusion",
                    "bare_allprop": True,
                    "calprops": [_TZ_TAG],
                },
                response=bare_resp,
            )
            == []
        )
        assert (
            evaluate_raw(
                "calprop_max_resource_size",
                policy=spec_policy,
                operation={
                    "kind": "allprop_exclusion",
                    "bare_allprop": True,
                    "calprops": [_MAX_SIZE_TAG],
                },
                response=bare_resp,
            )
            == []
        )

    include_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:allprop/><D:include>"
        "<C:calendar-description/><C:calendar-timezone/><C:max-resource-size/>"
        "</D:include></D:propfind>"
    ).encode()
    inc_resp = await bridge.request(
        "PROPFIND", "/cal/", headers={"Depth": "0", **XML_HEADERS}, body=include_body
    )
    inc_tags = _prop_200_tags(_single_entry(inc_resp.body))
    inc_payload = {"status": inc_resp.status, "returned_200_tags": inc_tags}
    assert (
        evaluate_raw(
            "calprop_calendar_description",
            policy=spec_policy,
            operation={
                "kind": "allprop_exclusion",
                "bare_allprop": False,
                "calprops": [_DESC_TAG],
            },
            response=inc_payload,
        )
        == []
    )
    assert (
        evaluate_raw(
            "calprop_calendar_timezone",
            policy=spec_policy,
            operation={
                "kind": "allprop_exclusion",
                "bare_allprop": False,
                "calprops": [_TZ_TAG],
            },
            response=inc_payload,
        )
        == []
    )
    assert (
        evaluate_raw(
            "calprop_max_resource_size",
            policy=spec_policy,
            operation={
                "kind": "allprop_exclusion",
                "bare_allprop": False,
                "calprops": [_MAX_SIZE_TAG],
            },
            response=inc_payload,
        )
        == []
    )


@pytest.mark.spec_invariant("I-CALPROP-005")
async def test_i_calprop_005_max_resource_size_advertisement_protection_and_put_copy_move(
    small_limit_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-005: CALDAV:max-resource-size advertised, protected, and enforced on PUT/COPY/MOVE."""
    assert (await small_limit_bridge.request("MKCALENDAR", "/cal/")).status == 201

    status, entry = await _propfind_prop(
        small_limit_bridge, "/cal/", "<C:max-resource-size/>"
    )
    prop_status, prop_xml, _ = _prop_info(entry, _MAX_SIZE_TAG)
    assert (
        evaluate_raw(
            "calprop_max_resource_size",
            policy=spec_policy,
            operation={
                "kind": "max_resource_size_prop",
                "is_calendar": True,
                "expected_size": 512,
            },
            response={
                "status": status,
                "prop_status": prop_status,
                "raw_value": ET.fromstring(prop_xml).text,
            },
        )
        == []
    )

    # Protected against PROPPATCH.
    patch_max = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop><C:max-resource-size>999999</C:max-resource-size></D:prop></D:set>"
        "</D:propertyupdate>"
    ).encode()
    patch_resp = await small_limit_bridge.request(
        "PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch_max
    )
    p_status, _, p_errs = _prop_info(_single_entry(patch_resp.body), _MAX_SIZE_TAG)
    _, after_entry = await _propfind_prop(
        small_limit_bridge, "/cal/", "<C:max-resource-size/>"
    )
    _, after_xml, _ = _prop_info(after_entry, _MAX_SIZE_TAG)
    assert (
        evaluate_raw(
            "calprop_max_resource_size",
            policy=spec_policy,
            operation={
                "kind": "protected_property_rejection",
                "property_tag": _MAX_SIZE_TAG,
            },
            response={
                "status": patch_resp.status,
                "prop_status": p_status,
                "error_conditions": p_errs,
            },
            after={"unchanged": ET.fromstring(after_xml).text == "512"},
        )
        == []
    )

    # Compliant PUT (<= 512 bytes) succeeds; oversized PUT (> 512 bytes) fails with max-resource-size.
    small_ics = make_ics("small-1@example.com", "Small")
    assert len(small_ics) <= 512
    put_ok = await small_limit_bridge.request(
        "PUT", "/cal/small.ics", headers=ICS_HEADERS, body=small_ics
    )
    assert (
        evaluate_raw(
            "calprop_max_resource_size",
            policy=spec_policy,
            operation={
                "kind": "write_precondition",
                "method": "PUT",
                "should_succeed": True,
            },
            response={"status": put_ok.status},
        )
        == []
    )

    big_ics = make_ics("big-put@example.com", "B" * 600)
    assert len(big_ics) > 512
    put_big = await small_limit_bridge.request(
        "PUT", "/cal/big.ics", headers=ICS_HEADERS, body=big_ics
    )
    probe_put = await small_limit_bridge.request("GET", "/cal/big.ics")
    assert (
        evaluate_raw(
            "calprop_max_resource_size",
            policy=spec_policy,
            operation={
                "kind": "write_precondition",
                "method": "PUT",
                "should_succeed": False,
                "expected_precondition": _MAX_SIZE_ERR,
            },
            response={
                "status": put_big.status,
                "error_conditions": _extract_error_conditions(put_big.body),
            },
            after={"dest_exists": probe_put.status != 404},
        )
        == []
    )

    # COPY and MOVE of pre-seeded >512B resource into /cal/ fail with 403 <C:max-resource-size/>.
    for method, dest in (
        ("COPY", "/cal/copied-big.ics"),
        ("MOVE", "/cal/moved-big.ics"),
    ):
        resp = await small_limit_bridge.request(
            method, "/src/big.ics", headers={"Destination": dest}
        )
        probe = await small_limit_bridge.request("GET", dest)
        assert (
            evaluate_raw(
                "calprop_max_resource_size",
                policy=spec_policy,
                operation={
                    "kind": "write_precondition",
                    "method": method,
                    "should_succeed": False,
                    "expected_precondition": _MAX_SIZE_ERR,
                },
                response={
                    "status": resp.status,
                    "error_conditions": _extract_error_conditions(resp.body),
                },
                after={"dest_exists": probe.status != 404},
            )
            == []
        )

    # Compliant COPY and MOVE of <= 512B resources (distinct UIDs) succeed.
    assert (
        await small_limit_bridge.request(
            "PUT",
            "/src/small-copy.ics",
            headers=ICS_HEADERS,
            body=make_ics("small-copy@example.com", "OK"),
        )
    ).status == 201
    copy_ok = await small_limit_bridge.request(
        "COPY", "/src/small-copy.ics", headers={"Destination": "/cal/copied-ok.ics"}
    )
    assert (
        evaluate_raw(
            "calprop_max_resource_size",
            policy=spec_policy,
            operation={
                "kind": "write_precondition",
                "method": "COPY",
                "should_succeed": True,
            },
            response={"status": copy_ok.status},
        )
        == []
    )
    assert (
        await small_limit_bridge.request(
            "PUT",
            "/src/small-move.ics",
            headers=ICS_HEADERS,
            body=make_ics("small-move@example.com", "OK"),
        )
    ).status == 201
    move_ok = await small_limit_bridge.request(
        "MOVE",
        "/src/small-move.ics",
        headers={"Destination": "/cal/moved-ok.ics"},
    )
    assert (
        evaluate_raw(
            "calprop_max_resource_size",
            policy=spec_policy,
            operation={
                "kind": "write_precondition",
                "method": "MOVE",
                "should_succeed": True,
            },
            response={"status": move_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant(
    "I-CALPROP-001", "I-CALPROP-002", "I-CALPROP-004", "I-CALPROP-005"
)
async def test_i_calprop_non_calendar_resources_omit_and_reject_calprops(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-001/002/004/005: non-calendar resources return 404 on PROPFIND and reject PROPPATCH."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCOL", "/folder/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers=ICS_HEADERS,
            body=make_ics("leaf-1@example.com", "Leaf"),
        )
    ).status == 201

    for path in ("/", "/principals/user/", "/folder/", "/cal/ev.ics"):
        status, entry = await _propfind_prop(
            bridge, path, "<C:max-resource-size/><C:supported-calendar-component-set/>"
        )
        max_status, _, _ = _prop_info(entry, _MAX_SIZE_TAG)
        comp_status, _, _ = _prop_info(entry, _COMP_SET_TAG)
        assert (
            evaluate_raw(
                "calprop_max_resource_size",
                policy=spec_policy,
                operation={"kind": "max_resource_size_prop", "is_calendar": False},
                response={"status": status, "prop_status": max_status},
            )
            == []
        )
        assert (
            evaluate_raw(
                "calprop_supported_component_set",
                policy=spec_policy,
                operation={"kind": "component_set_prop", "is_calendar": False},
                response={"status": status, "prop_status": comp_status},
            )
            == []
        )

    for target in ("/folder/", "/cal/ev.ics"):
        patch_desc = (
            '<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
            "<D:set><D:prop><C:calendar-description>Nope</C:calendar-description></D:prop></D:set>"
            "</D:propertyupdate>"
        ).encode()
        resp_desc = await bridge.request(
            "PROPPATCH", target, headers=XML_HEADERS, body=patch_desc
        )
        d_status, _, d_errs = _prop_info(_single_entry(resp_desc.body), _DESC_TAG)
        assert (
            evaluate_raw(
                "calprop_calendar_description",
                policy=spec_policy,
                operation={
                    "kind": "protected_property_rejection",
                    "property_tag": _DESC_TAG,
                },
                response={
                    "status": resp_desc.status,
                    "prop_status": d_status,
                    "error_conditions": d_errs,
                },
            )
            == []
        )

        patch_tz = (
            '<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
            f"<D:set><D:prop><C:calendar-timezone>{_NY_VTIMEZONE}</C:calendar-timezone></D:prop></D:set>"
            "</D:propertyupdate>"
        ).encode()
        resp_tz = await bridge.request(
            "PROPPATCH", target, headers=XML_HEADERS, body=patch_tz
        )
        t_status, _, t_errs = _prop_info(_single_entry(resp_tz.body), _TZ_TAG)
        assert (
            evaluate_raw(
                "calprop_calendar_timezone",
                policy=spec_policy,
                operation={
                    "kind": "protected_property_rejection",
                    "property_tag": _TZ_TAG,
                },
                response={
                    "status": resp_tz.status,
                    "prop_status": t_status,
                    "error_conditions": t_errs,
                },
            )
            == []
        )

        patch_max = (
            '<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
            "<D:set><D:prop><C:max-resource-size>100</C:max-resource-size></D:prop></D:set>"
            "</D:propertyupdate>"
        ).encode()
        resp_max = await bridge.request(
            "PROPPATCH", target, headers=XML_HEADERS, body=patch_max
        )
        m_status, _, m_errs = _prop_info(_single_entry(resp_max.body), _MAX_SIZE_TAG)
        assert (
            evaluate_raw(
                "calprop_max_resource_size",
                policy=spec_policy,
                operation={
                    "kind": "protected_property_rejection",
                    "property_tag": _MAX_SIZE_TAG,
                },
                response={
                    "status": resp_max.status,
                    "prop_status": m_status,
                    "error_conditions": m_errs,
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-CALPROP-001", "I-CALPROP-005")
async def test_i_calprop_acl_roles_read_and_write_properties(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-001/005: ACL roles enforce DAV:read and DAV:write-properties on §5.2 properties."""
    mk_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<C:mkcalendar xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop>"
        '<C:calendar-description xml:lang="en">Alice Secret</C:calendar-description>'
        f"<C:calendar-timezone>{_NY_VTIMEZONE}</C:calendar-timezone>"
        "</D:prop></D:set></C:mkcalendar>"
    ).encode()
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR",
            "/cal/",
            headers=user_headers("alice", xml=True),
            body=mk_body,
        )
    ).status == 201

    pf_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:prop><C:calendar-description/><C:calendar-timezone/><C:max-resource-size/></D:prop>"
        "</D:propfind>"
    ).encode()
    patch_desc = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop>"
        '<C:calendar-description xml:lang="de">Bob Edit</C:calendar-description>'
        "</D:prop></D:set></D:propertyupdate>"
    ).encode()

    # Anonymous and non-owner Bob without grants are denied both PROPFIND and PROPPATCH.
    for caller in (None, "bob"):
        pf_denied = await multi_user_bridge.request(
            "PROPFIND",
            "/cal/",
            headers={"Depth": "0", **user_headers(caller, xml=True)},
            body=pf_body,
        )
        assert pf_denied.status == 403
        assert b"Alice Secret" not in pf_denied.body
        pp_denied = await multi_user_bridge.request(
            "PROPPATCH",
            "/cal/",
            headers=user_headers(caller, xml=True),
            body=patch_desc,
        )
        assert pp_denied.status == 403

    # Grant Bob DAV:read (preserving Alice's DAV:all) -> Bob can PROPFIND §5.2 props, still denied PROPPATCH.
    acl_read = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL", "/cal/", headers=user_headers("alice", xml=True), body=acl_read
        )
    ).status == 200

    bob_pf = await multi_user_bridge.request(
        "PROPFIND",
        "/cal/",
        headers={"Depth": "0", **user_headers("bob", xml=True)},
        body=pf_body,
    )
    bob_status, bob_xml, _ = _prop_info(_single_entry(bob_pf.body), _DESC_TAG)
    bob_elem = ET.fromstring(bob_xml)
    assert (
        evaluate_raw(
            "calprop_calendar_description",
            policy=spec_policy,
            operation={
                "kind": "description_roundtrip",
                "expected_text": "Alice Secret",
                "expected_xml_lang": "en",
            },
            response={
                "status": bob_pf.status,
                "prop_status": bob_status,
                "text": bob_elem.text or "",
                "xml_lang": bob_elem.attrib.get(_XML_LANG_ATTR),
                "has_child_elements": len(bob_elem) > 0,
            },
        )
        == []
    )
    assert (
        await multi_user_bridge.request(
            "PROPPATCH",
            "/cal/",
            headers=user_headers("bob", xml=True),
            body=patch_desc,
        )
    ).status == 403

    # Grant Bob DAV:read + DAV:write-properties -> Bob can PROPPATCH description, not max-resource-size.
    acl_rw = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:"><D:ace>'
        b"<D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant>"
        b"<D:privilege><D:read/></D:privilege>"
        b"<D:privilege><D:write-properties/></D:privilege>"
        b"</D:grant></D:ace></D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL", "/cal/", headers=user_headers("alice", xml=True), body=acl_rw
        )
    ).status == 200

    bob_pp = await multi_user_bridge.request(
        "PROPPATCH",
        "/cal/",
        headers=user_headers("bob", xml=True),
        body=patch_desc,
    )
    bob_pp_status, _, bob_pp_errs = _prop_info(_single_entry(bob_pp.body), _DESC_TAG)
    assert (
        evaluate_raw(
            "calprop_calendar_description",
            policy=spec_policy,
            operation={"kind": "description_proppatch", "action": "set"},
            response={
                "status": bob_pp.status,
                "prop_status": bob_pp_status,
                "error_conditions": bob_pp_errs,
            },
        )
        == []
    )

    patch_prot = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop><C:max-resource-size>42</C:max-resource-size></D:prop></D:set>"
        "</D:propertyupdate>"
    ).encode()
    bob_prot = await multi_user_bridge.request(
        "PROPPATCH",
        "/cal/",
        headers=user_headers("bob", xml=True),
        body=patch_prot,
    )
    prot_status, _, prot_errs = _prop_info(_single_entry(bob_prot.body), _MAX_SIZE_TAG)
    assert (
        evaluate_raw(
            "calprop_max_resource_size",
            policy=spec_policy,
            operation={
                "kind": "protected_property_rejection",
                "property_tag": _MAX_SIZE_TAG,
            },
            response={
                "status": bob_prot.status,
                "prop_status": prot_status,
                "error_conditions": prot_errs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-CALPROP-002")
async def test_i_calprop_002_supported_component_set_mkcalendar_protection_and_put_copy_move(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-002: MKCALENDAR initialization, protection, allprop+include, and PUT/COPY/MOVE enforcement."""
    mk_events = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<C:mkcalendar xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop><C:supported-calendar-component-set>"
        '<C:comp name="VEVENT"/>'
        "</C:supported-calendar-component-set></D:prop></D:set>"
        "</C:mkcalendar>"
    ).encode()
    assert (
        await bridge.request(
            "MKCALENDAR", "/events-only/", headers=XML_HEADERS, body=mk_events
        )
    ).status == 201
    assert (await bridge.request("MKCALENDAR", "/src/")).status == 201

    status, entry = await _propfind_prop(
        bridge, "/events-only/", "<C:supported-calendar-component-set/>"
    )
    prop_status, prop_xml, _ = _prop_info(entry, _COMP_SET_TAG)
    comps, non_comp = _parse_component_set(prop_xml)
    assert (
        evaluate_raw(
            "calprop_supported_component_set",
            policy=spec_policy,
            operation={
                "kind": "component_set_prop",
                "is_calendar": True,
                "expected_components": ["VEVENT"],
            },
            response={
                "status": status,
                "prop_status": prop_status,
                "components": comps,
                "non_comp_children": non_comp,
            },
        )
        == []
    )

    # DAV:allprop + DAV:include returns supported-calendar-component-set.
    inc_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:allprop/><D:include><C:supported-calendar-component-set/></D:include>"
        "</D:propfind>"
    ).encode()
    inc_resp = await bridge.request(
        "PROPFIND",
        "/events-only/",
        headers={"Depth": "0", **XML_HEADERS},
        body=inc_body,
    )
    assert (
        evaluate_raw(
            "calprop_supported_component_set",
            policy=spec_policy,
            operation={
                "kind": "allprop_exclusion",
                "bare_allprop": False,
                "calprops": [_COMP_SET_TAG],
            },
            response={
                "status": inc_resp.status,
                "returned_200_tags": _prop_200_tags(_single_entry(inc_resp.body)),
            },
        )
        == []
    )

    # Protected against PROPPATCH.
    patch_comp = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop><C:supported-calendar-component-set>"
        '<C:comp name="VEVENT"/><C:comp name="VTODO"/>'
        "</C:supported-calendar-component-set></D:prop></D:set></D:propertyupdate>"
    ).encode()
    patch_resp = await bridge.request(
        "PROPPATCH", "/events-only/", headers=XML_HEADERS, body=patch_comp
    )
    p_status, _, p_errs = _prop_info(_single_entry(patch_resp.body), _COMP_SET_TAG)
    _, after_entry = await _propfind_prop(
        bridge, "/events-only/", "<C:supported-calendar-component-set/>"
    )
    _, after_xml, _ = _prop_info(after_entry, _COMP_SET_TAG)
    after_comps, _ = _parse_component_set(after_xml)
    assert (
        evaluate_raw(
            "calprop_supported_component_set",
            policy=spec_policy,
            operation={
                "kind": "protected_property_rejection",
                "property_tag": _COMP_SET_TAG,
            },
            response={
                "status": patch_resp.status,
                "prop_status": p_status,
                "error_conditions": p_errs,
            },
            after={"unchanged": after_comps == ["VEVENT"]},
        )
        == []
    )

    # PUT of VEVENT (including embedded VTIMEZONE) succeeds.
    put_ok = await bridge.request(
        "PUT",
        "/events-only/ev-tz.ics",
        headers=ICS_HEADERS,
        body=_VEVENT_WITH_VTIMEZONE,
    )
    assert (
        evaluate_raw(
            "calprop_supported_component_set",
            policy=spec_policy,
            operation={
                "kind": "write_precondition",
                "method": "PUT",
                "should_succeed": True,
            },
            response={"status": put_ok.status},
        )
        == []
    )

    # PUT of VTODO, VJOURNAL, and VFREEBUSY rejected with 403 <C:supported-calendar-component/>.
    for name, payload in (
        ("todo.ics", _VTODO_ICS),
        ("journal.ics", _VJOURNAL_ICS),
        ("fb.ics", _VFREEBUSY_ICS),
    ):
        dest = f"/events-only/{name}"
        put_bad = await bridge.request("PUT", dest, headers=ICS_HEADERS, body=payload)
        probe = await bridge.request("GET", dest)
        assert (
            evaluate_raw(
                "calprop_supported_component_set",
                policy=spec_policy,
                operation={
                    "kind": "write_precondition",
                    "method": "PUT",
                    "should_succeed": False,
                    "expected_precondition": _SUPPORTED_COMP_ERR,
                },
                response={
                    "status": put_bad.status,
                    "error_conditions": _extract_error_conditions(put_bad.body),
                },
                after={"dest_exists": probe.status != 404},
            )
            == []
        )

    # COPY and MOVE of VTODO rejected; COPY and MOVE of VEVENT succeed.
    assert (
        await bridge.request(
            "PUT", "/src/todo.ics", headers=ICS_HEADERS, body=_VTODO_ICS
        )
    ).status == 201
    for method, dest in (
        ("COPY", "/events-only/copied-todo.ics"),
        ("MOVE", "/events-only/moved-todo.ics"),
    ):
        resp = await bridge.request(
            method, "/src/todo.ics", headers={"Destination": dest}
        )
        probe = await bridge.request("GET", dest)
        assert (
            evaluate_raw(
                "calprop_supported_component_set",
                policy=spec_policy,
                operation={
                    "kind": "write_precondition",
                    "method": method,
                    "should_succeed": False,
                    "expected_precondition": _SUPPORTED_COMP_ERR,
                },
                response={
                    "status": resp.status,
                    "error_conditions": _extract_error_conditions(resp.body),
                },
                after={"dest_exists": probe.status != 404},
            )
            == []
        )

    assert (
        await bridge.request(
            "PUT",
            "/src/ev-copy.ics",
            headers=ICS_HEADERS,
            body=make_ics("copy-ev@example.com", "Allowed"),
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/src/ev-move.ics",
            headers=ICS_HEADERS,
            body=make_ics("move-ev@example.com", "Allowed"),
        )
    ).status == 201
    for method, src, dest in (
        ("COPY", "/src/ev-copy.ics", "/events-only/copied-ev.ics"),
        ("MOVE", "/src/ev-move.ics", "/events-only/moved-ev.ics"),
    ):
        resp = await bridge.request(method, src, headers={"Destination": dest})
        assert (
            evaluate_raw(
                "calprop_supported_component_set",
                policy=spec_policy,
                operation={
                    "kind": "write_precondition",
                    "method": method,
                    "should_succeed": True,
                },
                response={"status": resp.status},
            )
            == []
        )


@pytest.mark.spec_invariant("I-CALPROP-002")
async def test_i_calprop_002_bare_allprop_omits_supported_component_set(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-002: bare DAV:allprop omits CALDAV:supported-calendar-component-set."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    bare_allprop = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
    )
    resp = await bridge.request(
        "PROPFIND", "/cal/", headers={"Depth": "0", **XML_HEADERS}, body=bare_allprop
    )
    assert (
        evaluate_raw(
            "calprop_supported_component_set",
            policy=spec_policy,
            operation={
                "kind": "allprop_exclusion",
                "bare_allprop": True,
                "calprops": [_COMP_SET_TAG],
            },
            response={
                "status": resp.status,
                "returned_200_tags": _prop_200_tags(_single_entry(resp.body)),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-CALPROP-002")
async def test_i_calprop_002_default_calendar_enforces_advertised_component_set(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-002: default calendar advertises and accepts VFREEBUSY; restricted calendars reject it on PUT/COPY/MOVE."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    _, entry = await _propfind_prop(
        bridge, "/cal/", "<C:supported-calendar-component-set/>"
    )
    _, prop_xml, _ = _prop_info(entry, _COMP_SET_TAG)
    advertised, _ = _parse_component_set(prop_xml)
    assert set(advertised) == {"VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY"}
    assert (
        await bridge.request(
            "PUT", "/cal/fb.ics", headers=ICS_HEADERS, body=_VFREEBUSY_ICS
        )
    ).status == 201

    mk_events = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<C:mkcalendar xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop><C:supported-calendar-component-set>"
        '<C:comp name="VEVENT"/>'
        "</C:supported-calendar-component-set></D:prop></D:set>"
        "</C:mkcalendar>"
    ).encode()
    assert (
        await bridge.request(
            "MKCALENDAR", "/events-only/", headers=XML_HEADERS, body=mk_events
        )
    ).status == 201

    put_fb = await bridge.request(
        "PUT", "/events-only/fb.ics", headers=ICS_HEADERS, body=_VFREEBUSY_ICS
    )
    probe = await bridge.request("GET", "/events-only/fb.ics")
    assert (
        evaluate_raw(
            "calprop_supported_component_set",
            policy=spec_policy,
            operation={
                "kind": "write_precondition",
                "method": "PUT",
                "should_succeed": False,
                "expected_precondition": _SUPPORTED_COMP_ERR,
            },
            response={
                "status": put_fb.status,
                "error_conditions": _extract_error_conditions(put_fb.body),
            },
            after={"dest_exists": probe.status != 404},
        )
        == []
    )

    for method, dest in (
        ("COPY", "/events-only/copied-fb.ics"),
        ("MOVE", "/events-only/moved-fb.ics"),
    ):
        resp = await bridge.request(
            method, "/cal/fb.ics", headers={"Destination": dest}
        )
        dest_probe = await bridge.request("GET", dest)
        assert (
            evaluate_raw(
                "calprop_supported_component_set",
                policy=spec_policy,
                operation={
                    "kind": "write_precondition",
                    "method": method,
                    "should_succeed": False,
                    "expected_precondition": _SUPPORTED_COMP_ERR,
                },
                response={
                    "status": resp.status,
                    "error_conditions": _extract_error_conditions(resp.body),
                },
                after={"dest_exists": dest_probe.status != 404},
            )
            == []
        )
    assert (await bridge.request("GET", "/cal/fb.ics")).status == 200


def _parse_supported_calendar_data(
    xml_str: str,
) -> tuple[list[dict[str, str]], list[str]]:
    elem = ET.fromstring(xml_str)
    entries: list[dict[str, str]] = []
    invalid: list[str] = []
    for child in elem:
        if (
            child.tag == _CAL_DATA_TAG
            and len(child) == 0
            and not (child.text or "").strip()
            and set(child.attrib) == {"content-type", "version"}
        ):
            entries.append(
                {
                    "content-type": child.attrib["content-type"],
                    "version": child.attrib["version"],
                }
            )
        else:
            invalid.append(child.tag)
    return entries, invalid


@pytest.mark.spec_invariant("I-CALPROP-003")
async def test_i_calprop_003_advertisement_and_propname(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-003: supported-calendar-data exposed on calendars only (explicit and DAV:propname)."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCOL", "/ordinary/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers=ICS_HEADERS,
            body=make_ics("scd-ev@example.com", "Item"),
        )
    ).status == 201

    status, entry = await _propfind_prop(
        bridge, "/cal/", "<C:supported-calendar-data/>"
    )
    prop_status, prop_xml, _ = _prop_info(entry, _SUPP_DATA_TAG)
    entries, invalid = _parse_supported_calendar_data(prop_xml)
    assert (
        evaluate_raw(
            "calprop_supported_calendar_data",
            policy=spec_policy,
            operation={
                "kind": "supported_data_prop",
                "is_calendar": True,
                "expected_entries": [
                    {"content-type": "text/calendar", "version": "2.0"}
                ],
            },
            response={
                "status": status,
                "prop_status": prop_status,
                "entries": entries,
                "invalid_children": invalid,
            },
        )
        == []
    )

    for path in ("/", "/principals/user/", "/ordinary/", "/cal/ev.ics"):
        st, non_cal_entry = await _propfind_prop(
            bridge, path, "<C:supported-calendar-data/>"
        )
        p_st, _, _ = _prop_info(non_cal_entry, _SUPP_DATA_TAG)
        assert (
            evaluate_raw(
                "calprop_supported_calendar_data",
                policy=spec_policy,
                operation={"kind": "supported_data_prop", "is_calendar": False},
                response={"status": st, "prop_status": p_st},
            )
            == []
        )

    propname_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
    )
    cal_pn = await bridge.request(
        "PROPFIND", "/cal/", headers={"Depth": "0", **XML_HEADERS}, body=propname_body
    )
    ord_pn = await bridge.request(
        "PROPFIND",
        "/ordinary/",
        headers={"Depth": "0", **XML_HEADERS},
        body=propname_body,
    )
    assert _SUPP_DATA_TAG in _prop_200_tags(_single_entry(cal_pn.body))
    assert _SUPP_DATA_TAG not in _prop_200_tags(_single_entry(ord_pn.body))


@pytest.mark.spec_invariant("I-CALPROP-003")
async def test_i_calprop_003_allprop_exclusion_and_include(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-003: excluded from bare DAV:allprop and returned via DAV:allprop + DAV:include."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    bare_allprop = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
    )
    bare_resp = await bridge.request(
        "PROPFIND", "/cal/", headers={"Depth": "0", **XML_HEADERS}, body=bare_allprop
    )
    assert (
        evaluate_raw(
            "calprop_supported_calendar_data",
            policy=spec_policy,
            operation={
                "kind": "allprop_exclusion",
                "bare_allprop": True,
                "calprops": [_SUPP_DATA_TAG],
            },
            response={
                "status": bare_resp.status,
                "returned_200_tags": _prop_200_tags(_single_entry(bare_resp.body)),
            },
        )
        == []
    )
    inc_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:allprop/><D:include><C:supported-calendar-data/></D:include>"
        "</D:propfind>"
    ).encode()
    inc_resp = await bridge.request(
        "PROPFIND", "/cal/", headers={"Depth": "0", **XML_HEADERS}, body=inc_body
    )
    assert (
        evaluate_raw(
            "calprop_supported_calendar_data",
            policy=spec_policy,
            operation={
                "kind": "allprop_exclusion",
                "bare_allprop": False,
                "calprops": [_SUPP_DATA_TAG],
            },
            response={
                "status": inc_resp.status,
                "returned_200_tags": _prop_200_tags(_single_entry(inc_resp.body)),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-CALPROP-003")
async def test_i_calprop_003_protected_against_proppatch_and_mkcalendar(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-003: protected against PROPPATCH set/remove and MKCALENDAR initialization."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    for action_xml in (
        "<D:set><D:prop><C:supported-calendar-data>"
        '<C:calendar-data content-type="text/plain" version="1.0"/>'
        "</C:supported-calendar-data></D:prop></D:set>",
        "<D:remove><D:prop><C:supported-calendar-data/></D:prop></D:remove>",
    ):
        patch_body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
            f"{action_xml}</D:propertyupdate>"
        ).encode()
        patch_resp = await bridge.request(
            "PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch_body
        )
        pp_status, _, pp_errs = _prop_info(
            _single_entry(patch_resp.body), _SUPP_DATA_TAG
        )
        _, after_entry = await _propfind_prop(
            bridge, "/cal/", "<C:supported-calendar-data/>"
        )
        _, after_xml, _ = _prop_info(after_entry, _SUPP_DATA_TAG)
        after_entries, _ = _parse_supported_calendar_data(after_xml)
        assert (
            evaluate_raw(
                "calprop_supported_calendar_data",
                policy=spec_policy,
                operation={
                    "kind": "protected_property_rejection",
                    "property_tag": _SUPP_DATA_TAG,
                },
                response={
                    "status": patch_resp.status,
                    "prop_status": pp_status,
                    "error_conditions": pp_errs,
                },
                after={
                    "unchanged": after_entries
                    == [{"content-type": "text/calendar", "version": "2.0"}]
                },
            )
            == []
        )

    mk_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<C:mkcalendar xmlns:D="DAV:" xmlns:C="{_CALDAV_NS}">'
        "<D:set><D:prop><C:supported-calendar-data>"
        '<C:calendar-data content-type="text/calendar" version="2.0"/>'
        "</C:supported-calendar-data></D:prop></D:set></C:mkcalendar>"
    ).encode()
    mk_resp = await bridge.request(
        "MKCALENDAR", "/blocked/", headers=XML_HEADERS, body=mk_body
    )
    mk_status, _, mk_errs = _prop_info(_single_entry(mk_resp.body), _SUPP_DATA_TAG)
    blocked_probe = await bridge.request(
        "PROPFIND", "/blocked/", headers={"Depth": "0", **XML_HEADERS}
    )
    assert (
        evaluate_raw(
            "calprop_supported_calendar_data",
            policy=spec_policy,
            operation={
                "kind": "protected_property_rejection",
                "property_tag": _SUPP_DATA_TAG,
            },
            response={
                "status": mk_resp.status,
                "prop_status": mk_status,
                "error_conditions": mk_errs,
            },
            after={"unchanged": blocked_probe.status == 404},
        )
        == []
    )


@pytest.mark.spec_invariant("I-CALPROP-003")
@pytest.mark.parametrize(
    ("name", "headers", "body"),
    [
        ("ev-bare.ics", {"Content-Type": "text/calendar"}, make_ics("ok-1", "Bare")),
        (
            "ev-utf8.ics",
            {"Content-Type": 'TEXT/CALENDAR; CHARSET="UTF-8"'},
            make_ics("ok-2", "Utf8"),
        ),
        (
            "ev-ascii.ics",
            {"Content-Type": "text/calendar; charset=ascii"},
            make_ics("ok-3", "Ascii"),
        ),
        ("todo.ics", ICS_HEADERS, _VTODO_ICS),
        ("journal.ics", ICS_HEADERS, _VJOURNAL_ICS),
    ],
    ids=["vevent-bare", "vevent-utf8", "vevent-ascii", "vtodo", "vjournal"],
)
async def test_i_calprop_003_compliant_put_copy_move_succeed(
    bridge: CalDavWireBridge,
    name: str,
    headers: dict[str, str],
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-003 passing controls: compliant text/calendar 2.0 PUT/COPY/MOVE succeed."""
    assert (await bridge.request("MKCALENDAR", "/src/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/dst/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/dst2/")).status == 201
    put_resp = await bridge.request("PUT", f"/src/{name}", headers=headers, body=body)
    assert (
        evaluate_raw(
            "calprop_supported_calendar_data",
            policy=spec_policy,
            operation={
                "kind": "write_precondition",
                "method": "PUT",
                "should_succeed": True,
            },
            response={"status": put_resp.status},
        )
        == []
    )
    copy_resp = await bridge.request(
        "COPY", f"/src/{name}", headers={"Destination": f"/dst/c-{name}"}
    )
    move_resp = await bridge.request(
        "MOVE", f"/src/{name}", headers={"Destination": f"/dst2/m-{name}"}
    )
    for method, resp in (("COPY", copy_resp), ("MOVE", move_resp)):
        assert (
            evaluate_raw(
                "calprop_supported_calendar_data",
                policy=spec_policy,
                operation={
                    "kind": "write_precondition",
                    "method": method,
                    "should_succeed": True,
                },
                response={"status": resp.status},
            )
            == []
        )


@pytest.mark.spec_invariant("I-CALPROP-003")
@pytest.mark.parametrize(
    ("headers", "body"),
    [
        ({"Content-Type": "text/plain"}, make_ics("bad-ct@example.com", "Plain")),
        ({"Content-Type": "application/json"}, b'{"summary":"hi"}'),
        ({}, make_ics("missing-ct@example.com", "NoCT")),
        (
            {"Content-Type": "text/calendar; charset=iso-8859-1"},
            make_ics("bad-cs@example.com", "Latin1"),
        ),
        (
            {"Content-Type": "text/calendar; charset=utf-8; charset=latin-1"},
            make_ics("dup-cs@example.com", "DupCharset"),
        ),
        (
            {"Content-Type": 'text/calendar; charset="utf-8'},
            make_ics("bad-quote@example.com", "BadQuote"),
        ),
        (
            {"Content-Type": "text/calendar; charset=---utf8---"},
            make_ics("bad-punct@example.com", "BadPunct"),
        ),
        (
            {"Content-Type": "text/calendar; charset*=utf-8''utf-8"},
            make_ics("rfc2231@example.com", "Rfc2231"),
        ),
        (
            {"Content-Type": "text/calendar; charset*0=utf; charset*1=-8"},
            make_ics("rfc2231-cont@example.com", "Rfc2231Cont"),
        ),
        (
            ICS_HEADERS,
            make_ics("v1@example.com", "Old").replace(b"VERSION:2.0", b"VERSION:1.0"),
        ),
        (
            ICS_HEADERS,
            make_ics("v3@example.com", "Future").replace(
                b"VERSION:2.0", b"VERSION:3.0"
            ),
        ),
    ],
    ids=[
        "text-plain",
        "application-json",
        "missing-content-type",
        "iso-8859-1-charset",
        "conflicting-charsets",
        "unclosed-quote",
        "punctuated-charset",
        "rfc2231-charset",
        "rfc2231-continuation",
        "version-1-0",
        "version-3-0",
    ],
)
async def test_i_calprop_003_put_rejects_unsupported_media_type_and_version(
    bridge: CalDavWireBridge,
    headers: dict[str, str],
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-003: PUT rejects unsupported/missing Content-Type, charset, or non-2.0 VERSION."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request("PUT", "/cal/bad.ics", headers=headers, body=body)
    probe = await bridge.request("GET", "/cal/bad.ics")
    assert (
        evaluate_raw(
            "calprop_supported_calendar_data",
            policy=spec_policy,
            operation={
                "kind": "write_precondition",
                "method": "PUT",
                "should_succeed": False,
                "expected_precondition": _SUPPORTED_DATA_ERR,
            },
            response={
                "status": resp.status,
                "error_conditions": _extract_error_conditions(resp.body),
            },
            after={"dest_exists": probe.status != 404},
        )
        == []
    )


@pytest.mark.spec_invariant("I-CALPROP-003")
async def test_i_calprop_003_acl_precedence_for_non_owner_and_anonymous(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-CALPROP-003: unauthorized non-owner/anonymous receive 403 need-privileges over supported-calendar-data."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    for headers in (
        {**user_headers("bob"), "Content-Type": "image/jpeg"},
        {"Content-Type": "image/jpeg"},
    ):
        resp = await multi_user_bridge.request(
            "PUT", "/cal/blocked.ics", headers=headers, body=b"not-ics"
        )
        assert resp.status == 403
        assert _extract_error_conditions(resp.body) == ["{DAV:}need-privileges"]


@pytest.mark.spec_invariant("I-CALPROP-003")
@pytest.mark.parametrize("version", ["1.0", "3.0"])
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_calprop_003_copymove_rejects_seeded_non_2_0_payload(
    backend: StoreBackend,
    method: str,
    version: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-003: COPY and MOVE reject pre-seeded non-2.0 payloads and keep source body/ETag intact."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection(CollectionPath("/src"), kind=CollectionKind.CALENDAR)
    await store.create_collection(CollectionPath("/dst"), kind=CollectionKind.CALENDAR)
    bad_ics_bytes = make_ics(f"seeded-v{version}@example.com", "Legacy").replace(
        b"VERSION:2.0", f"VERSION:{version}".encode("ascii")
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath("/src/bad.ics"),
            etag="seed-bad-etag",
            ics_data=bad_ics_bytes.decode("utf-8"),
            uid=f"seeded-v{version}@example.com",
        )
    )
    app = create_app(store, default_user="user")
    try:
        async with CalDavWireBridge(app=app) as wire_bridge:
            resp = await wire_bridge.request(
                method, "/src/bad.ics", headers={"Destination": "/dst/bad.ics"}
            )
            dest_probe = await wire_bridge.request("GET", "/dst/bad.ics")
            src_probe = await wire_bridge.request("GET", "/src/bad.ics")
            assert (
                evaluate_raw(
                    "calprop_supported_calendar_data",
                    policy=spec_policy,
                    operation={
                        "kind": "write_precondition",
                        "method": method,
                        "should_succeed": False,
                        "expected_precondition": _SUPPORTED_DATA_ERR,
                    },
                    response={
                        "status": resp.status,
                        "error_conditions": _extract_error_conditions(resp.body),
                    },
                    after={
                        "dest_exists": dest_probe.status != 404,
                        "src_exists": src_probe.status == 200,
                    },
                )
                == []
            )
            assert src_probe.body == bad_ics_bytes
            assert src_probe.header("ETag") == '"seed-bad-etag"'
    finally:
        await store.close()
