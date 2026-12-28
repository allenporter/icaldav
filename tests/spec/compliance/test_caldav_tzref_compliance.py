"""Live wire compliance suite for `I-TZREF-001` .. `I-TZREF-006` (RFC 7809)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler
from ical.calendar_stream import IcsCalendarStream

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavInvalidDataError
from icaldav.protocol import CALDAV, CalDavError, CalDavProp
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, CollectionKind
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath

from ..caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimMultiStatusEntry,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig, TzrefUnknownTimezoneWriteMode
from ..wire_helpers import (
    BACKENDS,
    ICS_HEADERS,
    XML_HEADERS,
    extract_dav_error_tag,
    require_http_status_code,
)

_CALDAV_NS = "urn:ietf:params:xml:ns:caldav"
_DAV_HREF_TAG = "{DAV:}href"
_TZ_TAG = f"{{{_CALDAV_NS}}}calendar-timezone"
_TZID_TAG = f"{{{_CALDAV_NS}}}calendar-timezone-id"
_TZ_SERVICE_SET_TAG = f"{{{_CALDAV_NS}}}timezone-service-set"
_CAL_DATA_TAG = f"{{{_CALDAV_NS}}}calendar-data"
_TZID_RE = re.compile(r"^TZID:([^\r\n]+)$", re.MULTILINE)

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

_FLOATING_EVENT_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:floating-tzref-1@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T100000\r\n"
    b"DTEND:20260715T110000\r\n"
    b"SUMMARY:Floating Morning\r\n"
    b"END:VEVENT\r\nEND:VCALENDAR\r\n"
)


@pytest.fixture
async def tzref_bridge(
    backend: StoreBackend,
) -> AsyncGenerator[CalDavWireBridge]:
    """Spin up a live CalDavRouter with a seeded `/calendars/work/` calendar."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )

    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    await store.create_collection(
        CollectionPath(path="/calendars/work"), kind=CollectionKind.CALENDAR
    )
    app = create_app(store, default_user="alice")
    try:
        async with CalDavWireBridge(app=app) as bridge:
            yield bridge
    finally:
        await store.close()


def _find_prop_entry(
    entry: VerbatimMultiStatusEntry, tag: str
) -> tuple[int, str | None, list[str]]:
    """Return `(status_code, xml_string, error_conditions)` for `tag` in a 207 entry."""
    for ps in entry.propstats:
        matches = ps.props_by_tag(tag)
        if matches:
            assert len(matches) == 1
            errors = [
                child.tag for err_xml in ps.errors for child in ET.fromstring(err_xml)
            ]
            return require_http_status_code(ps.status), matches[0].xml, errors
    raise AssertionError(f"Property {tag!r} missing from multistatus entry {entry!r}")


def _prop_200_tags(entry: VerbatimMultiStatusEntry) -> list[str]:
    return [
        prop.tag
        for ps in entry.propstats
        if require_http_status_code(ps.status) == 200
        for prop in ps.props
    ]


def _extract_vtimezone_tzid(ics_text: str | None) -> str | None:
    if not ics_text:
        return None
    match = _TZID_RE.search(ics_text)
    return match.group(1).strip() if match else None


def _parse_prop_text(prop_xml: str | None) -> tuple[str | None, bool]:
    if prop_xml is None:
        return None, False
    elem = ET.fromstring(prop_xml)
    return elem.text, len(list(elem)) > 0


async def _propfind_tz_pair(bridge: CalDavWireBridge, path: str) -> dict[str, object]:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><C:calendar-timezone-id/><C:calendar-timezone/></D:prop>"
        b"</D:propfind>"
    )
    resp = await bridge.request(
        "PROPFIND", path, body=body, headers={**XML_HEADERS, "Depth": "0"}
    )
    if resp.status != 207:
        return {"status": resp.status}
    entries = parse_multistatus_verbatim(resp.body).entries
    assert len(entries) == 1
    tzid_status, tzid_xml, _ = _find_prop_entry(entries[0], _TZID_TAG)
    tz_status, tz_xml, _ = _find_prop_entry(entries[0], _TZ_TAG)
    tzid_text, tzid_has_children = (
        _parse_prop_text(tzid_xml) if tzid_status == 200 else (None, False)
    )
    tz_text, _ = _parse_prop_text(tz_xml) if tz_status == 200 else (None, False)
    result: dict[str, object] = {
        "status": resp.status,
        "tzid_prop_status": tzid_status,
        "tz_prop_status": tz_status,
    }
    if tzid_status == 200:
        result["tzid_text"] = tzid_text
        result["tzid_has_child_elements"] = tzid_has_children
    if tz_status == 200:
        result["tz_vtimezone_tzid"] = _extract_vtimezone_tzid(tz_text)
    return result


@pytest.mark.spec_invariant("I-TZREF-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_proppatch_timezone_id_syncs_and_removes(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """Setting and removing CALDAV:calendar-timezone-id stays synchronized with CALDAV:calendar-timezone."""
    set_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:calendar-timezone-id>America/New_York</C:calendar-timezone-id></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    patch_resp = await tzref_bridge.request(
        "PROPPATCH", "/calendars/work/", body=set_body, headers=XML_HEADERS
    )
    assert patch_resp.status == 207

    obs = await _propfind_tz_pair(tzref_bridge, "/calendars/work/")
    violations = evaluate_raw(
        "tzref_calendar_timezone_id",
        operation={
            "kind": "timezone_id_sync",
            "expected_tzid": "America/New_York",
            "removed": False,
        },
        response=obs,
        policy=PolicyConfig(),
    )
    assert violations == []

    remove_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:remove><D:prop><C:calendar-timezone-id/></D:prop></D:remove>"
        b"</D:propertyupdate>"
    )
    rm_resp = await tzref_bridge.request(
        "PROPPATCH", "/calendars/work/", body=remove_body, headers=XML_HEADERS
    )
    assert rm_resp.status == 207

    obs_removed = await _propfind_tz_pair(tzref_bridge, "/calendars/work/")
    violations_rm = evaluate_raw(
        "tzref_calendar_timezone_id",
        operation={"kind": "timezone_id_sync", "removed": True},
        response=obs_removed,
        policy=PolicyConfig(),
    )
    assert violations_rm == []


@pytest.mark.spec_invariant("I-TZREF-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_proppatch_calendar_timezone_updates_timezone_id(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """Setting and removing CALDAV:calendar-timezone updates CALDAV:calendar-timezone-id."""
    set_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:set><D:prop><C:calendar-timezone>{_NY_VTIMEZONE}</C:calendar-timezone></D:prop></D:set>"
        "</D:propertyupdate>"
    ).encode()
    patch_resp = await tzref_bridge.request(
        "PROPPATCH", "/calendars/work/", body=set_body, headers=XML_HEADERS
    )
    assert patch_resp.status == 207

    obs = await _propfind_tz_pair(tzref_bridge, "/calendars/work/")
    violations = evaluate_raw(
        "tzref_calendar_timezone_id",
        operation={
            "kind": "timezone_id_sync",
            "expected_tzid": "America/New_York",
            "removed": False,
        },
        response=obs,
        policy=PolicyConfig(),
    )
    assert violations == []

    remove_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:remove><D:prop><C:calendar-timezone/></D:prop></D:remove>"
        b"</D:propertyupdate>"
    )
    rm_resp = await tzref_bridge.request(
        "PROPPATCH", "/calendars/work/", body=remove_body, headers=XML_HEADERS
    )
    assert rm_resp.status == 207

    obs_removed = await _propfind_tz_pair(tzref_bridge, "/calendars/work/")
    violations_rm = evaluate_raw(
        "tzref_calendar_timezone_id",
        operation={"kind": "timezone_id_sync", "removed": True},
        response=obs_removed,
        policy=PolicyConfig(),
    )
    assert violations_rm == []


@pytest.mark.spec_invariant("I-TZREF-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_mkcalendar_with_timezone_id_syncs_calendar_timezone(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """MKCALENDAR setting CALDAV:calendar-timezone-id initializes both timezone properties."""
    mk_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:calendar-timezone-id>Europe/London</C:calendar-timezone-id></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    mk_resp = await tzref_bridge.request(
        "MKCALENDAR", "/calendars/london/", body=mk_body, headers=XML_HEADERS
    )
    assert mk_resp.status == 201

    obs = await _propfind_tz_pair(tzref_bridge, "/calendars/london/")
    violations = evaluate_raw(
        "tzref_calendar_timezone_id",
        operation={
            "kind": "timezone_id_sync",
            "expected_tzid": "Europe/London",
            "removed": False,
        },
        response=obs,
        policy=PolicyConfig(),
    )
    assert violations == []


@pytest.mark.spec_invariant("I-TZREF-001")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("bad_tzid", ["Mars/Olympus_Mons", "", "../etc/passwd"])
async def test_proppatch_invalid_timezone_id_rejected(
    tzref_bridge: CalDavWireBridge,
    bad_tzid: str,
) -> None:
    """Unknown CALDAV:calendar-timezone-id is rejected with CALDAV:valid-timezone leaving prior state intact."""
    seed_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:calendar-timezone-id>Asia/Tokyo</C:calendar-timezone-id></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    seed_resp = await tzref_bridge.request(
        "PROPPATCH", "/calendars/work/", body=seed_body, headers=XML_HEADERS
    )
    assert seed_resp.status == 207

    bad_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:set><D:prop><C:calendar-timezone-id>{bad_tzid}</C:calendar-timezone-id></D:prop></D:set>"
        "</D:propertyupdate>"
    ).encode()
    resp = await tzref_bridge.request(
        "PROPPATCH", "/calendars/work/", body=bad_body, headers=XML_HEADERS
    )
    entries = (
        parse_multistatus_verbatim(resp.body).entries if resp.status == 207 else []
    )
    prop_status, _, errors = (
        _find_prop_entry(entries[0], _TZID_TAG) if entries else (0, None, [])
    )
    after_obs = await _propfind_tz_pair(tzref_bridge, "/calendars/work/")
    unchanged = (
        after_obs.get("tzid_text") == "Asia/Tokyo"
        and after_obs.get("tz_vtimezone_tzid") == "Asia/Tokyo"
    )
    violations = evaluate_raw(
        "tzref_calendar_timezone_id",
        operation={"kind": "timezone_id_invalid"},
        response={
            "status": resp.status,
            "prop_status": prop_status,
            "error_conditions": errors,
        },
        after={"unchanged": unchanged},
        policy=PolicyConfig(),
    )
    assert violations == []


@pytest.mark.spec_invariant("I-TZREF-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_proppatch_conflicting_timezone_and_timezone_id_rejected(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """Setting conflicting CALDAV:calendar-timezone and CALDAV:calendar-timezone-id is rejected."""
    conflict_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{_NY_VTIMEZONE}</C:calendar-timezone>"
        "<C:calendar-timezone-id>Europe/London</C:calendar-timezone-id>"
        "</D:prop></D:set>"
        "</D:propertyupdate>"
    ).encode()
    resp = await tzref_bridge.request(
        "PROPPATCH", "/calendars/work/", body=conflict_body, headers=XML_HEADERS
    )
    entries = (
        parse_multistatus_verbatim(resp.body).entries if resp.status == 207 else []
    )
    prop_status, _, errors = (
        _find_prop_entry(entries[0], _TZID_TAG) if entries else (0, None, [])
    )
    after_obs = await _propfind_tz_pair(tzref_bridge, "/calendars/work/")
    unchanged = (
        after_obs.get("tzid_prop_status") == 404
        and after_obs.get("tz_prop_status") == 404
    )
    violations = evaluate_raw(
        "tzref_calendar_timezone_id",
        operation={"kind": "timezone_id_invalid"},
        response={
            "status": resp.status,
            "prop_status": prop_status,
            "error_conditions": errors,
        },
        after={"unchanged": unchanged},
        policy=PolicyConfig(),
    )
    assert violations == []


@pytest.mark.spec_invariant("I-TZREF-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_timezone_id_excluded_from_bare_allprop_and_returned_with_include(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """Bare DAV:allprop omits CALDAV:calendar-timezone-id; DAV:allprop + DAV:include returns it."""
    set_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:calendar-timezone-id>America/New_York</C:calendar-timezone-id></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    await tzref_bridge.request(
        "PROPPATCH", "/calendars/work/", body=set_body, headers=XML_HEADERS
    )

    bare_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
    )
    bare_resp = await tzref_bridge.request(
        "PROPFIND",
        "/calendars/work/",
        body=bare_body,
        headers={**XML_HEADERS, "Depth": "0"},
    )
    bare_entries = parse_multistatus_verbatim(bare_resp.body).entries
    bare_200_tags = _prop_200_tags(bare_entries[0])
    assert (
        evaluate_raw(
            "tzref_calendar_timezone_id",
            operation={"kind": "timezone_id_allprop", "bare_allprop": True},
            response={"status": bare_resp.status, "returned_200_tags": bare_200_tags},
            policy=PolicyConfig(),
        )
        == []
    )

    inc_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:allprop/><D:include><C:calendar-timezone-id/></D:include>"
        b"</D:propfind>"
    )
    inc_resp = await tzref_bridge.request(
        "PROPFIND",
        "/calendars/work/",
        body=inc_body,
        headers={**XML_HEADERS, "Depth": "0"},
    )
    inc_entries = parse_multistatus_verbatim(inc_resp.body).entries
    inc_200_tags = _prop_200_tags(inc_entries[0])
    assert (
        evaluate_raw(
            "tzref_calendar_timezone_id",
            operation={"kind": "timezone_id_allprop", "bare_allprop": False},
            response={"status": inc_resp.status, "returned_200_tags": inc_200_tags},
            policy=PolicyConfig(),
        )
        == []
    )


@pytest.mark.spec_invariant("I-TZREF-002")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("tzid", "expected_hrefs"),
    [
        # 2026-07-15T10:00..11:00 floating in America/New_York (EDT, UTC-4) = 14:00..15:00Z -> matches 13:30..15:30Z
        ("America/New_York", ["/calendars/work/floating.ics"]),
        # 2026-07-15T10:00..11:00 floating in Asia/Tokyo (JST, UTC+9) = 01:00..02:00Z -> outside 13:30..15:30Z
        ("Asia/Tokyo", []),
    ],
)
async def test_calendar_query_timezone_id_resolves_floating_time_range(
    tzref_bridge: CalDavWireBridge,
    tzid: str,
    expected_hrefs: list[str],
) -> None:
    """CALDAV:timezone-id resolves floating VEVENT time-range comparisons in calendar-query."""
    put_resp = await tzref_bridge.request(
        "PUT",
        "/calendars/work/floating.ics",
        body=_FLOATING_EVENT_ICS,
        headers=ICS_HEADERS,
    )
    assert put_resp.status == 201

    query_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:prop><D:getetag/></D:prop>"
        '<C:filter><C:comp-filter name="VCALENDAR">'
        '<C:comp-filter name="VEVENT">'
        '<C:time-range start="20260715T133000Z" end="20260715T153000Z"/>'
        "</C:comp-filter></C:comp-filter></C:filter>"
        f"<C:timezone-id>{tzid}</C:timezone-id>"
        "</C:calendar-query>"
    ).encode()
    resp = await tzref_bridge.request(
        "REPORT",
        "/calendars/work/",
        body=query_body,
        headers={**XML_HEADERS, "Depth": "1"},
    )
    matched = (
        [e.href for e in parse_multistatus_verbatim(resp.body).entries]
        if resp.status == 207
        else []
    )
    violations = evaluate_raw(
        "tzref_query_timezone_id",
        operation={"kind": "query_timezone_id", "expected_hrefs": expected_hrefs},
        response={"status": resp.status, "matched_hrefs": matched},
        policy=PolicyConfig(),
    )
    assert violations == []


@pytest.mark.spec_invariant("I-TZREF-002")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("depth", ["1", "0"])
async def test_calendar_query_unknown_timezone_id_rejected(
    tzref_bridge: CalDavWireBridge,
    depth: str,
) -> None:
    """Unknown CALDAV:timezone-id in calendar-query returns 403 <CALDAV:valid-timezone/>."""
    query_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"<C:timezone-id>Mars/Olympus_Mons</C:timezone-id>"
        b"</C:calendar-query>"
    )
    resp = await tzref_bridge.request(
        "REPORT",
        "/calendars/work/",
        body=query_body,
        headers={**XML_HEADERS, "Depth": depth},
    )
    err = extract_dav_error_tag(resp.body)
    violations = evaluate_raw(
        "tzref_query_timezone_id",
        operation={"kind": "query_timezone_id_invalid"},
        response={
            "status": resp.status,
            "error_conditions": [err] if err is not None else [],
        },
        policy=PolicyConfig(),
    )
    assert violations == []


@pytest.mark.spec_invariant("I-TZREF-002")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_calendar_query_both_timezone_and_timezone_id_rejected_400(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """Supplying both CALDAV:timezone and CALDAV:timezone-id violates §6.1 DTD (400)."""
    query_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:prop><D:getetag/></D:prop>"
        '<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        f"<C:timezone>{_NY_VTIMEZONE}</C:timezone>"
        "<C:timezone-id>America/New_York</C:timezone-id>"
        "</C:calendar-query>"
    ).encode()
    resp = await tzref_bridge.request(
        "REPORT",
        "/calendars/work/",
        body=query_body,
        headers={**XML_HEADERS, "Depth": "1"},
    )
    violations = evaluate_raw(
        "tzref_query_timezone_id",
        operation={"kind": "query_timezone_mutual_exclusion"},
        response={"status": resp.status},
        policy=PolicyConfig(),
    )
    assert violations == []


@pytest.mark.spec_invariant("I-TZREF-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_proppatch_matching_timezone_and_timezone_id_succeeds(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """Setting both CALDAV:calendar-timezone and CALDAV:calendar-timezone-id with matching TZID succeeds."""
    both_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{_NY_VTIMEZONE}</C:calendar-timezone>"
        "<C:calendar-timezone-id>America/New_York</C:calendar-timezone-id>"
        "</D:prop></D:set>"
        "</D:propertyupdate>"
    ).encode()
    resp = await tzref_bridge.request(
        "PROPPATCH", "/calendars/work/", body=both_body, headers=XML_HEADERS
    )
    assert resp.status == 207

    obs = await _propfind_tz_pair(tzref_bridge, "/calendars/work/")
    assert (
        evaluate_raw(
            "tzref_calendar_timezone_id",
            operation={
                "kind": "timezone_id_sync",
                "expected_tzid": "America/New_York",
                "removed": False,
            },
            response=obs,
            policy=PolicyConfig(),
        )
        == []
    )


@pytest.mark.spec_invariant("I-TZREF-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_mkcalendar_invalid_timezone_id_rejected_without_creating_collection(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """MKCALENDAR with an unknown CALDAV:calendar-timezone-id fails with CALDAV:valid-timezone and rolls back."""
    mk_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:calendar-timezone-id>Invalid/Zone</C:calendar-timezone-id></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    resp = await tzref_bridge.request(
        "MKCALENDAR", "/calendars/badtz/", body=mk_body, headers=XML_HEADERS
    )
    entries = (
        parse_multistatus_verbatim(resp.body).entries if resp.status == 207 else []
    )
    prop_status, _, errors = (
        _find_prop_entry(entries[0], _TZID_TAG) if entries else (0, None, [])
    )
    probe = await tzref_bridge.request(
        "PROPFIND",
        "/calendars/badtz/",
        headers={**XML_HEADERS, "Depth": "0"},
    )
    assert (
        evaluate_raw(
            "tzref_calendar_timezone_id",
            operation={"kind": "timezone_id_invalid"},
            response={
                "status": resp.status,
                "prop_status": prop_status,
                "error_conditions": errors,
            },
            after={"unchanged": probe.status == 404},
            policy=PolicyConfig(),
        )
        == []
    )


@pytest.mark.spec_invariant("I-TZREF-002")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_calendar_query_timezone_id_overrides_collection_default(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """Collection CALDAV:calendar-timezone-id applies by default and CALDAV:timezone-id overrides it."""
    set_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:calendar-timezone-id>America/New_York</C:calendar-timezone-id></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    assert (
        await tzref_bridge.request(
            "PROPPATCH", "/calendars/work/", body=set_body, headers=XML_HEADERS
        )
    ).status == 207

    assert (
        await tzref_bridge.request(
            "PUT",
            "/calendars/work/floating.ics",
            body=_FLOATING_EVENT_ICS,
            headers=ICS_HEADERS,
        )
    ).status == 201

    # Without <C:timezone-id>, collection default America/New_York resolves 10:00..11:00 to 14:00..15:00Z.
    default_query = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR">'
        b'<C:comp-filter name="VEVENT">'
        b'<C:time-range start="20260715T133000Z" end="20260715T153000Z"/>'
        b"</C:comp-filter></C:comp-filter></C:filter>"
        b"</C:calendar-query>"
    )
    default_resp = await tzref_bridge.request(
        "REPORT",
        "/calendars/work/",
        body=default_query,
        headers={**XML_HEADERS, "Depth": "1"},
    )
    default_matched = [
        e.href for e in parse_multistatus_verbatim(default_resp.body).entries
    ]
    assert (
        evaluate_raw(
            "tzref_query_timezone_id",
            operation={
                "kind": "query_timezone_id",
                "expected_hrefs": ["/calendars/work/floating.ics"],
            },
            response={"status": default_resp.status, "matched_hrefs": default_matched},
            policy=PolicyConfig(),
        )
        == []
    )

    # With <C:timezone-id>Asia/Tokyo</C:timezone-id>, 10:00..11:00 resolves to 01:00..02:00Z.
    override_query = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR">'
        b'<C:comp-filter name="VEVENT">'
        b'<C:time-range start="20260715T003000Z" end="20260715T023000Z"/>'
        b"</C:comp-filter></C:comp-filter></C:filter>"
        b"<C:timezone-id>Asia/Tokyo</C:timezone-id>"
        b"</C:calendar-query>"
    )
    override_resp = await tzref_bridge.request(
        "REPORT",
        "/calendars/work/",
        body=override_query,
        headers={**XML_HEADERS, "Depth": "1"},
    )
    override_matched = [
        e.href for e in parse_multistatus_verbatim(override_resp.body).entries
    ]
    assert (
        evaluate_raw(
            "tzref_query_timezone_id",
            operation={
                "kind": "query_timezone_id",
                "expected_hrefs": ["/calendars/work/floating.ics"],
            },
            response={
                "status": override_resp.status,
                "matched_hrefs": override_matched,
            },
            policy=PolicyConfig(),
        )
        == []
    )


@pytest.mark.spec_invariant("I-TZREF-001")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "conflict_xml",
    [
        (
            "<D:set><D:prop><C:calendar-timezone-id>America/New_York</C:calendar-timezone-id></D:prop></D:set>"
            "<D:remove><D:prop><C:calendar-timezone/></D:prop></D:remove>"
        ),
        (
            f"<D:set><D:prop><C:calendar-timezone>{_NY_VTIMEZONE}</C:calendar-timezone></D:prop></D:set>"
            "<D:remove><D:prop><C:calendar-timezone-id/></D:prop></D:remove>"
        ),
    ],
)
async def test_proppatch_conflicting_set_and_remove_rejected(
    tzref_bridge: CalDavWireBridge,
    conflict_xml: str,
) -> None:
    """Conflicting set+remove on the coupled timezone properties is rejected with CALDAV:valid-timezone."""
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"{conflict_xml}"
        "</D:propertyupdate>"
    ).encode()
    resp = await tzref_bridge.request(
        "PROPPATCH", "/calendars/work/", body=body, headers=XML_HEADERS
    )
    entries = (
        parse_multistatus_verbatim(resp.body).entries if resp.status == 207 else []
    )
    prop_status, _, errors = (
        _find_prop_entry(entries[0], _TZID_TAG) if entries else (0, None, [])
    )
    after_obs = await _propfind_tz_pair(tzref_bridge, "/calendars/work/")
    unchanged = (
        after_obs.get("tzid_prop_status") == 404
        and after_obs.get("tz_prop_status") == 404
    )
    assert (
        evaluate_raw(
            "tzref_calendar_timezone_id",
            operation={"kind": "timezone_id_invalid"},
            response={
                "status": resp.status,
                "prop_status": prop_status,
                "error_conditions": errors,
            },
            after={"unchanged": unchanged},
            policy=PolicyConfig(),
        )
        == []
    )


@pytest.mark.spec_invariant("I-TZREF-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_custom_vtimezone_mirrors_tzid_and_propname_visibility(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """Custom non-IANA VTIMEZONE mirrors its TZID in calendar-timezone-id and appears in DAV:propname."""
    custom_vtz = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:Custom-Offset-Zone\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
        "TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0200\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
    )
    propname_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
    )
    before_pn = await tzref_bridge.request(
        "PROPFIND",
        "/calendars/work/",
        body=propname_body,
        headers={**XML_HEADERS, "Depth": "0"},
    )
    assert _TZID_TAG not in _prop_200_tags(
        parse_multistatus_verbatim(before_pn.body).entries[0]
    )

    set_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:set><D:prop><C:calendar-timezone>{custom_vtz}</C:calendar-timezone></D:prop></D:set>"
        "</D:propertyupdate>"
    ).encode()
    assert (
        await tzref_bridge.request(
            "PROPPATCH", "/calendars/work/", body=set_body, headers=XML_HEADERS
        )
    ).status == 207

    obs = await _propfind_tz_pair(tzref_bridge, "/calendars/work/")
    assert (
        evaluate_raw(
            "tzref_calendar_timezone_id",
            operation={
                "kind": "timezone_id_sync",
                "expected_tzid": "Custom-Offset-Zone",
                "removed": False,
            },
            response=obs,
            policy=PolicyConfig(),
        )
        == []
    )

    after_pn = await tzref_bridge.request(
        "PROPFIND",
        "/calendars/work/",
        body=propname_body,
        headers={**XML_HEADERS, "Depth": "0"},
    )
    assert _TZID_TAG in _prop_200_tags(
        parse_multistatus_verbatim(after_pn.body).entries[0]
    )


@pytest.mark.spec_invariant("I-TZREF-002")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "bad_tz_xml",
    [
        "<C:timezone-id><C:child/></C:timezone-id>",
        "<C:timezone-id>America/New_York</C:timezone-id><C:timezone-id>Asia/Tokyo</C:timezone-id>",
    ],
)
async def test_calendar_query_malformed_timezone_id_xml_rejected_400(
    tzref_bridge: CalDavWireBridge,
    bad_tz_xml: str,
) -> None:
    """Child elements or duplicate CALDAV:timezone-id elements violate §6.1/§6.2 grammar (400)."""
    query_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:prop><D:getetag/></D:prop>"
        '<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        f"{bad_tz_xml}"
        "</C:calendar-query>"
    ).encode()
    resp = await tzref_bridge.request(
        "REPORT",
        "/calendars/work/",
        body=query_body,
        headers={**XML_HEADERS, "Depth": "1"},
    )
    assert (
        evaluate_raw(
            "tzref_query_timezone_id",
            operation={"kind": "query_timezone_mutual_exclusion"},
            response={"status": resp.status},
            policy=PolicyConfig(),
        )
        == []
    )


def _extract_vtimezone_tzids(ics_text: str) -> list[str]:
    """Extract all VTIMEZONE TZID values in an iCalendar string."""
    tzids: list[str] = []
    in_vtz = False
    for raw_line in ics_text.replace("\r\n", "\n").splitlines():
        line = raw_line.strip()
        if line == "BEGIN:VTIMEZONE":
            in_vtz = True
        elif line == "END:VTIMEZONE":
            in_vtz = False
        elif in_vtz and line.startswith("TZID:"):
            tzids.append(line.split(":", 1)[1].strip())
    return tzids


_MIXED_STD_AND_CUSTOM_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
    b"BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n"
    b"TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
    b"END:VTIMEZONE\r\n"
    b"BEGIN:VTIMEZONE\r\nTZID:Custom-Offset-Zone\r\n"
    b"BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
    b"TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0200\r\nEND:STANDARD\r\n"
    b"END:VTIMEZONE\r\n"
    b"BEGIN:VEVENT\r\nUID:mixed-tz-1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
    b"DTSTART;TZID=America/New_York:20260715T100000\r\n"
    b"DTEND;TZID=Custom-Offset-Zone:20260715T170000\r\n"
    b"SUMMARY:Mixed TZ\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

_OMITTED_STD_VTZ_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:omit-std-vtz@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
    b"DTSTART;TZID=America/New_York:20260715T100000\r\n"
    b"DTEND;TZID=America/New_York:20260715T110000\r\n"
    b"SUMMARY:No VTIMEZONE\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)


@pytest.mark.spec_invariant("I-TZREF-003")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_get_and_report_caldav_timezones_header(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """GET and REPORT honor CalDAV-Timezones: F (strip standard, keep custom), T (include all), and absent."""
    put_resp = await tzref_bridge.request(
        "PUT",
        "/calendars/work/mixed.ics",
        body=_MIXED_STD_AND_CUSTOM_ICS,
        headers=ICS_HEADERS,
    )
    assert put_resp.status == 201

    # GET with CalDAV-Timezones: F strips America/New_York but keeps Custom-Offset-Zone.
    get_f = await tzref_bridge.request(
        "GET", "/calendars/work/mixed.ics", headers={"CalDAV-Timezones": "F"}
    )
    assert (
        evaluate_raw(
            "tzref_response_timezones",
            operation={
                "kind": "response_timezones",
                "header_value": "F",
                "standard_tzids": ["America/New_York"],
                "custom_tzids": ["Custom-Offset-Zone"],
            },
            response={
                "status": get_f.status,
                "returned_vtimezone_tzids": _extract_vtimezone_tzids(
                    get_f.body.decode("utf-8")
                ),
            },
            policy=PolicyConfig(),
        )
        == []
    )

    # GET without CalDAV-Timezones includes stored VTIMEZONEs under INCLUDE_BY_DEFAULT.
    get_default = await tzref_bridge.request("GET", "/calendars/work/mixed.ics")
    assert (
        evaluate_raw(
            "tzref_response_timezones",
            operation={
                "kind": "response_timezones",
                "standard_tzids": ["America/New_York"],
                "custom_tzids": ["Custom-Offset-Zone"],
            },
            response={
                "status": get_default.status,
                "returned_vtimezone_tzids": _extract_vtimezone_tzids(
                    get_default.body.decode("utf-8")
                ),
            },
            policy=PolicyConfig(),
        )
        == []
    )

    # REPORT calendar-multiget with CalDAV-Timezones: F strips standard VTIMEZONE.
    mg_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><C:calendar-data/></D:prop>"
        b"<D:href>/calendars/work/mixed.ics</D:href>"
        b"</C:calendar-multiget>"
    )
    mg_f = await tzref_bridge.request(
        "REPORT",
        "/calendars/work/",
        body=mg_body,
        headers={**XML_HEADERS, "Depth": "1", "CalDAV-Timezones": "F"},
    )
    mg_entries = (
        parse_multistatus_verbatim(mg_f.body).entries if mg_f.status == 207 else []
    )
    _, cal_xml, _ = (
        _find_prop_entry(mg_entries[0], _CAL_DATA_TAG) if mg_entries else (0, None, [])
    )
    cal_text, _ = _parse_prop_text(cal_xml)
    assert (
        evaluate_raw(
            "tzref_response_timezones",
            operation={
                "kind": "response_timezones",
                "header_value": "F",
                "standard_tzids": ["America/New_York"],
                "custom_tzids": ["Custom-Offset-Zone"],
            },
            response={
                "status": mg_f.status,
                "returned_vtimezone_tzids": _extract_vtimezone_tzids(cal_text or ""),
            },
            policy=PolicyConfig(),
        )
        == []
    )


@pytest.mark.spec_invariant("I-TZREF-003")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_get_caldav_timezones_t_synthesizes_missing_standard_vtimezone(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """GET with CalDAV-Timezones: T or absent header synthesizes missing standard VTIMEZONEs and emits Vary."""
    put_resp = await tzref_bridge.request(
        "PUT",
        "/calendars/work/omit.ics",
        body=_OMITTED_STD_VTZ_ICS,
        headers=ICS_HEADERS,
    )
    assert put_resp.status == 201
    etag = put_resp.header("ETag")
    assert etag is not None

    get_t = await tzref_bridge.request(
        "GET", "/calendars/work/omit.ics", headers={"CalDAV-Timezones": "T"}
    )
    assert "CalDAV-Timezones" in (get_t.header("Vary") or "")
    assert (
        evaluate_raw(
            "tzref_response_timezones",
            operation={
                "kind": "response_timezones",
                "header_value": "T",
                "standard_tzids": ["America/New_York"],
                "custom_tzids": [],
            },
            response={
                "status": get_t.status,
                "returned_vtimezone_tzids": _extract_vtimezone_tzids(
                    get_t.body.decode("utf-8")
                ),
            },
            policy=PolicyConfig(),
        )
        == []
    )

    # Absent header under INCLUDE_BY_DEFAULT also synthesizes standard VTIMEZONE and emits Vary.
    get_absent = await tzref_bridge.request("GET", "/calendars/work/omit.ics")
    assert "CalDAV-Timezones" in (get_absent.header("Vary") or "")
    assert (
        evaluate_raw(
            "tzref_response_timezones",
            operation={
                "kind": "response_timezones",
                "standard_tzids": ["America/New_York"],
                "custom_tzids": [],
            },
            response={
                "status": get_absent.status,
                "returned_vtimezone_tzids": _extract_vtimezone_tzids(
                    get_absent.body.decode("utf-8")
                ),
            },
            policy=PolicyConfig(),
        )
        == []
    )

    # HEAD Content-Length matches GET body length for both T and F.
    head_t = await tzref_bridge.request(
        "HEAD", "/calendars/work/omit.ics", headers={"CalDAV-Timezones": "T"}
    )
    assert head_t.status == 200
    assert int(head_t.header("Content-Length") or "0") == len(get_t.body)

    # 304 Not Modified still carries Vary: CalDAV-Timezones.
    not_mod = await tzref_bridge.request(
        "GET", "/calendars/work/omit.ics", headers={"If-None-Match": etag}
    )
    assert not_mod.status == 304
    assert "CalDAV-Timezones" in (not_mod.header("Vary") or "")

    # Invalid CalDAV-Timezones header fails 400 even when If-None-Match matches.
    bad_cond = await tzref_bridge.request(
        "GET",
        "/calendars/work/omit.ics",
        headers={"If-None-Match": etag, "CalDAV-Timezones": "INVALID"},
    )
    assert (
        evaluate_raw(
            "tzref_response_timezones",
            operation={"kind": "response_timezones_invalid_header"},
            response={"status": bad_cond.status},
            policy=PolicyConfig(),
        )
        == []
    )


@pytest.mark.spec_invariant("I-TZREF-003")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("bad_header", ["true", "X", ""])
async def test_invalid_caldav_timezones_header_rejected_400(
    tzref_bridge: CalDavWireBridge,
    bad_header: str,
) -> None:
    """Invalid CalDAV-Timezones header values are rejected with 400 Bad Request."""
    await tzref_bridge.request(
        "PUT",
        "/calendars/work/mixed.ics",
        body=_MIXED_STD_AND_CUSTOM_ICS,
        headers=ICS_HEADERS,
    )
    resp = await tzref_bridge.request(
        "GET",
        "/calendars/work/mixed.ics",
        headers={"CalDAV-Timezones": bad_header},
    )
    assert (
        evaluate_raw(
            "tzref_response_timezones",
            operation={"kind": "response_timezones_invalid_header"},
            response={"status": resp.status},
            policy=PolicyConfig(),
        )
        == []
    )


@pytest.mark.spec_invariant("I-TZREF-004")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_put_omitting_standard_vtimezone_and_preserve_custom(
    tzref_bridge: CalDavWireBridge,
) -> None:
    """PUT omitting standard VTIMEZONE succeeds and default mode preserves supplied custom VTIMEZONE."""
    omit_resp = await tzref_bridge.request(
        "PUT",
        "/calendars/work/omit-std.ics",
        body=_OMITTED_STD_VTZ_ICS,
        headers=ICS_HEADERS,
    )
    assert (
        evaluate_raw(
            "tzref_request_timezones",
            operation={"kind": "request_omit_standard_vtimezone"},
            response={"status": omit_resp.status},
            policy=PolicyConfig(),
        )
        == []
    )

    custom_resp = await tzref_bridge.request(
        "PUT",
        "/calendars/work/custom.ics",
        body=_MIXED_STD_AND_CUSTOM_ICS,
        headers=ICS_HEADERS,
    )
    assert (
        evaluate_raw(
            "tzref_request_timezones",
            operation={"kind": "request_nonstandard_vtimezone"},
            response={"status": custom_resp.status, "error_conditions": []},
            policy=PolicyConfig(),
        )
        == []
    )


@pytest.mark.spec_invariant("I-TZREF-004")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_put_nonstandard_vtimezone_rejected_under_strict_mode(
    backend: StoreBackend,
) -> None:
    """Router configured with reject_unknown_timezones=True rejects custom TZID with CALDAV:valid-timezone."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    await store.create_collection(
        CollectionPath(path="/calendars/work"), kind=CollectionKind.CALENDAR
    )
    app = create_app(store, default_user="alice", reject_unknown_timezones=True)
    try:
        async with CalDavWireBridge(app=app) as bridge:
            resp = await bridge.request(
                "PUT",
                "/calendars/work/custom.ics",
                body=_MIXED_STD_AND_CUSTOM_ICS,
                headers=ICS_HEADERS,
            )
            err = extract_dav_error_tag(resp.body)
            assert (
                evaluate_raw(
                    "tzref_request_timezones",
                    operation={"kind": "request_nonstandard_vtimezone"},
                    response={
                        "status": resp.status,
                        "error_conditions": [err] if err is not None else [],
                    },
                    policy=PolicyConfig(
                        tzref_unknown_timezone_write_mode=TzrefUnknownTimezoneWriteMode.REJECT_UNKNOWN
                    ),
                )
                == []
            )
    finally:
        await store.close()


@pytest.mark.spec_invariant("I-TZREF-005")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_options_calendar_no_timezone_and_timezone_service_set(
    backend: StoreBackend,
) -> None:
    """OPTIONS advertises calendar-no-timezone and calendar home exposes CALDAV:timezone-service-set."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    await store.create_collection(
        CollectionPath(path="/calendars/work"), kind=CollectionKind.CALENDAR
    )
    tz_url = "https://timezones.example.com"
    app = create_app(
        store,
        default_user="alice",
        timezone_service_urls=(tz_url,),
    )
    try:
        async with CalDavWireBridge(app=app) as bridge:
            for path in ("/", "/calendars/work/"):
                opt = await bridge.request("OPTIONS", path)
                dav_header = opt.header("DAV") or ""
                tokens = [t.strip() for t in dav_header.split(",") if t.strip()]
                assert (
                    evaluate_raw(
                        "tzref_discovery_and_service_set",
                        operation={"kind": "options_capability"},
                        response={"status": opt.status, "dav_tokens": tokens},
                        policy=PolicyConfig(),
                    )
                    == []
                )

            pf_body = (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:prop><C:timezone-service-set/></D:prop>"
                b"</D:propfind>"
            )
            home_resp = await bridge.request(
                "PROPFIND", "/", body=pf_body, headers={**XML_HEADERS, "Depth": "0"}
            )
            home_entries = parse_multistatus_verbatim(home_resp.body).entries
            prop_status, prop_xml, _ = _find_prop_entry(
                home_entries[0], _TZ_SERVICE_SET_TAG
            )
            urls = (
                [
                    child.text or ""
                    for child in ET.fromstring(prop_xml)
                    if child.tag == _DAV_HREF_TAG
                ]
                if prop_status == 200 and prop_xml is not None
                else []
            )
            assert (
                evaluate_raw(
                    "tzref_discovery_and_service_set",
                    operation={
                        "kind": "timezone_service_set",
                        "is_calendar_home": True,
                        "expected_urls": [tz_url],
                    },
                    response={
                        "status": home_resp.status,
                        "prop_status": prop_status,
                        "service_urls": urls,
                    },
                    policy=PolicyConfig(),
                )
                == []
            )

            cal_resp = await bridge.request(
                "PROPFIND",
                "/calendars/work/",
                body=pf_body,
                headers={**XML_HEADERS, "Depth": "0"},
            )
            cal_entries = parse_multistatus_verbatim(cal_resp.body).entries
            cal_prop_status, _, _ = _find_prop_entry(
                cal_entries[0], _TZ_SERVICE_SET_TAG
            )
            assert (
                evaluate_raw(
                    "tzref_discovery_and_service_set",
                    operation={
                        "kind": "timezone_service_set",
                        "is_calendar_home": False,
                    },
                    response={
                        "status": cal_resp.status,
                        "prop_status": cal_prop_status,
                    },
                    policy=PolicyConfig(),
                )
                == []
            )

            allprop_body = (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
            )
            ap_resp = await bridge.request(
                "PROPFIND",
                "/",
                body=allprop_body,
                headers={**XML_HEADERS, "Depth": "0"},
            )
            ap_tags = _prop_200_tags(
                parse_multistatus_verbatim(ap_resp.body).entries[0]
            )
            assert (
                evaluate_raw(
                    "tzref_discovery_and_service_set",
                    operation={
                        "kind": "timezone_service_set_allprop",
                        "bare_allprop": True,
                    },
                    response={"status": ap_resp.status, "returned_200_tags": ap_tags},
                    policy=PolicyConfig(),
                )
                == []
            )
    finally:
        await store.close()


@pytest.mark.spec_invariant("I-TZREF-006")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_client_capability_check_read_with_f_and_local_resolution(
    backend: StoreBackend,
) -> None:
    """CalDavClient detects calendar-no-timezone, sends CalDAV-Timezones: F, and resolves TZID locally."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    await store.create_collection(
        CollectionPath(path="/calendars/work"), kind=CollectionKind.CALENDAR
    )
    captured_headers: list[str | None] = []

    @web.middleware
    async def capture_tz_header(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if request.method == "GET":
            captured_headers.append(request.headers.get("CalDAV-Timezones"))
        return await handler(request)

    app = create_app(store, default_user="alice")
    app.middlewares.append(capture_tz_header)
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            cal_url = str(server.make_url("/calendars/work/"))
            res_url = str(server.make_url("/calendars/work/ny.ics"))
            supported = await client.supports_timezones_by_reference(cal_url)
            ny_ics = (
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
                "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
                "BEGIN:DAYLIGHT\r\nDTSTART:19700308T020000\r\n"
                "TZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nEND:DAYLIGHT\r\n"
                "END:VTIMEZONE\r\n"
                "BEGIN:VEVENT\r\nUID:client-read-ny@example.com\r\n"
                "DTSTAMP:20260715T000000Z\r\n"
                "DTSTART;TZID=America/New_York:20260715T100000\r\n"
                "DTEND;TZID=America/New_York:20260715T110000\r\n"
                "SUMMARY:NY Read\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            )
            await client.put_resource(res_url, ny_ics)
            ics_text, _ = await client.get_resource(res_url, include_timezones=False)
            parsed = IcsCalendarStream.calendar_from_ics(ics_text)
            dtstart = parsed.events[0].dtstart
            assert isinstance(dtstart, datetime)
            assert (
                evaluate_raw(
                    "tzref_client_behavior",
                    operation={
                        "kind": "client_capability_and_read",
                        "expected_supported": True,
                        "expected_header": "F",
                        "expected_utc_iso": "2026-07-15T14:00:00+00:00",
                    },
                    response={
                        "supported": supported,
                        "sent_header": captured_headers[-1],
                        "received_vtimezone_tzids": _extract_vtimezone_tzids(ics_text),
                        "resolved_utc_iso": dtstart.astimezone(UTC).isoformat(),
                    },
                    policy=PolicyConfig(),
                )
                == []
            )
    finally:
        await store.close()


@pytest.mark.spec_invariant("I-TZREF-006")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_client_upload_strips_standard_and_preserves_custom(
    backend: StoreBackend,
) -> None:
    """CalDavClient strips only standard VTIMEZONEs on upload and preserves non-standard ones."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    await store.create_collection(
        CollectionPath(path="/calendars/work"), kind=CollectionKind.CALENDAR
    )
    app = create_app(store, default_user="alice")
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            res_url = str(server.make_url("/calendars/work/mixed.ics"))
            await client.put_resource(
                res_url,
                _MIXED_STD_AND_CUSTOM_ICS.decode("utf-8"),
                strip_standard_timezones=True,
            )
            stored = await store.get_resource(
                ResourcePath(path="/calendars/work/mixed.ics")
            )
            assert stored is not None
            assert (
                evaluate_raw(
                    "tzref_client_behavior",
                    operation={
                        "kind": "client_upload_stripping",
                        "standard_tzids": ["America/New_York"],
                        "custom_tzids": ["Custom-Offset-Zone"],
                        "expect_rejected": False,
                    },
                    response={
                        "uploaded_vtimezone_tzids": _extract_vtimezone_tzids(
                            stored.ics_data
                        ),
                        "rejected_valid_timezone": False,
                    },
                    policy=PolicyConfig(),
                )
                == []
            )
    finally:
        await store.close()


@pytest.mark.spec_invariant("I-TZREF-006")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_client_upload_surfaces_valid_timezone_rejection(
    backend: StoreBackend,
) -> None:
    """CalDavClient surfaces CALDAV:valid-timezone rejection while sending only non-standard VTIMEZONEs."""
    strict_store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await strict_store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    await strict_store.create_collection(
        CollectionPath(path="/calendars/work"), kind=CollectionKind.CALENDAR
    )
    sent_chunks: list[bytes] = []
    trace_config = aiohttp.TraceConfig()

    async def _on_chunk_sent(
        _session: aiohttp.ClientSession,
        _ctx: object,
        params: aiohttp.TraceRequestChunkSentParams,
    ) -> None:
        if params.method == "PUT":
            sent_chunks.append(params.chunk)

    trace_config.on_request_chunk_sent.append(_on_chunk_sent)
    strict_app = create_app(
        strict_store, default_user="alice", reject_unknown_timezones=True
    )
    try:
        async with (
            TestServer(strict_app) as server,
            aiohttp.ClientSession(trace_configs=[trace_config]) as session,
            CalDavClient(session=session) as client,
        ):
            rejected_valid_tz = False
            try:
                await client.put_resource(
                    str(server.make_url("/calendars/work/custom.ics")),
                    _MIXED_STD_AND_CUSTOM_ICS.decode("utf-8"),
                    strip_standard_timezones=True,
                )
            except CalDavInvalidDataError as err:
                rejected_valid_tz = (
                    PropertyTag(CALDAV, CalDavError.VALID_TIMEZONE) in err.conditions
                )
            wire_body = b"".join(sent_chunks).decode("utf-8")
            assert (
                evaluate_raw(
                    "tzref_client_behavior",
                    operation={
                        "kind": "client_upload_stripping",
                        "standard_tzids": ["America/New_York"],
                        "custom_tzids": ["Custom-Offset-Zone"],
                        "expect_rejected": True,
                    },
                    response={
                        "uploaded_vtimezone_tzids": _extract_vtimezone_tzids(wire_body),
                        "rejected_valid_timezone": rejected_valid_tz,
                    },
                    policy=PolicyConfig(),
                )
                == []
            )
    finally:
        await strict_store.close()


@pytest.mark.spec_invariant("I-TZREF-006")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_client_mkcalendar_timezone_id_and_calendar_query_timezone_id(
    backend: StoreBackend,
) -> None:
    """CalDavClient creates calendars with CALDAV:calendar-timezone-id and queries with CALDAV:timezone-id."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    app = create_app(store, default_user="alice")
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            cal_url = str(server.make_url("/calendars/ny/"))
            assert (
                await client.mkcalendar(cal_url, timezone_id="America/New_York") == 201
            )
            items = await client.propfind(
                cal_url,
                depth=0,
                props=[f"{{{CALDAV}}}{CalDavProp.CALENDAR_TIMEZONE_ID}"],
            )
            tzid_prop = next(
                (
                    ps.properties.get(
                        PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE_ID)
                    )
                    for ps in items[0].propstats
                    if ps.status_code == 200
                ),
                None,
            )
            await client.put_resource(
                str(server.make_url("/calendars/ny/floating.ics")),
                _FLOATING_EVENT_ICS.decode("utf-8"),
            )
            # Query floating event using timezone_id="Asia/Tokyo" (10:00 JST = 01:00Z).
            found = await client.calendar_query(
                cal_url,
                time_start="20260715T003000Z",
                time_end="20260715T023000Z",
                timezone_id="Asia/Tokyo",
            )
            assert (
                evaluate_raw(
                    "tzref_client_behavior",
                    operation={
                        "kind": "client_timezone_id_usage",
                        "expected_tzid": "America/New_York",
                        "expected_hrefs": ["/calendars/ny/floating.ics"],
                    },
                    response={
                        "collection_tzid": tzid_prop,
                        "matched_hrefs": [r.href for r in found],
                    },
                    policy=PolicyConfig(),
                )
                == []
            )
    finally:
        await store.close()
