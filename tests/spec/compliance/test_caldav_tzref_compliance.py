"""Live wire compliance suite for `I-TZREF-001` .. `I-TZREF-002` (RFC 7809 §3.1.5–§3.1.6)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator

import pytest

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, CollectionKind
from icaldav.webdav.store.types import CollectionPath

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
    require_http_status_code,
)

_CALDAV_NS = "urn:ietf:params:xml:ns:caldav"
_TZ_TAG = f"{{{_CALDAV_NS}}}calendar-timezone"
_TZID_TAG = f"{{{_CALDAV_NS}}}calendar-timezone-id"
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
