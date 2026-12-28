"""End-to-end server and client tests for RFC 7809 (CalDAV Time Zones by Reference)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest
from aiohttp.test_utils import TestClient, TestServer
from ical.event import Event

from icaldav.client.calendar import CalDavCalendar
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavInvalidDataError
from icaldav.protocol import (
    CALDAV,
    CALDAV_NO_TIMEZONE_CLASS,
    CalDavError,
    CalDavHeader,
    CalDavProp,
)
from icaldav.server.router import create_app
from icaldav.store.cache import MemorySyncCache
from icaldav.store.memory import MemoryStore
from icaldav.webdav.protocol import DAV, qname

_ICS_HEADERS = {"Content-Type": "text/calendar; charset=utf-8"}
_XML_HEADERS = {"Content-Type": "application/xml; charset=utf-8"}

_NY_VTIMEZONE = (
    "BEGIN:VTIMEZONE\r\n"
    "TZID:America/New_York\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19701101T020000\r\n"
    "TZOFFSETFROM:-0400\r\n"
    "TZOFFSETTO:-0500\r\n"
    "END:STANDARD\r\n"
    "END:VTIMEZONE\r\n"
)

_CUSTOM_VTIMEZONE = (
    "BEGIN:VTIMEZONE\r\n"
    "TZID:X-Custom/Office\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19700101T000000\r\n"
    "TZOFFSETFROM:+0300\r\n"
    "TZOFFSETTO:+0300\r\n"
    "END:STANDARD\r\n"
    "END:VTIMEZONE\r\n"
)

_EVENT_STANDARD_NO_VTZ = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//RFC7809//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:std-no-vtz@example.com\r\n"
    "DTSTAMP:20260715T000000Z\r\n"
    "DTSTART;TZID=America/New_York:20260715T100000\r\n"
    "DTEND;TZID=America/New_York:20260715T110000\r\n"
    "SUMMARY:No VTIMEZONE\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)

_EVENT_MIXED_VTZ = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//RFC7809//EN\r\n"
    f"{_NY_VTIMEZONE}"
    f"{_CUSTOM_VTIMEZONE}"
    "BEGIN:VEVENT\r\n"
    "UID:mixed-vtz@example.com\r\n"
    "DTSTAMP:20260715T000000Z\r\n"
    "DTSTART;TZID=America/New_York:20260715T100000\r\n"
    "DTEND;TZID=X-Custom/Office:20260715T180000\r\n"
    "SUMMARY:Mixed VTIMEZONE\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)

_FLOATING_EVENT = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//RFC7809//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:floating-1@example.com\r\n"
    "DTSTAMP:20260715T000000Z\r\n"
    "DTSTART:20260715T100000\r\n"
    "DTEND:20260715T110000\r\n"
    "SUMMARY:Floating 10am\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)


async def _make_server(
    *, timezone_service_urls: tuple[str, ...] = ()
) -> tuple[TestClient, MemoryStore]:
    store = MemoryStore()
    app = create_app(
        store,
        default_user="user",
        timezone_service_urls=timezone_service_urls,
    )
    server = TestServer(app)
    client = TestClient(server)
    await client.start_server()
    return client, store


async def test_options_advertises_calendar_no_timezone() -> None:
    """RFC 7809 §3.1.1: OPTIONS on calendar home and calendar collection includes calendar-no-timezone."""
    http, _ = await _make_server()
    try:
        assert (await http.request("MKCALENDAR", "/work/")).status == 201
        for path in ("/", "/work/"):
            resp = await http.request("OPTIONS", path)
            assert resp.status == 200
            tokens = {
                tok.strip().lower()
                for hdr in resp.headers.getall("DAV", [])
                for tok in hdr.split(",")
            }
            assert CALDAV_NO_TIMEZONE_CLASS in tokens
    finally:
        await http.close()


async def test_timezone_service_set_property() -> None:
    """RFC 7809 §3.1.2 & §5.1: CALDAV:timezone-service-set on home when configured, excluded from allprop."""
    urls = ("https://tz.example.com", "https://tz2.example.com/tzdist")
    http, _ = await _make_server(timezone_service_urls=urls)
    try:
        propfind_body = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:prop><C:timezone-service-set/></D:prop></D:propfind>"
        )
        resp = await http.request(
            "PROPFIND", "/", headers={**_XML_HEADERS, "Depth": "0"}, data=propfind_body
        )
        assert resp.status == 207
        root = ET.fromstring(await resp.read())
        hrefs = [
            el.text
            for el in root.findall(
                f".//{qname(CALDAV, CalDavProp.TIMEZONE_SERVICE_SET)}/{qname(DAV, 'href')}"
            )
        ]
        assert hrefs == list(urls)

        # Excluded from DAV:allprop.
        allprop_body = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
        )
        allprop_resp = await http.request(
            "PROPFIND", "/", headers={**_XML_HEADERS, "Depth": "0"}, data=allprop_body
        )
        assert allprop_resp.status == 207
        allprop_root = ET.fromstring(await allprop_resp.read())
        assert (
            allprop_root.find(f".//{qname(CALDAV, CalDavProp.TIMEZONE_SERVICE_SET)}")
            is None
        )

        # Protected against PROPPATCH on a collection.
        assert (await http.request("MKCALENDAR", "/work/")).status == 201
        proppatch_body = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:set><D:prop><C:timezone-service-set><D:href>https://evil.example</D:href>"
            b"</C:timezone-service-set></D:prop></D:set></D:propertyupdate>"
        )
        patch_resp = await http.request(
            "PROPPATCH", "/work/", headers=_XML_HEADERS, data=proppatch_body
        )
        assert patch_resp.status == 207
        patch_root = ET.fromstring(await patch_resp.read())
        assert (
            patch_root.find(f".//{qname(DAV, 'cannot-modify-protected-property')}")
            is not None
        )
    finally:
        await http.close()


async def test_put_without_vtimezone_and_get_timezones_header() -> None:
    """RFC 7809 §3.1.3 & §3.1.4: PUT omits standard VTIMEZONE; GET honors CalDAV-Timezones T/F/absent."""
    http, _ = await _make_server()
    try:
        assert (await http.request("MKCALENDAR", "/work/")).status == 201

        # PUT standard IANA TZID without VTIMEZONE succeeds.
        put_resp = await http.put(
            "/work/std.ics", headers=_ICS_HEADERS, data=_EVENT_STANDARD_NO_VTZ
        )
        assert put_resp.status == 201

        # GET with CalDAV-Timezones: T synthesizes VTIMEZONE.
        get_t = await http.get(
            "/work/std.ics", headers={CalDavHeader.CALDAV_TIMEZONES: "T"}
        )
        assert get_t.status == 200
        assert get_t.headers.get("Vary") == CalDavHeader.CALDAV_TIMEZONES
        body_t = await get_t.text()
        assert "BEGIN:VTIMEZONE" in body_t
        assert "TZID:America/New_York" in body_t

        # GET without header defaults to including VTIMEZONE (legacy client compat).
        get_default = await http.get("/work/std.ics")
        assert get_default.status == 200
        assert "BEGIN:VTIMEZONE" in await get_default.text()

        # GET with CalDAV-Timezones: F omits standard VTIMEZONE.
        get_f = await http.get(
            "/work/std.ics", headers={CalDavHeader.CALDAV_TIMEZONES: "F"}
        )
        assert get_f.status == 200
        body_f = await get_f.text()
        assert "BEGIN:VTIMEZONE" not in body_f
        assert "DTSTART;TZID=America/New_York:20260715T100000" in body_f

        # HEAD with CalDAV-Timezones: F reports compact Content-Length.
        head_f = await http.head(
            "/work/std.ics", headers={CalDavHeader.CALDAV_TIMEZONES: "F"}
        )
        head_t = await http.head(
            "/work/std.ics", headers={CalDavHeader.CALDAV_TIMEZONES: "T"}
        )
        assert int(head_f.headers["Content-Length"]) == len(body_f.encode("utf-8"))
        assert int(head_t.headers["Content-Length"]) == len(body_t.encode("utf-8"))
        assert int(head_f.headers["Content-Length"]) < int(
            head_t.headers["Content-Length"]
        )

        # Mixed standard + custom VTIMEZONE: CalDAV-Timezones: F strips standard, keeps custom.
        assert (
            await http.put(
                "/work/mixed.ics", headers=_ICS_HEADERS, data=_EVENT_MIXED_VTZ
            )
        ).status == 201
        mixed_f = await http.get(
            "/work/mixed.ics", headers={CalDavHeader.CALDAV_TIMEZONES: "F"}
        )
        mixed_text = await mixed_f.text()
        assert "TZID:America/New_York" not in mixed_text
        assert "TZID:X-Custom/Office" in mixed_text

        # Invalid CalDAV-Timezones header returns 400.
        bad = await http.get(
            "/work/std.ics", headers={CalDavHeader.CALDAV_TIMEZONES: "INVALID"}
        )
        assert bad.status == 400
    finally:
        await http.close()


async def test_calendar_timezone_id_property_sync_and_validation() -> None:
    """RFC 7809 §3.1.5 & §5.2: CALDAV:calendar-timezone-id syncs bidirectionally with calendar-timezone."""
    http, _ = await _make_server()
    try:
        # MKCALENDAR with CALDAV:calendar-timezone-id synthesizes CALDAV:calendar-timezone.
        mk_body = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:set><D:prop>"
            b"<C:calendar-timezone-id>America/New_York</C:calendar-timezone-id>"
            b"</D:prop></D:set></C:mkcalendar>"
        )
        assert (
            await http.request("MKCALENDAR", "/ny/", headers=_XML_HEADERS, data=mk_body)
        ).status == 201

        pf_body = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:prop><C:calendar-timezone-id/><C:calendar-timezone/></D:prop></D:propfind>"
        )
        pf_resp = await http.request(
            "PROPFIND", "/ny/", headers={**_XML_HEADERS, "Depth": "0"}, data=pf_body
        )
        assert pf_resp.status == 207
        pf_root = ET.fromstring(await pf_resp.read())
        tzid_el = pf_root.find(f".//{qname(CALDAV, CalDavProp.CALENDAR_TIMEZONE_ID)}")
        vtz_el = pf_root.find(f".//{qname(CALDAV, CalDavProp.CALENDAR_TIMEZONE)}")
        assert tzid_el is not None and tzid_el.text == "America/New_York"
        assert vtz_el is not None and vtz_el.text is not None
        assert "BEGIN:VTIMEZONE" in vtz_el.text
        assert "TZID:America/New_York" in vtz_el.text

        # PROPPATCH with unknown timezone-id rejects with CALDAV:valid-timezone.
        bad_patch = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:set><D:prop><C:calendar-timezone-id>X-No/SuchZone</C:calendar-timezone-id>"
            b"</D:prop></D:set></D:propertyupdate>"
        )
        bad_resp = await http.request(
            "PROPPATCH", "/ny/", headers=_XML_HEADERS, data=bad_patch
        )
        assert bad_resp.status == 207
        bad_root = ET.fromstring(await bad_resp.read())
        assert (
            bad_root.find(f".//{qname(CALDAV, CalDavError.VALID_TIMEZONE)}") is not None
        )

        # PROPPATCH removing calendar-timezone-id removes calendar-timezone as well.
        rm_patch = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:remove><D:prop><C:calendar-timezone-id/></D:prop></D:remove>"
            b"</D:propertyupdate>"
        )
        assert (
            await http.request("PROPPATCH", "/ny/", headers=_XML_HEADERS, data=rm_patch)
        ).status == 207
        pf_after = await http.request(
            "PROPFIND", "/ny/", headers={**_XML_HEADERS, "Depth": "0"}, data=pf_body
        )
        after_xml = await pf_after.text()
        assert "404 Not Found" in after_xml
    finally:
        await http.close()


async def test_calendar_query_timezone_id_and_report_timezones_header() -> None:
    """RFC 7809 §3.1.3 & §3.1.6: <C:timezone-id> resolves floating events; unknown TZID fails valid-timezone."""
    http, _ = await _make_server()
    try:
        assert (await http.request("MKCALENDAR", "/q/")).status == 201
        assert (
            await http.put("/q/float.ics", headers=_ICS_HEADERS, data=_FLOATING_EVENT)
        ).status == 201
        assert (
            await http.put("/q/mixed.ics", headers=_ICS_HEADERS, data=_EVENT_MIXED_VTZ)
        ).status == 201

        # Floating 10:00 in America/New_York (EDT, UTC-4) is 14:00Z..15:00Z.
        ny_query = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:prop><D:getetag/><C:calendar-data/></D:prop>"
            b'<C:filter><C:comp-filter name="VCALENDAR">'
            b'<C:comp-filter name="VEVENT">'
            b'<C:time-range start="20260715T140000Z" end="20260715T150000Z"/>'
            b"</C:comp-filter></C:comp-filter></C:filter>"
            b"<C:timezone-id>America/New_York</C:timezone-id>"
            b"</C:calendar-query>"
        )
        resp = await http.request(
            "REPORT",
            "/q/",
            headers={**_XML_HEADERS, "Depth": "1", CalDavHeader.CALDAV_TIMEZONES: "F"},
            data=ny_query,
        )
        assert resp.status == 207
        body = await resp.text()
        assert "floating-1@example.com" in body
        assert "mixed-vtz@example.com" in body
        assert "TZID:America/New_York" not in body
        assert "TZID:X-Custom/Office" in body

        # Same UTC window with Asia/Tokyo (UTC+9): floating 10:00 JST = 01:00Z..02:00Z (no match).
        tokyo_query = ny_query.replace(b"America/New_York", b"Asia/Tokyo")
        tokyo_resp = await http.request(
            "REPORT",
            "/q/",
            headers={**_XML_HEADERS, "Depth": "1"},
            data=tokyo_query,
        )
        assert tokyo_resp.status == 207
        assert "floating-1@example.com" not in await tokyo_resp.text()

        # Unknown <C:timezone-id> returns 403 <C:valid-timezone/>.
        bad_tz_query = ny_query.replace(b"America/New_York", b"Invalid/Zone")
        bad_resp = await http.request(
            "REPORT",
            "/q/",
            headers={**_XML_HEADERS, "Depth": "1"},
            data=bad_tz_query,
        )
        assert bad_resp.status == 403
        bad_root = ET.fromstring(await bad_resp.read())
        assert (
            bad_root.find(f".//{qname(CALDAV, CalDavError.VALID_TIMEZONE)}") is not None
        )

        # Both <C:timezone> and <C:timezone-id> returns 400.
        both_query = ny_query.replace(
            b"</C:calendar-query>",
            b"<C:timezone>BEGIN:VCALENDAR\nEND:VCALENDAR</C:timezone></C:calendar-query>",
        )
        both_resp = await http.request(
            "REPORT", "/q/", headers={**_XML_HEADERS, "Depth": "1"}, data=both_query
        )
        assert both_resp.status == 400
    finally:
        await http.close()


async def test_client_and_calendar_rfc7809_end_to_end() -> None:
    """RFC 7809 §4: CalDavClient and CalDavCalendar roundtrip time zones by reference."""
    tz_services = ("https://tz.example.com",)
    http, store = await _make_server(timezone_service_urls=tz_services)
    try:
        base = str(http.make_url("/"))
        async with CalDavClient(session=http.session) as client:
            assert await client.supports_timezones_by_reference(base) is True
            assert await client.discover_timezone_services(base) == list(tz_services)

            cal_url = f"{base}cal/"
            assert (
                await client.mkcalendar(cal_url, timezone_id="America/New_York") == 201
            )

            # Unknown timezone_id on calendar_query raises CalDavInvalidDataError.
            with pytest.raises(CalDavInvalidDataError):
                await client.calendar_query(cal_url, timezone_id="No/SuchZone")

            # CalDavCalendar detects calendar-no-timezone, strips standard VTIMEZONEs on PUT,
            # and fetches with CalDAV-Timezones: F.
            cache = MemorySyncCache()
            cal = CalDavCalendar(client, cal_url, store=cache)
            assert await cal.detect_timezones_by_reference() is True
            assert cal.timezones_by_reference is True

            ny = ZoneInfo("America/New_York")
            ev = Event(
                summary="NYC Standup",
                start=datetime(2026, 7, 15, 9, 0, tzinfo=ny),
                end=datetime(2026, 7, 15, 9, 30, tzinfo=ny),
            )
            created = await cal.add_event(ev)

            # Verify stored payload on server omitted VTIMEZONE!
            stored = await store.get_resources(cal.collection_path)
            assert len(stored) == 1
            assert "BEGIN:VTIMEZONE" not in stored[0].ics_data

            # Sync and list events roundtrip cleanly.
            sync_res = await cal.sync()
            assert sync_res.errors == ()
            listed = await cal.list_events(
                start=datetime(2026, 7, 15, 0, 0, tzinfo=UTC),
                end=datetime(2026, 7, 16, 0, 0, tzinfo=UTC),
            )
            assert len(listed) == 1
            assert listed[0].item.uid == created.item.uid

            # Explicit CalDAV-Timezones: T fetches full VTIMEZONE.
            full_ics, _ = await client.get_resource(
                created.href, include_timezones=True
            )
            assert "BEGIN:VTIMEZONE" in full_ics
    finally:
        await http.close()
