"""RFC 4791 §7.10 Compliance Tests: CALDAV:free-busy-query REPORT."""

import xml.etree.ElementTree as ET
from datetime import UTC, datetime

import pytest
from ical.calendar_stream import IcsCalendarStream
from ical.types.period import FreeBusyType

from icaldav.store.types import CollectionPath, PropertyTag
from icaldav.xml.namespaces import CALDAV, DAV, CalDavProp
from icaldav.xml.report import build_free_busy_query_xml
from tests.compliance.conftest import ComplianceHarness

_EST_VTIMEZONE = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//EN\r\n"
    "BEGIN:VTIMEZONE\r\n"
    "TZID:America/New_York\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19701101T020000\r\n"
    "TZOFFSETFROM:-0400\r\n"
    "TZOFFSETTO:-0500\r\n"
    "TZNAME:EST\r\n"
    "END:STANDARD\r\n"
    "END:VTIMEZONE\r\n"
    "END:VCALENDAR\r\n"
)


@pytest.fixture
async def fb_harness(harness: ComplianceHarness) -> ComplianceHarness:
    """Provide the compliance harness with a pre-created /work collection."""
    await harness.store.create_collection(CollectionPath.parse("/work"))
    return harness


async def test_free_busy_query_returns_text_calendar_with_busy_and_tentative(
    fb_harness: ComplianceHarness,
) -> None:
    """RFC 4791 §7.10: Depth:1 returns 200 text/calendar VFREEBUSY with busy intervals."""
    client = fb_harness.test_client
    ev_busy = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-busy\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T190000Z\r\nDTEND:20260104T200000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ev_tent = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-tent\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "STATUS:TENTATIVE\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ev_transp = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-free\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T170000Z\r\nDTEND:20260104T180000Z\r\n"
        "TRANSP:TRANSPARENT\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    for name, body in (
        ("busy.ics", ev_busy),
        ("tent.ics", ev_tent),
        ("transp.ics", ev_transp),
    ):
        resp = await client.put(
            f"/work/{name}", data=body, headers={"Content-Type": "text/calendar"}
        )
        assert resp.status == 201

    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await client.request(
        "REPORT",
        "/work/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "1"},
    )
    assert resp.status == 200
    assert resp.content_type == "text/calendar"

    cal = IcsCalendarStream.calendar_from_ics(await resp.text())
    assert len(cal.freebusy) == 1
    periods = cal.freebusy[0].freebusy
    assert len(periods) == 2
    assert periods[0].free_busy_type == FreeBusyType.BUSY_TENTATIVE
    assert periods[0].start == datetime(2026, 1, 4, 15, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)
    assert periods[1].free_busy_type == FreeBusyType.BUSY
    assert periods[1].start == datetime(2026, 1, 4, 19, 0, tzinfo=UTC)
    assert periods[1].end == datetime(2026, 1, 4, 20, 0, tzinfo=UTC)


async def test_free_busy_query_defaults_to_depth_0_empty_vfreebusy(
    fb_harness: ComplianceHarness,
) -> None:
    """RFC 4791 §7.10: Omitting Depth defaults to Depth:0 and returns empty VFREEBUSY."""
    client = fb_harness.test_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-d0\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (await client.put("/work/d0.ics", data=ev)).status == 201

    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await client.request(
        "REPORT",
        "/work/",
        data=xml_body,
        headers={"Content-Type": "application/xml"},
    )
    assert resp.status == 200
    assert resp.content_type == "text/calendar"
    cal = IcsCalendarStream.calendar_from_ics(await resp.text())
    assert len(cal.freebusy) == 1
    assert cal.freebusy[0].freebusy == []


async def test_free_busy_query_uses_calendar_timezone_for_floating_events(
    fb_harness: ComplianceHarness,
) -> None:
    """RFC 4791 §5.2.2 & §7.10: Floating events resolve via CALDAV:calendar-timezone."""
    await fb_harness.store.set_properties(
        CollectionPath.parse("/work"),
        {PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE): _EST_VTIMEZONE},
    )
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-float\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T100000\r\nDTEND:20260104T110000\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (await fb_harness.test_client.put("/work/float.ics", data=ev)).status == 201

    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await fb_harness.test_client.request(
        "REPORT",
        "/work/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "1"},
    )
    assert resp.status == 200
    cal = IcsCalendarStream.calendar_from_ics(await resp.text())
    periods = cal.freebusy[0].freebusy
    assert len(periods) == 1
    assert periods[0].start == datetime(2026, 1, 4, 15, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)


async def test_free_busy_query_on_resource_returns_403(
    fb_harness: ComplianceHarness,
) -> None:
    """RFC 4791 §7.10: Running free-busy-query against a calendar object resource MUST return 403."""
    client = fb_harness.test_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-res\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (await client.put("/work/ev.ics", data=ev)).status == 201

    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await client.request(
        "REPORT",
        "/work/ev.ics",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "0"},
    )
    assert resp.status == 403


async def test_free_busy_query_on_missing_collection_returns_404(
    fb_harness: ComplianceHarness,
) -> None:
    """Running free-busy-query against a non-existent collection returns 404."""
    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await fb_harness.test_client.request(
        "REPORT",
        "/does-not-exist/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "1"},
    )
    assert resp.status == 404


@pytest.mark.parametrize(
    "xml_body",
    [
        b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"/>',
        (
            b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<C:time-range start="20260104T140000Z" end="20260105T220000Z"/>'
            b'<C:time-range start="20260104T140000Z" end="20260105T220000Z"/>'
            b"</C:free-busy-query>"
        ),
        (
            b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<C:time-range start="20260104T140000Z"/>'
            b"</C:free-busy-query>"
        ),
        (
            b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<C:time-range start="20260105T220000Z" end="20260104T140000Z"/>'
            b"</C:free-busy-query>"
        ),
    ],
)
async def test_free_busy_query_rejects_invalid_requests_with_400(
    fb_harness: ComplianceHarness, xml_body: bytes
) -> None:
    """Malformed or invalid free-busy-query payloads return 400 Bad Request."""
    resp = await fb_harness.test_client.request(
        "REPORT",
        "/work/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "1"},
    )
    assert resp.status == 400


async def test_free_busy_query_on_missing_resource_returns_404(
    fb_harness: ComplianceHarness,
) -> None:
    """Running free-busy-query against a non-existent resource URI returns 404."""
    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await fb_harness.test_client.request(
        "REPORT",
        "/work/does-not-exist.ics",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "0"},
    )
    assert resp.status == 404


async def test_free_busy_query_spoofed_namespace_on_resource_returns_400(
    fb_harness: ComplianceHarness,
) -> None:
    """Spoofed XML namespace on a resource URI returns 400 rather than 403."""
    client = fb_harness.test_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-spoof\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (await client.put("/work/spoof.ics", data=ev)).status == 201

    spoofed = (
        b'<X:free-busy-query xmlns:X="urn:evil">'
        b'<X:time-range start="20260104T140000Z" end="20260105T220000Z"/>'
        b"</X:free-busy-query>"
    )
    resp = await client.request(
        "REPORT",
        "/work/spoof.ics",
        data=spoofed,
        headers={"Content-Type": "application/xml", "Depth": "0"},
    )
    assert resp.status == 400


async def test_free_busy_query_on_root_returns_403_supported_report(
    fb_harness: ComplianceHarness,
) -> None:
    """Running free-busy-query on root '/' returns 403 <D:supported-report/>."""
    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await fb_harness.test_client.request(
        "REPORT",
        "/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "infinity"},
    )
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.tag == f"{{{DAV}}}error"
    assert root.find(f"{{{DAV}}}supported-report") is not None


async def test_free_busy_query_invalid_depth_returns_400(
    fb_harness: ComplianceHarness,
) -> None:
    """Invalid Depth header returns 400 Bad Request."""
    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await fb_harness.test_client.request(
        "REPORT",
        "/work/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "2"},
    )
    assert resp.status == 400


async def test_free_busy_query_depth_infinity_scans_calendar(
    fb_harness: ComplianceHarness,
) -> None:
    """Depth: infinity on a calendar collection scans its resources."""
    client = fb_harness.test_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-inf\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (await client.put("/work/inf.ics", data=ev)).status == 201

    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await client.request(
        "REPORT",
        "/work/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "infinity"},
    )
    assert resp.status == 200
    cal = IcsCalendarStream.calendar_from_ics(await resp.text())
    assert len(cal.freebusy[0].freebusy) == 1


async def test_propfind_supported_report_set_advertises_free_busy_query(
    fb_harness: ComplianceHarness,
) -> None:
    """PROPFIND DAV:supported-report-set includes CALDAV:free-busy-query in 200 OK propstat."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:">'
        b"<D:prop><D:supported-report-set/></D:prop>"
        b"</D:propfind>"
    )
    resp = await fb_harness.test_client.request(
        "PROPFIND",
        "/work/",
        data=body,
        headers={"Content-Type": "application/xml", "Depth": "0"},
    )
    assert resp.status == 207
    root = ET.fromstring(await resp.read())
    reports: set[str] = set()
    for propstat in root.findall(f".//{{{DAV}}}propstat"):
        status = propstat.find(f"{{{DAV}}}status")
        if status is not None and status.text and "200" in status.text:
            reports.update(
                rep.tag
                for rep in propstat.findall(
                    f".//{{{DAV}}}supported-report-set/{{{DAV}}}supported-report/{{{DAV}}}report/*"
                )
            )
    assert f"{{{CALDAV}}}free-busy-query" in reports


async def test_client_free_busy_query_round_trip(
    fb_harness: ComplianceHarness,
) -> None:
    """CalDavClient.free_busy_query sends Depth:1 REPORT and returns VFREEBUSY ICS."""
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-cli\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T160000Z\r\nDTEND:20260104T170000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (await fb_harness.test_client.put("/work/cli.ics", data=ev)).status == 201

    url = str(fb_harness.server.make_url("/work/"))
    ics_out = await fb_harness.client.free_busy_query(
        url, "20260104T140000Z", "20260105T220000Z"
    )
    cal = IcsCalendarStream.calendar_from_ics(ics_out)
    assert len(cal.freebusy) == 1
    assert len(cal.freebusy[0].freebusy) == 1
    assert cal.freebusy[0].freebusy[0].start == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)
    assert cal.freebusy[0].freebusy[0].end == datetime(2026, 1, 4, 17, 0, tzinfo=UTC)
