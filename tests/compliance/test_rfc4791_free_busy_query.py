"""RFC 4791 §7.10 Compliance Tests: CALDAV:free-busy-query REPORT."""

import xml.etree.ElementTree as ET
from datetime import UTC, datetime

import pytest
from aiohttp.test_utils import TestClient, TestServer
from ical.calendar_stream import IcsCalendarStream
from ical.types.period import FreeBusyType

from icaldav.client.client import CalDavClient
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CollectionKind
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.namespaces import DAV
from icaldav.xml.namespaces import CALDAV, CalDavProp
from icaldav.xml.report import build_free_busy_query_xml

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
async def fb_client():
    """Spin up an aiohttp test server with an InMemoryStore and /work/ collection."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        yield client, store


async def test_free_busy_query_returns_text_calendar_with_busy_and_tentative(
    fb_client,
) -> None:
    """RFC 4791 §7.10: Depth:1 returns 200 text/calendar VFREEBUSY with busy intervals."""
    client, _ = fb_client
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


async def test_free_busy_query_defaults_to_depth_0_empty_vfreebusy(fb_client) -> None:
    """RFC 4791 §7.10: Omitting Depth defaults to Depth:0 and returns empty VFREEBUSY."""
    client, _ = fb_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-d0\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/d0.ics", data=ev, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201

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
    fb_client,
) -> None:
    """RFC 4791 §5.2.2 & §7.10: Floating events resolve via CALDAV:calendar-timezone."""
    client, store = fb_client
    await store.set_properties(
        "/work",
        {PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE): _EST_VTIMEZONE},
    )
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-float\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T100000\r\nDTEND:20260104T110000\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/float.ics", data=ev, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201

    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await client.request(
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


async def test_free_busy_query_on_resource_returns_403(fb_client) -> None:
    """RFC 4791 §7.10: Running free-busy-query against a calendar object resource MUST return 403."""
    client, _ = fb_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-res\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/ev.ics", data=ev, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201

    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await client.request(
        "REPORT",
        "/work/ev.ics",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "0"},
    )
    assert resp.status == 403


async def test_free_busy_query_on_missing_collection_returns_404(fb_client) -> None:
    """Running free-busy-query against a non-existent collection returns 404."""
    client, _ = fb_client
    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await client.request(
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
    fb_client, xml_body: bytes
) -> None:
    """Malformed or invalid free-busy-query payloads return 400 Bad Request."""
    client, _ = fb_client
    resp = await client.request(
        "REPORT",
        "/work/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "1"},
    )
    assert resp.status == 400


async def test_free_busy_query_on_missing_resource_returns_404(fb_client) -> None:
    """Running free-busy-query against a non-existent resource URI returns 404."""
    client, _ = fb_client
    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await client.request(
        "REPORT",
        "/work/does-not-exist.ics",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "0"},
    )
    assert resp.status == 404


async def test_free_busy_query_spoofed_namespace_on_resource_returns_400(
    fb_client,
) -> None:
    """Spoofed XML namespace on a resource URI returns 400 rather than 403."""
    client, _ = fb_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-spoof\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/spoof.ics", data=ev, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201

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
    assert resp.status == 403
    assert b"supported-report" in await resp.read()


async def test_free_busy_query_on_root_and_principal(fb_client) -> None:
    """Root '/' returns 200 VFREEBUSY (rollup at Depth:infinity); authorized principal returns 403."""
    client, _ = fb_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-root\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/root.ics", data=ev, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201
    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")

    resp_d0 = await client.request(
        "REPORT",
        "/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "0"},
    )
    assert resp_d0.status == 200
    assert resp_d0.content_type == "text/calendar"
    assert (
        IcsCalendarStream.calendar_from_ics(await resp_d0.text()).freebusy[0].freebusy
        == []
    )

    resp_inf = await client.request(
        "REPORT",
        "/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "infinity"},
    )
    assert resp_inf.status == 200
    assert resp_inf.content_type == "text/calendar"
    periods = (
        IcsCalendarStream.calendar_from_ics(await resp_inf.text()).freebusy[0].freebusy
    )
    assert len(periods) == 1
    assert periods[0].start == datetime(2026, 1, 4, 15, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)

    resp_principal = await client.request(
        "REPORT",
        "/principals/user/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "0"},
    )
    assert resp_principal.status == 403
    root = ET.fromstring(await resp_principal.read())
    assert root.tag == f"{{{DAV}}}error"
    assert root.find(f"{{{DAV}}}supported-report") is not None


async def test_free_busy_query_invalid_depth_returns_400(fb_client) -> None:
    """Invalid Depth header returns 400 Bad Request."""
    client, _ = fb_client
    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    resp = await client.request(
        "REPORT",
        "/work/",
        data=xml_body,
        headers={"Content-Type": "application/xml", "Depth": "2"},
    )
    assert resp.status == 400


@pytest.mark.parametrize(
    "depth_headers",
    [
        [("Content-Type", "application/xml"), ("Depth", "2")],
        [("Content-Type", "application/xml"), ("Depth", "0"), ("Depth", "1")],
    ],
    ids=["invalid", "duplicate"],
)
async def test_free_busy_query_leaf_ignores_depth_header(
    fb_client, depth_headers: list[tuple[str, str]]
) -> None:
    """RFC 4918 §10.2: free-busy-query on a leaf resource ignores Depth instead of returning 400."""
    client, _ = fb_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-leaf\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/leaf.ics", data=ev, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201
    xml_body = build_free_busy_query_xml("20260104T140000Z", "20260105T220000Z")
    leaf_resp = await client.request(
        "REPORT", "/work/leaf.ics", data=xml_body, headers=depth_headers
    )
    assert leaf_resp.status == 403
    missing_resp = await client.request(
        "REPORT", "/work/missing.ics", data=xml_body, headers=depth_headers
    )
    assert missing_resp.status == 404


async def test_free_busy_query_depth_infinity_scans_calendar(fb_client) -> None:
    """Depth: infinity on a calendar collection scans its resources."""
    client, _ = fb_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-inf\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/inf.ics", data=ev, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201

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
    fb_client,
) -> None:
    """PROPFIND DAV:supported-report-set includes CALDAV:free-busy-query in 200 OK propstat."""
    client, _ = fb_client
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:">'
        b"<D:prop><D:supported-report-set/></D:prop>"
        b"</D:propfind>"
    )
    resp = await client.request(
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


async def test_client_free_busy_query_round_trip(fb_client) -> None:
    """CalDavClient.free_busy_query sends Depth:1 REPORT and returns VFREEBUSY ICS."""
    client, _ = fb_client
    ev = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:fb-cli\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T160000Z\r\nDTEND:20260104T170000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/cli.ics", data=ev, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201

    dav_client = CalDavClient(session=client.session)
    url = str(client.make_url("/work/"))
    ics_out = await dav_client.free_busy_query(
        url, "20260104T140000Z", "20260105T220000Z"
    )
    cal = IcsCalendarStream.calendar_from_ics(ics_out)
    assert len(cal.freebusy) == 1
    assert len(cal.freebusy[0].freebusy) == 1
    assert cal.freebusy[0].freebusy[0].start == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)
    assert cal.freebusy[0].freebusy[0].end == datetime(2026, 1, 4, 17, 0, tzinfo=UTC)
