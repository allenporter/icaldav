"""Self-tests and negative canary tests for `CalDavWireBridge` and wire parsers.

Verifies that:
1. `parse_http_status_code` strictly requires an `HTTP/` prefix and 3-digit code.
2. `CalDavWireBridge` drives both `memory` and `sqlite` backends verbatim and
   preserves deliberate wire defects without fixups (duplicate headers, unquoted
   ETags, nested XML elements, duplicate props, multiple hrefs, `<DAV:error>`,
   empty vs missing elements, non-multistatus root, and malformed XML).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest
from aiohttp import web

from .caldav_bridge import (
    CalDavWireBridge,
    parse_http_status_code,
    parse_multistatus_verbatim,
)

SAMPLE_VEVENT = (
    b"BEGIN:VCALENDAR\r\n"
    b"VERSION:2.0\r\n"
    b"PRODID:-//SpecTest//EN\r\n"
    b"BEGIN:VEVENT\r\n"
    b"UID:bridge-test@example.com\r\n"
    b"DTSTART:20260715T100000Z\r\n"
    b"DTEND:20260715T110000Z\r\n"
    b"SUMMARY:Bridge Smoke\r\n"
    b"END:VEVENT\r\n"
    b"END:VCALENDAR\r\n"
)


@pytest.mark.parametrize(
    ("status_line", "expected"),
    [
        ("HTTP/1.1 200 OK", 200),
        ("HTTP/1.1 404 Not Found", 404),
        ("HTTP/2 207", 207),
        (None, None),
        ("", None),
        ("200 OK", None),
        ("BAD/1.1 200 OK", None),
        ("HTTP/1.1 20 OK", None),
        ("HTTP/1.1 2000 OK", None),
        ("HTTP/1.1 abc OK", None),
    ],
)
def test_parse_http_status_code_strict(
    status_line: str | None, expected: int | None
) -> None:
    """Status-line parser requires `HTTP/` prefix and a 3-digit ASCII status code."""
    assert parse_http_status_code(status_line) == expected


async def test_bridge_roundtrip_put_get_propfind(bridge: CalDavWireBridge) -> None:
    """Bridge executes PUT/GET/PROPFIND cleanly across both store backends."""
    mk_resp = await bridge.request("MKCALENDAR", "/work/")
    assert mk_resp.status == 201

    put_resp = await bridge.request(
        "PUT",
        "/work/event.ics",
        headers={"Content-Type": "text/calendar; charset=utf-8"},
        body=SAMPLE_VEVENT,
    )
    assert put_resp.status == 201
    etag = put_resp.header("ETag")
    assert etag is not None

    get_resp = await bridge.request("GET", "/work/event.ics")
    assert get_resp.status == 200
    assert get_resp.body == SAMPLE_VEVENT
    assert get_resp.header("ETag") == etag

    pf_resp = await bridge.request("PROPFIND", "/work/", headers={"Depth": "1"})
    assert pf_resp.status == 207
    ms = parse_multistatus_verbatim(pf_resp.body)
    hrefs = [entry.href for entry in ms.entries]
    assert "/work/" in hrefs
    assert "/work/event.ics" in hrefs
    # Nested resourcetype children are preserved verbatim
    cal_entry = next(e for e in ms.entries if e.href == "/work/")
    rt_props = cal_entry.propstats[0].props_by_tag("{DAV:}resourcetype")
    assert len(rt_props) == 1
    assert "{DAV:}collection" in rt_props[0].child_tags
    assert "{urn:ietf:params:xml:ns:caldav}calendar" in rt_props[0].child_tags


async def test_bridge_canary_preserves_wire_defects_verbatim() -> None:
    """Negative canary: bridge preserves duplicate headers, unquoted ETags, and broken XML."""

    async def _buggy_put(_request: web.Request) -> web.Response:
        resp = web.Response(status=201)
        # Deliberate defects: duplicate conflicting ETag headers, unquoted value
        resp.headers.add("ETag", "unquoted-bad-etag")
        resp.headers.add("ETag", '"second-etag"')
        return resp

    async def _buggy_propfind(_request: web.Request) -> web.Response:
        # Deliberate defects: multiple hrefs, empty <D:status/> vs missing status,
        # duplicate getetag, nested resourcetype, and <D:error>
        xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:response>"
            b"<D:href>/work/a.ics</D:href>"
            b"<D:href>/work/b.ics</D:href>"
            b"<D:error><C:valid-calendar-data/></D:error>"
            b"<D:propstat>"
            b"<D:prop>"
            b"<D:getetag>unquoted-1</D:getetag>"
            b"<D:getetag>unquoted-2</D:getetag>"
            b"<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>"
            b"</D:prop>"
            b"</D:propstat>"
            b"<D:propstat>"
            b"<D:prop><D:displayname/></D:prop>"
            b"<D:status/>"
            b"</D:propstat>"
            b"</D:response>"
            b"</D:multistatus>"
        )
        return web.Response(status=207, body=xml, content_type="application/xml")

    async def _wrong_root(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=b'<D:error xmlns:D="DAV:"/>')

    async def _malformed_xml(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=b"<D:multistatus><broken")

    app = web.Application()
    app.router.add_route("PUT", "/work/bad.ics", _buggy_put)
    app.router.add_route("PROPFIND", "/work/", _buggy_propfind)
    app.router.add_route("REPORT", "/work/wrong-root", _wrong_root)
    app.router.add_route("REPORT", "/work/broken", _malformed_xml)

    async with CalDavWireBridge(app=app) as bridge:
        put_resp = await bridge.request("PUT", "/work/bad.ics", body=SAMPLE_VEVENT)
        # Duplicate headers preserved in exact wire order
        assert put_resp.headers_all("ETag") == ("unquoted-bad-etag", '"second-etag"')
        with pytest.raises(ValueError, match="Multiple 'ETag' headers"):
            put_resp.header("ETag")

        pf_resp = await bridge.request("PROPFIND", "/work/")
        ms = parse_multistatus_verbatim(pf_resp.body)
        assert len(ms.entries) == 1
        entry = ms.entries[0]
        assert entry.hrefs == ("/work/a.ics", "/work/b.ics")
        assert len(entry.errors) == 1
        assert "valid-calendar-data" in entry.errors[0]

        # First propstat: missing <D:status> -> None; duplicate unquoted getetag preserved
        ps0 = entry.propstats[0]
        assert ps0.status is None
        etags = ps0.props_by_tag("{DAV:}getetag")
        assert [p.text for p in etags] == ["unquoted-1", "unquoted-2"]
        rt = ps0.props_by_tag("{DAV:}resourcetype")[0]
        assert rt.child_tags == (
            "{DAV:}collection",
            "{urn:ietf:params:xml:ns:caldav}calendar",
        )

        # Second propstat: empty <D:status/> -> "" (distinct from absent None)
        ps1 = entry.propstats[1]
        assert ps1.status == ""

        # Wrong XML root raises ValueError
        wrong_resp = await bridge.request("REPORT", "/work/wrong-root")
        with pytest.raises(ValueError, match="Expected root element"):
            parse_multistatus_verbatim(wrong_resp.body)

        # Malformed XML raises ET.ParseError
        broken_resp = await bridge.request("REPORT", "/work/broken")
        with pytest.raises(ET.ParseError):
            parse_multistatus_verbatim(broken_resp.body)
