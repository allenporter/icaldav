"""Live RFC 7809 Time Zones by Reference compliance tests (`I-TZREF-001`..`I-TZREF-003`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from icaldav.protocol import (
    CALDAV,
    CalDavError,
    CalDavHeader,
    CalDavProp,
)
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.webdav.protocol import DAV, qname
from tests.spec.caldav_bridge import CalDavWireBridge
from tests.spec.invariant_registry import evaluate_raw
from tests.spec.oracle_policy import PolicyConfig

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
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:std-no-vtz@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART;TZID=America/New_York:20260715T100000\r\n"
    b"DTEND;TZID=America/New_York:20260715T110000\r\n"
    b"SUMMARY:Standard No VTZ\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

_EVENT_MIXED_VTZ = (
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    f"{_NY_VTIMEZONE}{_CUSTOM_VTIMEZONE}"
    "BEGIN:VEVENT\r\nUID:mixed-vtz@example.com\r\n"
    "DTSTAMP:20260715T000000Z\r\n"
    "DTSTART;TZID=America/New_York:20260715T100000\r\n"
    "DTEND;TZID=X-Custom/Office:20260715T180000\r\n"
    "SUMMARY:Mixed VTZ\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
).encode()

_FLOATING_EVENT = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:floating-1@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T100000\r\nDTEND:20260715T110000\r\n"
    b"SUMMARY:Floating 10am\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)


@pytest.mark.spec_invariant("I-TZREF-001")
async def test_i_tzref_001_discovery_and_collection_properties(
    spec_policy: PolicyConfig,
) -> None:
    """I-TZREF-001: OPTIONS capability, timezone-service-set, and calendar-timezone-id sync."""
    tz_services = ["https://tz.example.com"]
    app = create_app(
        MemoryStore(),
        default_user="user",
        timezone_service_urls=tz_services,
    )
    async with CalDavWireBridge(app=app) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201

        for path in ("/", "/work/"):
            opt = await bridge.request("OPTIONS", path)
            dav_tokens = [
                tok.strip()
                for name, val in opt.headers
                if name.lower() == "dav"
                for tok in val.split(",")
                if tok.strip()
            ]
            assert (
                evaluate_raw(
                    "tzref_discovery_and_properties",
                    policy=spec_policy,
                    operation={"kind": "options_calendar_no_timezone"},
                    response={"status": opt.status, "dav_tokens": dav_tokens},
                )
                == []
            )

        pf_tss = await bridge.request(
            "PROPFIND",
            "/",
            headers={**_XML_HEADERS, "Depth": "0"},
            body=(
                b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:prop><C:timezone-service-set/></D:prop></D:propfind>"
            ),
        )
        pf_all = await bridge.request(
            "PROPFIND",
            "/",
            headers={**_XML_HEADERS, "Depth": "0"},
            body=b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>',
        )
        tss_hrefs = [
            el.text or ""
            for el in ET.fromstring(pf_tss.body).findall(
                f".//{qname(CALDAV, CalDavProp.TIMEZONE_SERVICE_SET)}/{qname(DAV, 'href')}"
            )
        ]
        in_allprop = (
            ET.fromstring(pf_all.body).find(
                f".//{qname(CALDAV, CalDavProp.TIMEZONE_SERVICE_SET)}"
            )
            is not None
        )
        assert (
            evaluate_raw(
                "tzref_discovery_and_properties",
                policy=spec_policy,
                operation={
                    "kind": "timezone_service_set",
                    "expected_hrefs": tz_services,
                },
                response={
                    "status": pf_tss.status,
                    "hrefs": tss_hrefs,
                    "in_allprop": in_allprop,
                },
            )
            == []
        )

        assert (
            await bridge.request(
                "PROPPATCH",
                "/work/",
                headers=_XML_HEADERS,
                body=(
                    b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                    b"<D:set><D:prop><C:calendar-timezone-id>America/New_York</C:calendar-timezone-id>"
                    b"</D:prop></D:set></D:propertyupdate>"
                ),
            )
        ).status == 207
        pf_tz = await bridge.request(
            "PROPFIND",
            "/work/",
            headers={**_XML_HEADERS, "Depth": "0"},
            body=(
                b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:prop><C:calendar-timezone-id/><C:calendar-timezone/></D:prop></D:propfind>"
            ),
        )
        tz_root = ET.fromstring(pf_tz.body)
        tzid_el = tz_root.find(f".//{qname(CALDAV, CalDavProp.CALENDAR_TIMEZONE_ID)}")
        vtz_el = tz_root.find(f".//{qname(CALDAV, CalDavProp.CALENDAR_TIMEZONE)}")
        assert (
            evaluate_raw(
                "tzref_discovery_and_properties",
                policy=spec_policy,
                operation={
                    "kind": "calendar_timezone_id_sync",
                    "expected_tzid": "America/New_York",
                },
                response={
                    "status": pf_tz.status,
                    "tzid": tzid_el.text if tzid_el is not None else None,
                    "has_vtimezone": (
                        vtz_el is not None
                        and vtz_el.text is not None
                        and "BEGIN:VTIMEZONE" in vtz_el.text
                    ),
                },
            )
            == []
        )

        bad_patch = await bridge.request(
            "PROPPATCH",
            "/work/",
            headers=_XML_HEADERS,
            body=(
                b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:set><D:prop><C:calendar-timezone-id>No/SuchZone</C:calendar-timezone-id>"
                b"</D:prop></D:set></D:propertyupdate>"
            ),
        )
        has_err = (
            ET.fromstring(bad_patch.body).find(
                f".//{qname(CALDAV, CalDavError.VALID_TIMEZONE)}"
            )
            is not None
        )
        assert (
            evaluate_raw(
                "tzref_discovery_and_properties",
                policy=spec_policy,
                operation={"kind": "calendar_timezone_id_invalid"},
                response={
                    "status": bad_patch.status,
                    "has_valid_timezone_error": has_err,
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-TZREF-002")
async def test_i_tzref_002_request_and_response_timezones(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-TZREF-002: PUT omits standard VTIMEZONE; GET/REPORT honor CalDAV-Timezones T/F/invalid."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201

    put_resp = await bridge.request(
        "PUT", "/work/std.ics", headers=_ICS_HEADERS, body=_EVENT_STANDARD_NO_VTZ
    )
    assert (
        evaluate_raw(
            "tzref_request_and_response_timezones",
            policy=spec_policy,
            operation={"kind": "put_standard_without_vtimezone"},
            response={"status": put_resp.status},
        )
        == []
    )

    get_t = await bridge.request(
        "GET", "/work/std.ics", headers={CalDavHeader.CALDAV_TIMEZONES: "T"}
    )
    assert (
        evaluate_raw(
            "tzref_request_and_response_timezones",
            policy=spec_policy,
            operation={"kind": "response_timezones_true"},
            response={
                "status": get_t.status,
                "has_standard_vtimezone": b"TZID:America/New_York" in get_t.body,
            },
        )
        == []
    )

    assert (
        await bridge.request(
            "PUT", "/work/mixed.ics", headers=_ICS_HEADERS, body=_EVENT_MIXED_VTZ
        )
    ).status == 201
    get_f = await bridge.request(
        "GET", "/work/mixed.ics", headers={CalDavHeader.CALDAV_TIMEZONES: "F"}
    )
    assert (
        evaluate_raw(
            "tzref_request_and_response_timezones",
            policy=spec_policy,
            operation={
                "kind": "response_timezones_false",
                "expect_custom_vtimezone": True,
            },
            response={
                "status": get_f.status,
                "has_standard_vtimezone": b"TZID:America/New_York" in get_f.body,
                "has_custom_vtimezone": b"TZID:X-Custom/Office" in get_f.body,
            },
        )
        == []
    )

    bad_hdr = await bridge.request(
        "GET", "/work/std.ics", headers={CalDavHeader.CALDAV_TIMEZONES: "YES"}
    )
    assert (
        evaluate_raw(
            "tzref_request_and_response_timezones",
            policy=spec_policy,
            operation={"kind": "response_timezones_invalid"},
            response={"status": bad_hdr.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-TZREF-003")
async def test_i_tzref_003_calendar_query_timezone_id(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-TZREF-003: <C:timezone-id> resolves floating time-ranges; unknown TZID fails valid-timezone."""
    assert (await bridge.request("MKCALENDAR", "/q/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/q/float.ics", headers=_ICS_HEADERS, body=_FLOATING_EVENT
        )
    ).status == 201

    ny_query = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/><C:calendar-data/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        b'<C:time-range start="20260715T140000Z" end="20260715T150000Z"/>'
        b"</C:comp-filter></C:comp-filter></C:filter>"
        b"<C:timezone-id>America/New_York</C:timezone-id></C:calendar-query>"
    )
    ok_resp = await bridge.request(
        "REPORT", "/q/", headers={**_XML_HEADERS, "Depth": "1"}, body=ny_query
    )
    matched = (
        ["floating-1@example.com"] if b"floating-1@example.com" in ok_resp.body else []
    )
    assert (
        evaluate_raw(
            "tzref_calendar_query_timezone_id",
            policy=spec_policy,
            operation={
                "kind": "query_timezone_id_match",
                "expected_uids": ["floating-1@example.com"],
            },
            response={"status": ok_resp.status, "matched_uids": matched},
        )
        == []
    )

    bad_resp = await bridge.request(
        "REPORT",
        "/q/",
        headers={**_XML_HEADERS, "Depth": "1"},
        body=ny_query.replace(b"America/New_York", b"Invalid/Zone"),
    )
    has_err = (
        ET.fromstring(bad_resp.body).find(
            f".//{qname(CALDAV, CalDavError.VALID_TIMEZONE)}"
        )
        is not None
    )
    assert (
        evaluate_raw(
            "tzref_calendar_query_timezone_id",
            policy=spec_policy,
            operation={"kind": "query_timezone_id_invalid"},
            response={"status": bad_resp.status, "has_valid_timezone_error": has_err},
        )
        == []
    )

    conflict_resp = await bridge.request(
        "REPORT",
        "/q/",
        headers={**_XML_HEADERS, "Depth": "1"},
        body=ny_query.replace(
            b"</C:calendar-query>",
            b"<C:timezone>BEGIN:VCALENDAR\nEND:VCALENDAR</C:timezone></C:calendar-query>",
        ),
    )
    assert (
        evaluate_raw(
            "tzref_calendar_query_timezone_id",
            policy=spec_policy,
            operation={"kind": "query_timezone_and_id_conflict"},
            response={"status": conflict_resp.status},
        )
        == []
    )
