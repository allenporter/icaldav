"""Live Multi-Status format, grouped propstat, and unique `<DAV:href>` compliance (`I-MULTISTATUS-001`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

import pytest

from ..caldav_bridge import CalDavWireBridge
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import ICS_HEADERS, XML_HEADERS

_DAV_NS = "DAV:"
_SAMPLE_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:ms-1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\nSUMMARY:MultiStatus\r\n"
    b"END:VEVENT\r\nEND:VCALENDAR\r\n"
)
_PROPFIND_RT = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
)
_PROPPATCH_MIXED = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:ms">'
    b"<D:set><D:prop><X:note>ok</X:note><D:getetag>nope</D:getetag></D:prop></D:set>"
    b"</D:propertyupdate>"
)
_CALENDAR_QUERY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
    b"</C:calendar-query>"
)
_EXCLUSIVE_LOCK = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>'
    b"<D:locktype><D:write/></D:locktype></D:lockinfo>"
)


def _extract_multistatus_shape(raw_xml: bytes) -> tuple[str, list[dict[str, Any]]]:
    root = ET.fromstring(raw_xml)
    entries: list[dict[str, Any]] = []
    for resp in root.findall(f"{{{_DAV_NS}}}response"):
        hrefs = [el.text or "" for el in resp.findall(f"{{{_DAV_NS}}}href")]
        statuses = [el.text or "" for el in resp.findall(f"{{{_DAV_NS}}}status")]
        propstats = [
            {
                "prop_count": len(ps.findall(f"{{{_DAV_NS}}}prop")),
                "statuses": [
                    el.text or "" for el in ps.findall(f"{{{_DAV_NS}}}status")
                ],
            }
            for ps in resp.findall(f"{{{_DAV_NS}}}propstat")
        ]
        entries.append({"hrefs": hrefs, "statuses": statuses, "propstats": propstats})
    return root.tag, entries


@pytest.mark.spec_invariant("I-MULTISTATUS-001")
async def test_i_multistatus_001_unique_hrefs_and_formats(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-MULTISTATUS-001: 207 responses enforce valid §13 root/formats, grouped propstats, unique hrefs."""
    assert (await bridge.request("MKCOL", "/ord/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/ord/sub/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/ord/sub/ev.ics", headers=ICS_HEADERS, body=_SAMPLE_ICS
        )
    ).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=_SAMPLE_ICS
        )
    ).status == 201

    pf_root = await bridge.request(
        "PROPFIND", "/", headers={**XML_HEADERS, "Depth": "1"}, body=_PROPFIND_RT
    )
    pf_cal = await bridge.request(
        "PROPFIND", "/cal/", headers={**XML_HEADERS, "Depth": "1"}, body=_PROPFIND_RT
    )
    pp_cal = await bridge.request(
        "PROPPATCH", "/cal/", headers=XML_HEADERS, body=_PROPPATCH_MIXED
    )
    cq = await bridge.request(
        "REPORT", "/cal/", headers={**XML_HEADERS, "Depth": "1"}, body=_CALENDAR_QUERY
    )
    mg_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b"<D:href>/cal/ev.ics</D:href>"
        b"<D:href>/cal/%65v.ics</D:href>"
        b"<D:href>/cal/missing.ics</D:href>"
        b"<D:href>/cal/missing.ics</D:href>"
        b"</C:calendar-multiget>"
    )
    mg = await bridge.request(
        "REPORT", "/cal/", headers={**XML_HEADERS, "Depth": "0"}, body=mg_body
    )
    # Seed a descendant lock inside /ord/ to exercise the status-format 207 conflict body.
    assert (
        await bridge.request(
            "LOCK",
            "/ord/sub/ev.ics",
            headers={**XML_HEADERS, "Depth": "0"},
            body=_EXCLUSIVE_LOCK,
        )
    ).status == 200
    lock_conflict = await bridge.request(
        "LOCK",
        "/ord/",
        headers={**XML_HEADERS, "Depth": "infinity"},
        body=_EXCLUSIVE_LOCK,
    )

    for resp, expected_hrefs in (
        (pf_root, ["/", "/cal/", "/ord/", "/principals/"]),
        (pf_cal, ["/cal/", "/cal/ev.ics"]),
        (pp_cal, ["/cal/"]),
        (cq, ["/cal/ev.ics"]),
        (mg, ["/cal/ev.ics", "/cal/missing.ics"]),
        (lock_conflict, ["/ord/sub/ev.ics", "/ord/"]),
    ):
        root_tag, entries = _extract_multistatus_shape(resp.body)
        assert (
            evaluate_raw(
                "multistatus_unique_hrefs",
                policy=spec_policy,
                operation={
                    "kind": "multistatus_shape",
                    "expected_hrefs": expected_hrefs,
                },
                response={
                    "status": resp.status,
                    "content_type": resp.header("Content-Type"),
                    "root_tag": root_tag,
                    "entries": entries,
                },
            )
            == []
        )
