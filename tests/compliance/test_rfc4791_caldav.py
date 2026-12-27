"""Normative compliance test suite for RFC 4791 (CalDAV: Calendaring Extensions to WebDAV)."""

import xml.etree.ElementTree as ET

from icaldav.protocol import CALDAV, CalDavProp
from icaldav.webdav.protocol import DAV, XML_NS, qname
from icaldav.webdav.store.types import CollectionPath
from tests.compliance.conftest import ComplianceHarness

SAMPLE_EVENT_JULY = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Example Corp.//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:event-july-2026\r\n"
    "SUMMARY:July Planning Meeting\r\n"
    "DTSTART:20260715T100000Z\r\n"
    "DTEND:20260715T110000Z\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR"
)

SAMPLE_EVENT_AUGUST = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Example Corp.//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:event-august-2026\r\n"
    "SUMMARY:August Retrospective\r\n"
    "DTSTART:20260820T140000Z\r\n"
    "DTEND:20260820T150000Z\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR"
)

SAMPLE_TODO = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Example Corp.//EN\r\n"
    "BEGIN:VTODO\r\n"
    "UID:todo-task-1\r\n"
    "SUMMARY:File compliance report\r\n"
    "END:VTODO\r\n"
    "END:VCALENDAR"
)


async def test_rfc4791_options_calendar_access(harness: ComplianceHarness) -> None:
    """RFC 4791 §5.1: Must advertise 'calendar-access' in DAV OPTIONS header."""
    resp = await harness.test_client.options("/")
    assert resp.status == 200
    dav_header = resp.headers.get("DAV", "")
    assert "calendar-access" in dav_header
    assert "1" in dav_header


async def test_rfc4791_mkcalendar_lifecycle(harness: ComplianceHarness) -> None:
    """RFC 4791 §5.3.1: MKCALENDAR creates calendar collection; duplicate returns 403."""
    # 1. MKCALENDAR creates new collection
    resp = await harness.test_client.request("MKCALENDAR", "/team-calendar")
    assert resp.status == 201

    # 2. MKCALENDAR on existing collection returns 403 Forbidden (DAV:resource-must-be-null)
    dup_resp = await harness.test_client.request("MKCALENDAR", "/team-calendar")
    assert dup_resp.status == 403

    # 3. PROPFIND verifies collection and calendar resource types
    items = await harness.client.propfind(f"{harness.base_url}team-calendar/", depth=0)
    assert len(items) == 1
    assert items[0].is_collection is True
    assert items[0].is_calendar is True


async def test_rfc4791_calendar_properties(harness: ComplianceHarness) -> None:
    """RFC 4791 §5.2.3 - §5.2.5: Advertise supported components, data format, and max size."""
    await harness.test_client.request("MKCALENDAR", "/props-test")
    items = await harness.client.propfind(
        f"{harness.base_url}props-test/",
        depth=0,
        props=[
            "supported-calendar-component-set",
            "supported-calendar-data",
            "max-resource-size",
        ],
    )
    assert len(items) == 1


async def test_rfc4791_calendar_query_component_filtering(
    harness: ComplianceHarness,
) -> None:
    """RFC 4791 §7.8: calendar-query REPORT filters resources by component type."""
    cal_url = f"{harness.base_url}query-cal"
    await harness.test_client.request("MKCALENDAR", "/query-cal")

    # Put VEVENT and VTODO
    await harness.client.put_resource(f"{cal_url}/event.ics", SAMPLE_EVENT_JULY)
    await harness.client.put_resource(f"{cal_url}/todo.ics", SAMPLE_TODO)

    # 1. Query for VEVENT only
    events = await harness.client.calendar_query(cal_url, component="VEVENT")
    assert len(events) == 1
    assert events[0].href == "/query-cal/event.ics"
    assert "July Planning" in (events[0].ics_data or "")

    # 2. Query for VTODO only
    todos = await harness.client.calendar_query(cal_url, component="VTODO")
    assert len(todos) == 1
    assert todos[0].href == "/query-cal/todo.ics"
    assert "File compliance" in (todos[0].ics_data or "")

    # 3. Query for non-existent component (VJOURNAL) returns empty list
    journals = await harness.client.calendar_query(cal_url, component="VJOURNAL")
    assert len(journals) == 0


async def test_rfc4791_calendar_query_time_range(
    harness: ComplianceHarness,
) -> None:
    """RFC 4791 §7.8: calendar-query REPORT filters resources by time range."""
    cal_url = f"{harness.base_url}timerange-cal"
    await harness.test_client.request("MKCALENDAR", "/timerange-cal")

    await harness.client.put_resource(f"{cal_url}/july.ics", SAMPLE_EVENT_JULY)
    await harness.client.put_resource(f"{cal_url}/august.ics", SAMPLE_EVENT_AUGUST)

    # Query for July 2026 only
    july_events = await harness.client.calendar_query(
        cal_url,
        component="VEVENT",
        time_start="20260701T000000Z",
        time_end="20260801T000000Z",
    )
    assert len(july_events) == 1
    assert july_events[0].href == "/timerange-cal/july.ics"

    # Query for August 2026 only
    august_events = await harness.client.calendar_query(
        cal_url,
        component="VEVENT",
        time_start="20260801T000000Z",
        time_end="20260901T000000Z",
    )
    assert len(august_events) == 1
    assert august_events[0].href == "/timerange-cal/august.ics"


async def test_rfc4791_calendar_multiget(harness: ComplianceHarness) -> None:
    """RFC 4791 §7.9: calendar-multiget REPORT retrieves multiple specific resources."""
    cal_url = f"{harness.base_url}multiget-cal"
    await harness.test_client.request("MKCALENDAR", "/multiget-cal")

    await harness.client.put_resource(f"{cal_url}/july.ics", SAMPLE_EVENT_JULY)
    await harness.client.put_resource(f"{cal_url}/august.ics", SAMPLE_EVENT_AUGUST)

    # Batch multiget with 1 valid and 1 missing resource
    results = await harness.client.calendar_multiget(
        cal_url,
        hrefs=["/multiget-cal/july.ics", "/multiget-cal/nonexistent.ics"],
    )
    assert len(results) == 1
    assert results[0].href == "/multiget-cal/july.ics"
    assert results[0].etag != ""
    assert results[0].ics_data is not None


_US_EASTERN_VTIMEZONE = (
    "BEGIN:VCALENDAR\r\n"
    "PRODID:-//Example Corp.//CalDAV Client//EN\r\n"
    "VERSION:2.0\r\n"
    "BEGIN:VTIMEZONE\r\n"
    "TZID:US-Eastern\r\n"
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


async def test_rfc4791_calendar_description_and_xml_lang(
    harness: ComplianceHarness,
) -> None:
    """RFC 4791 §5.2.1: calendar-description via MKCALENDAR/PROPPATCH preserves xml:lang and is omitted from allprop."""
    mk_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>"
        b'<C:calendar-description xml:lang="fr-CA">Calendrier de Mathilde</C:calendar-description>'
        b"</D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    mk_resp = await harness.test_client.request(
        "MKCALENDAR",
        "/desc-cal",
        data=mk_body,
        headers={"Content-Type": "application/xml"},
    )
    assert mk_resp.status == 201
    assert mk_resp.headers.get("Cache-Control") == "no-cache"

    # Explicit PROPFIND returns description with xml:lang="fr-CA"
    pf_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><C:calendar-description/></D:prop>"
        b"</D:propfind>"
    )
    pf_resp = await harness.test_client.request(
        "PROPFIND",
        "/desc-cal",
        data=pf_body,
        headers={"Depth": "0", "Content-Type": "application/xml"},
    )
    assert pf_resp.status == 207
    root = ET.fromstring(await pf_resp.read())
    desc = root.find(f".//{qname(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)}")
    assert desc is not None
    assert desc.text == "Calendrier de Mathilde"
    assert desc.get(qname(XML_NS, "lang")) == "fr-CA"

    # PROPFIND allprop SHOULD NOT include calendar-description (RFC 4791 §5.2.1)
    allprop_resp = await harness.test_client.request(
        "PROPFIND",
        "/desc-cal",
        data=b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>',
        headers={"Depth": "0", "Content-Type": "application/xml"},
    )
    assert allprop_resp.status == 207
    allprop_root = ET.fromstring(await allprop_resp.read())
    assert (
        allprop_root.find(f".//{qname(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)}")
        is None
    )


async def test_rfc4791_calendar_timezone_validation_and_query_resolution(
    harness: ComplianceHarness,
) -> None:
    """RFC 4791 §5.2.2: calendar-timezone validates VTIMEZONE and resolves floating times in calendar-query."""
    # Invalid calendar-timezone in MKCALENDAR fails atomically without creating collection
    bad_mk = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>"
        b"<C:calendar-timezone>NOT-ICALENDAR</C:calendar-timezone>"
        b"</D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    bad_mk_resp = await harness.test_client.request(
        "MKCALENDAR",
        "/tz-cal",
        data=bad_mk,
        headers={"Content-Type": "application/xml"},
    )
    assert bad_mk_resp.status == 207
    assert bad_mk_resp.headers.get("Cache-Control") == "no-cache"
    bad_root = ET.fromstring(await bad_mk_resp.read())
    assert (
        bad_root.find(
            f".//{qname(DAV, 'error')}/{qname(CALDAV, 'valid-calendar-data')}"
        )
        is not None
    )

    # Create collection cleanly, then set valid VTIMEZONE via PROPPATCH
    assert (await harness.test_client.request("MKCALENDAR", "/tz-cal")).status == 201
    patch_ok = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{_US_EASTERN_VTIMEZONE}</C:calendar-timezone>"
        "</D:prop></D:set>"
        "</D:propertyupdate>"
    ).encode()
    pp_resp = await harness.test_client.request(
        "PROPPATCH",
        "/tz-cal",
        data=patch_ok,
        headers={"Content-Type": "application/xml"},
    )
    assert pp_resp.status == 207
    assert "200 OK" in await pp_resp.text()

    # Explicit PROPFIND returns calendar-timezone; allprop excludes it (RFC 4791 §5.2.2)
    pf_tz = await harness.test_client.request(
        "PROPFIND",
        "/tz-cal",
        data=b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:calendar-timezone/></D:prop></D:propfind>',
        headers={"Depth": "0", "Content-Type": "application/xml"},
    )
    assert pf_tz.status == 207
    tz_elem = ET.fromstring(await pf_tz.read()).find(
        f".//{qname(CALDAV, CalDavProp.CALENDAR_TIMEZONE)}"
    )
    assert tz_elem is not None and tz_elem.text and "TZID:US-Eastern" in tz_elem.text

    pf_all = await harness.test_client.request(
        "PROPFIND",
        "/tz-cal",
        data=b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>',
        headers={"Depth": "0", "Content-Type": "application/xml"},
    )
    assert pf_all.status == 207
    assert (
        ET.fromstring(await pf_all.read()).find(
            f".//{qname(CALDAV, CalDavProp.CALENDAR_TIMEZONE)}"
        )
        is None
    )

    # Child XML inside calendar-description is rejected (RFC 4791 §5.2.1 PCDATA-only)
    bad_desc = (
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:calendar-description><C:child/></C:calendar-description></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    pp_bad_desc = await harness.test_client.request(
        "PROPPATCH",
        "/tz-cal",
        data=bad_desc,
        headers={"Content-Type": "application/xml"},
    )
    assert pp_bad_desc.status == 207
    assert "403 Forbidden" in await pp_bad_desc.text()

    # Invalid VTIMEZONE (contains VEVENT) via PROPPATCH fails atomically with 403 + 424
    patch_bad = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>"
        b"<C:calendar-description>ShouldRollback</C:calendar-description>"
        b"<C:calendar-timezone>BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:x\r\nEND:VEVENT\r\nEND:VCALENDAR</C:calendar-timezone>"
        b"</D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    pp_bad = await harness.test_client.request(
        "PROPPATCH",
        "/tz-cal",
        data=patch_bad,
        headers={"Content-Type": "application/xml"},
    )
    assert pp_bad.status == 207
    pp_bad_root = ET.fromstring(await pp_bad.read())
    assert (
        pp_bad_root.find(
            f".//{qname(DAV, 'error')}/{qname(CALDAV, 'valid-calendar-data')}"
        )
        is not None
    )
    assert "424 Failed Dependency" in ET.tostring(pp_bad_root, encoding="unicode")

    # PUT a floating VEVENT (10:00 local in July = 14:00 UTC in US-Eastern EDT)
    floating_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:float-1\r\n"
        "DTSTART:20260715T100000\r\nDTEND:20260715T110000\r\n"
        "SUMMARY:Floating Morning\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    cal_url = f"{harness.base_url}tz-cal"
    await harness.client.put_resource(f"{cal_url}/float.ics", floating_ics)

    # Matches [14:00Z, 15:00Z) and does NOT match [10:00Z, 11:00Z)
    utc_14 = await harness.client.calendar_query(
        cal_url,
        component="VEVENT",
        time_start="20260715T140000Z",
        time_end="20260715T150000Z",
    )
    utc_10 = await harness.client.calendar_query(
        cal_url,
        component="VEVENT",
        time_start="20260715T100000Z",
        time_end="20260715T110000Z",
    )
    assert [r.href for r in utc_14] == ["/tz-cal/float.ics"]
    assert utc_10 == []

    # Setting collection-only CALDAV:calendar-timezone on a member resource is rejected (403)
    pp_member = await harness.test_client.request(
        "PROPPATCH",
        "/tz-cal/float.ics",
        data=b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><C:calendar-timezone>BAD</C:calendar-timezone></D:prop></D:set></D:propertyupdate>',
        headers={"Content-Type": "application/xml"},
    )
    assert pp_member.status == 207
    assert "403 Forbidden" in await pp_member.text()


async def test_rfc4791_mkcalendar_supported_component_set(
    harness: ComplianceHarness,
) -> None:
    """RFC 4791 §5.2.3 & §5.3.2.1: MKCALENDAR initializes, persists, advertises, and enforces component sets."""
    # Invalid component set fails atomically (207 with 409 + 424) without creating collection
    bad_mk = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>"
        b"<D:displayname>ShouldNotExist</D:displayname>"
        b'<C:supported-calendar-component-set><C:comp name="VTIMEZONE"/></C:supported-calendar-component-set>'
        b"</D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    bad_resp = await harness.test_client.request(
        "MKCALENDAR",
        "/events-only",
        data=bad_mk,
        headers={"Content-Type": "application/xml"},
    )
    assert bad_resp.status == 207
    assert bad_resp.headers.get("Cache-Control") == "no-cache"
    bad_root = ET.fromstring(await bad_resp.read())
    bad_propstats = {
        prop_elem[0].tag: (
            ps.findtext(qname(DAV, "status")),
            ps.find(qname(DAV, "error")),
        )
        for ps in bad_root.findall(f".//{qname(DAV, 'propstat')}")
        if (prop_elem := ps.find(qname(DAV, "prop"))) is not None
    }
    assert bad_propstats[
        qname(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET)
    ] == ("HTTP/1.1 409 Conflict", None)
    assert bad_propstats[qname(DAV, "displayname")] == (
        "HTTP/1.1 424 Failed Dependency",
        None,
    )
    assert (
        await harness.store.collection_exists(CollectionPath.parse("/events-only"))
        is False
    )

    # Valid MKCALENDAR normalizes lowercase/duplicate components, strips xml:lang, and persists sibling props
    mk_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xml:lang="en">'
        b"<D:set><D:prop>"
        b"<D:displayname>Events Only</D:displayname>"
        b"<C:supported-calendar-component-set>"
        b'<C:comp name="vevent"/><C:comp name="VEVENT"/>'
        b"</C:supported-calendar-component-set>"
        b"</D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    mk_resp = await harness.test_client.request(
        "MKCALENDAR",
        "/events-only",
        data=mk_body,
        headers={"Content-Type": "application/xml"},
    )
    assert mk_resp.status == 201
    assert mk_resp.headers.get("Cache-Control") == "no-cache"

    # Explicit PROPFIND advertises displayname and normalized VEVENT without xml:lang
    pf_body = (
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:displayname/><C:supported-calendar-component-set/></D:prop>"
        b"</D:propfind>"
    )
    pf_resp = await harness.test_client.request(
        "PROPFIND",
        "/events-only/",
        data=pf_body,
        headers={"Depth": "0", "Content-Type": "application/xml"},
    )
    assert pf_resp.status == 207
    pf_root = ET.fromstring(await pf_resp.read())
    assert pf_root.findtext(f".//{qname(DAV, 'displayname')}") == "Events Only"
    sccs = pf_root.find(
        f".//{qname(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET)}"
    )
    assert sccs is not None
    assert qname(XML_NS, "lang") not in sccs.attrib
    assert [c.get("name") for c in sccs.findall(qname(CALDAV, "comp"))] == ["VEVENT"]

    # PROPPATCH cannot modify the protected component set
    pp_resp = await harness.test_client.request(
        "PROPPATCH",
        "/events-only/",
        data=(
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:set><D:prop><C:supported-calendar-component-set>"
            b'<C:comp name="VTODO"/></C:supported-calendar-component-set></D:prop></D:set>'
            b"</D:propertyupdate>"
        ),
        headers={"Content-Type": "application/xml"},
    )
    assert pp_resp.status == 207
    pp_root = ET.fromstring(await pp_resp.read())
    assert "403 Forbidden" in (pp_root.findtext(f".//{qname(DAV, 'status')}") or "")
    assert (
        pp_root.find(
            f".//{qname(DAV, 'error')}/{qname(DAV, 'cannot-modify-protected-property')}"
        )
        is not None
    )

    # PUT accepts VEVENT (including with embedded VTIMEZONE), rejects VTODO on create and overwrite
    event_with_tz = _US_EASTERN_VTIMEZONE.replace(
        "END:VCALENDAR\r\n",
        "BEGIN:VEVENT\r\nUID:ev-tz-1\r\nDTSTART;TZID=US-Eastern:20260715T100000\r\n"
        "DTEND;TZID=US-Eastern:20260715T110000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
    )
    assert (
        await harness.test_client.put(
            "/events-only/ev.ics",
            data=event_with_tz,
            headers={"Content-Type": "text/calendar"},
        )
    ).status == 201
    for target in ("/events-only/todo.ics", "/events-only/ev.ics"):
        rej = await harness.test_client.put(
            target,
            data=SAMPLE_TODO,
            headers={"Content-Type": "text/calendar"},
        )
        assert rej.status == 403
        err_root = ET.fromstring(await rej.read())
        assert err_root.tag == qname(DAV, "error")
        assert err_root.find(qname(CALDAV, "supported-calendar-component")) is not None

    # COPY and MOVE reject disallowed component type with 403 <C:supported-calendar-component/>
    assert (await harness.test_client.request("MKCALENDAR", "/mixed")).status == 201
    assert (
        await harness.test_client.put(
            "/mixed/todo.ics",
            data=SAMPLE_TODO,
            headers={"Content-Type": "text/calendar"},
        )
    ).status == 201
    for method in ("COPY", "MOVE"):
        xfer = await harness.test_client.request(
            method,
            "/mixed/todo.ics",
            headers={"Destination": f"{harness.base_url}events-only/todo.ics"},
        )
        assert xfer.status == 403
        err_root = ET.fromstring(await xfer.read())
        assert err_root.tag == qname(DAV, "error")
        assert err_root.find(qname(CALDAV, "supported-calendar-component")) is not None
    assert (await harness.test_client.get("/mixed/todo.ics")).status == 200
    assert (await harness.test_client.get("/events-only/todo.ics")).status == 404

    # VFREEBUSY-only calendar accepts VFREEBUSY and rejects VEVENT
    fb_mk = (
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:supported-calendar-component-set>"
        b'<C:comp name="VFREEBUSY"/></C:supported-calendar-component-set></D:prop></D:set>'
        b"</C:mkcalendar>"
    )
    assert (
        await harness.test_client.request("MKCALENDAR", "/fb-only", data=fb_mk)
    ).status == 201
    vfreebusy = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VFREEBUSY\r\nUID:fb-1\r\nDTSTART:20260715T100000Z\r\n"
        "DTEND:20260715T110000Z\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await harness.test_client.put(
            "/fb-only/fb.ics",
            data=vfreebusy,
            headers={"Content-Type": "text/calendar"},
        )
    ).status == 201
    fb_rej = await harness.test_client.put(
        "/fb-only/ev.ics",
        data=SAMPLE_EVENT_JULY,
        headers={"Content-Type": "text/calendar"},
    )
    assert fb_rej.status == 403
    fb_err = ET.fromstring(await fb_rej.read())
    assert fb_err.tag == qname(DAV, "error")
    assert fb_err.find(qname(CALDAV, "supported-calendar-component")) is not None
    # Default calendar advertises VEVENT/VTODO/VJOURNAL and rejects VFREEBUSY
    default_fb_rej = await harness.test_client.put(
        "/mixed/fb.ics",
        data=vfreebusy,
        headers={"Content-Type": "text/calendar"},
    )
    assert default_fb_rej.status == 403
    default_fb_err = ET.fromstring(await default_fb_rej.read())
    assert default_fb_err.tag == qname(DAV, "error")
    assert (
        default_fb_err.find(qname(CALDAV, "supported-calendar-component")) is not None
    )
