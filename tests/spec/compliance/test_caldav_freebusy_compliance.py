"""Live wire compliance suite for `I-FREEBUSY-001` and `I-FREEBUSY-002` (RFC 4791 §7.10, §9.9, §9.11, §5.2.2)."""

from __future__ import annotations

from typing import Any

import pytest

from ..caldav_bridge import CalDavWireBridge
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import ICS_HEADERS, XML_HEADERS, extract_dav_error_tag, user_headers

_Q_START = "20260601T000000Z"
_Q_END = "20260602T000000Z"

_NYC_VTIMEZONE = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Spec//TZ//EN\r\n"
    "BEGIN:VTIMEZONE\r\n"
    "TZID:America/New_York\r\n"
    "BEGIN:DAYLIGHT\r\n"
    "TZOFFSETFROM:-0500\r\n"
    "TZOFFSETTO:-0400\r\n"
    "TZNAME:EDT\r\n"
    "DTSTART:19700308T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"
    "END:DAYLIGHT\r\n"
    "BEGIN:STANDARD\r\n"
    "TZOFFSETFROM:-0400\r\n"
    "TZOFFSETTO:-0500\r\n"
    "TZNAME:EST\r\n"
    "DTSTART:19701101T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"
    "END:STANDARD\r\n"
    "END:VTIMEZONE\r\n"
    "END:VCALENDAR\r\n"
)


def _fb_query_xml(start: str | None = _Q_START, end: str | None = _Q_END) -> bytes:
    attrs: list[str] = []
    if start is not None:
        attrs.append(f'start="{start}"')
    if end is not None:
        attrs.append(f'end="{end}"')
    attr_str = (" " + " ".join(attrs)) if attrs else ""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<C:time-range{attr_str}/>"
        "</C:free-busy-query>"
    ).encode()


async def _put_ics(
    bridge: CalDavWireBridge,
    path: str,
    body: bytes,
    headers: dict[str, str] | None = None,
) -> None:
    hdrs = {**ICS_HEADERS, **(headers or {})}
    resp = await bridge.request("PUT", path, headers=hdrs, body=body)
    assert resp.status in (201, 204), f"PUT {path} failed: {resp.status} {resp.body!r}"


async def _run_fb(
    bridge: CalDavWireBridge,
    path: str,
    *,
    depth: str | None = "1",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> Any:
    hdrs = {**XML_HEADERS, **(headers or {})}
    if depth is not None:
        hdrs["Depth"] = depth
    return await bridge.request(
        "REPORT",
        path,
        headers=hdrs,
        body=_fb_query_xml() if body is None else body,
    )


def _eval_rollup(
    resp: Any,
    expected_busy: list[dict[str, str]],
    *,
    policy: PolicyConfig,
    query_start: str = _Q_START,
    query_end: str = _Q_END,
) -> list[str]:
    return evaluate_raw(
        "free_busy_query_rollup_and_bounds",
        policy=policy,
        operation={
            "kind": "rollup",
            "query_start": query_start,
            "query_end": query_end,
            "expected_busy": expected_busy,
        },
        response={
            "status": resp.status,
            "content_type": resp.header("Content-Type"),
            "body": resp.body.decode("utf-8", errors="replace"),
        },
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
async def test_i_freebusy_001_empty_collection_and_depth_default_zero(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: empty calendar and omitted/Depth:0 return empty VFREEBUSY."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (
        _eval_rollup(await _run_fb(bridge, "/cal/", depth="1"), [], policy=spec_policy)
        == []
    )

    ev = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:fb-depth-1\r\nDTSTAMP:20260601T000000Z\r\n"
        b"DTSTART:20260601T090000Z\r\nDTEND:20260601T100000Z\r\nSUMMARY:Meet\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    await _put_ics(bridge, "/cal/ev.ics", ev)

    # RFC 4791 §7.10: omitted Depth assumes Depth: 0 (collection itself has no VEVENTs).
    assert (
        _eval_rollup(await _run_fb(bridge, "/cal/", depth=None), [], policy=spec_policy)
        == []
    )
    assert (
        _eval_rollup(await _run_fb(bridge, "/cal/", depth="0"), [], policy=spec_policy)
        == []
    )
    expected = [
        {"fbtype": "BUSY", "start": "20260601T090000Z", "end": "20260601T100000Z"}
    ]
    assert (
        _eval_rollup(
            await _run_fb(bridge, "/cal/", depth="1"), expected, policy=spec_policy
        )
        == []
    )
    assert (
        _eval_rollup(
            await _run_fb(bridge, "/cal/", depth="infinity"),
            expected,
            policy=spec_policy,
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
async def test_i_freebusy_001_transp_status_coalescing_clamping_and_non_event_exclusion(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: TRANSP/STATUS mapping, coalescing, clamping, VFREEBUSY, VTODO/VJOURNAL."""
    mk_all_comps = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:supported-calendar-component-set>"
        b'<C:comp name="VEVENT"/><C:comp name="VTODO"/>'
        b'<C:comp name="VJOURNAL"/><C:comp name="VFREEBUSY"/>'
        b"</C:supported-calendar-component-set></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    assert (
        await bridge.request(
            "MKCALENDAR", "/cal/", headers=XML_HEADERS, body=mk_all_comps
        )
    ).status == 201
    resources: list[tuple[str, bytes]] = [
        # Overlaps query start -> clamped to 00:00Z..02:00Z (BUSY)
        (
            "/cal/clamp.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
            b"UID:fb-clamp\r\nDTSTAMP:20260601T000000Z\r\n"
            b"DTSTART:20260531T230000Z\r\nDTEND:20260601T020000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        # Overlapping + adjacent OPAQUE/CONFIRMED -> coalesced 09:00Z..11:30Z (BUSY)
        (
            "/cal/busy1.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
            b"UID:fb-b1\r\nDTSTAMP:20260601T000000Z\r\nTRANSP:OPAQUE\r\nSTATUS:CONFIRMED\r\n"
            b"DTSTART:20260601T090000Z\r\nDTEND:20260601T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        (
            "/cal/busy2.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
            b"UID:fb-b2\r\nDTSTAMP:20260601T000000Z\r\n"
            b"DTSTART:20260601T093000Z\r\nDTEND:20260601T103000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        (
            "/cal/busy3.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
            b"UID:fb-b3\r\nDTSTAMP:20260601T000000Z\r\n"
            b"DTSTART:20260601T103000Z\r\nDTEND:20260601T113000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        # TENTATIVE overlaps BUSY -> distinct FBTYPE preserved
        (
            "/cal/tentative.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
            b"UID:fb-tent\r\nDTSTAMP:20260601T000000Z\r\nSTATUS:TENTATIVE\r\n"
            b"DTSTART:20260601T100000Z\r\nDTEND:20260601T120000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        # TRANSPARENT and CANCELLED -> excluded (FREE)
        (
            "/cal/transparent.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
            b"UID:fb-transp\r\nDTSTAMP:20260601T000000Z\r\nTRANSP:TRANSPARENT\r\n"
            b"DTSTART:20260601T130000Z\r\nDTEND:20260601T140000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        (
            "/cal/cancelled.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
            b"UID:fb-cancel\r\nDTSTAMP:20260601T000000Z\r\nSTATUS:CANCELLED\r\n"
            b"DTSTART:20260601T140000Z\r\nDTEND:20260601T150000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        # VFREEBUSY pass-through: BUSY-UNAVAILABLE kept, FBTYPE=FREE excluded
        (
            "/cal/vfb.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VFREEBUSY\r\n"
            b"UID:fb-vfb\r\nDTSTAMP:20260601T000000Z\r\n"
            b"FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20260601T160000Z/20260601T170000Z\r\n"
            b"FREEBUSY;FBTYPE=FREE:20260601T170000Z/20260601T180000Z\r\n"
            b"END:VFREEBUSY\r\nEND:VCALENDAR\r\n",
        ),
        # DURATION (no DTEND) -> 12:30Z..13:00Z (BUSY)
        (
            "/cal/dur.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
            b"UID:fb-dur\r\nDTSTAMP:20260601T000000Z\r\n"
            b"DTSTART:20260601T123000Z\r\nDURATION:PT30M\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        # VTODO & VJOURNAL ignored by free-busy-query
        (
            "/cal/todo.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VTODO\r\n"
            b"UID:fb-todo\r\nDTSTAMP:20260601T000000Z\r\n"
            b"DTSTART:20260601T180000Z\r\nDUE:20260601T190000Z\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
        ),
        (
            "/cal/journal.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VJOURNAL\r\n"
            b"UID:fb-journal\r\nDTSTAMP:20260601T000000Z\r\n"
            b"DTSTART:20260601T190000Z\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n",
        ),
    ]
    for path, payload in resources:
        await _put_ics(bridge, path, payload)

    assert (
        _eval_rollup(
            await _run_fb(bridge, "/cal/", depth="1"),
            [
                {
                    "fbtype": "BUSY",
                    "start": "20260601T000000Z",
                    "end": "20260601T020000Z",
                },
                {
                    "fbtype": "BUSY",
                    "start": "20260601T090000Z",
                    "end": "20260601T113000Z",
                },
                {
                    "fbtype": "BUSY",
                    "start": "20260601T123000Z",
                    "end": "20260601T130000Z",
                },
                {
                    "fbtype": "BUSY-TENTATIVE",
                    "start": "20260601T100000Z",
                    "end": "20260601T120000Z",
                },
                {
                    "fbtype": "BUSY-UNAVAILABLE",
                    "start": "20260601T160000Z",
                    "end": "20260601T170000Z",
                },
            ],
            policy=spec_policy,
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
async def test_i_freebusy_001_recurrence_rdate_exdate_and_override(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: RRULE + RDATE expansion, EXDATE omission, and RECURRENCE-ID override."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    # Daily 09:00-10:00Z June 1..3 + RDATE June 2 14:00Z; June 2 09:00Z excluded; June 3 moved to 11:00-12:00Z TENTATIVE.
    recurring = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:fb-recur-1\r\nDTSTAMP:20260601T000000Z\r\n"
        b"DTSTART:20260601T090000Z\r\nDTEND:20260601T100000Z\r\n"
        b"RRULE:FREQ=DAILY;COUNT=3\r\nRDATE:20260602T140000Z\r\nEXDATE:20260602T090000Z\r\nEND:VEVENT\r\n"
        b"BEGIN:VEVENT\r\nUID:fb-recur-1\r\nDTSTAMP:20260601T000000Z\r\n"
        b"RECURRENCE-ID:20260603T090000Z\r\nSTATUS:TENTATIVE\r\n"
        b"DTSTART:20260603T110000Z\r\nDTEND:20260603T120000Z\r\nEND:VEVENT\r\n"
        b"END:VCALENDAR\r\n"
    )
    await _put_ics(bridge, "/cal/recur.ics", recurring)
    q_start, q_end = "20260601T000000Z", "20260604T000000Z"
    resp = await _run_fb(bridge, "/cal/", depth="1", body=_fb_query_xml(q_start, q_end))
    assert (
        _eval_rollup(
            resp,
            [
                {
                    "fbtype": "BUSY",
                    "start": "20260601T090000Z",
                    "end": "20260601T100000Z",
                },
                {
                    "fbtype": "BUSY",
                    "start": "20260602T140000Z",
                    "end": "20260602T150000Z",
                },
                {
                    "fbtype": "BUSY-TENTATIVE",
                    "start": "20260603T110000Z",
                    "end": "20260603T120000Z",
                },
            ],
            query_start=q_start,
            query_end=q_end,
            policy=spec_policy,
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
async def test_i_freebusy_001_floating_date_embedded_vtimezone_and_dst(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: floating DATE-TIME, VALUE=DATE, and embedded VTIMEZONE resolve across DST."""
    mkcal_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{_NYC_VTIMEZONE}</C:calendar-timezone>"
        "</D:prop></D:set></C:mkcalendar>"
    ).encode()
    assert (
        await bridge.request("MKCALENDAR", "/tz/", headers=XML_HEADERS, body=mkcal_body)
    ).status == 201

    # 2026-03-08 is US spring-forward DST day (America/New_York: 01:00 EST=-0500, 03:00 EDT=-0400).
    floating = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
        b"UID:fb-float-dst\r\nDTSTAMP:20260301T000000Z\r\n"
        b"DTSTART:20260308T090000\r\nDTEND:20260308T100000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    all_day = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
        b"UID:fb-date-dst\r\nDTSTAMP:20260301T000000Z\r\n"
        b"DTSTART;VALUE=DATE:20260309\r\nDTEND;VALUE=DATE:20260310\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    # Embedded VTIMEZONE before spring-forward (00:30 EST = 05:30Z..06:30Z).
    embedded_tz = _NYC_VTIMEZONE.replace(
        "END:VCALENDAR\r\n",
        "BEGIN:VEVENT\r\nUID:fb-tzid-dst\r\nDTSTAMP:20260301T000000Z\r\n"
        "DTSTART;TZID=America/New_York:20260308T003000\r\n"
        "DTEND;TZID=America/New_York:20260308T013000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
    ).encode()
    await _put_ics(bridge, "/tz/float.ics", floating)
    await _put_ics(bridge, "/tz/allday.ics", all_day)
    await _put_ics(bridge, "/tz/tzid.ics", embedded_tz)

    q_start, q_end = "20260308T000000Z", "20260310T120000Z"
    resp = await _run_fb(bridge, "/tz/", depth="1", body=_fb_query_xml(q_start, q_end))
    assert (
        _eval_rollup(
            resp,
            [
                {
                    "fbtype": "BUSY",
                    "start": "20260308T053000Z",
                    "end": "20260308T063000Z",
                },
                {
                    "fbtype": "BUSY",
                    "start": "20260308T130000Z",
                    "end": "20260308T140000Z",
                },
                {
                    "fbtype": "BUSY",
                    "start": "20260309T040000Z",
                    "end": "20260310T040000Z",
                },
            ],
            query_start=q_start,
            query_end=q_end,
            policy=spec_policy,
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-002")
async def test_i_freebusy_002_resource_403_principal_and_unmapped_404(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-002: authorized leaf .ics returns 403; principal is rejected; unmapped URLs return 404."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ev = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
        b"UID:fb-res-403\r\nDTSTAMP:20260601T000000Z\r\n"
        b"DTSTART:20260601T090000Z\r\nDTEND:20260601T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    await _put_ics(bridge, "/cal/ev.ics", ev)

    leaf_resp = await _run_fb(bridge, "/cal/ev.ics", depth="0")
    assert (
        evaluate_raw(
            "free_busy_query_targets_and_errors",
            policy=spec_policy,
            operation={"kind": "resource_forbidden"},
            response={"status": leaf_resp.status},
        )
        == []
    )

    principal_resp = await _run_fb(bridge, "/principals/user/", depth="0")
    assert principal_resp.status in (403, 405)

    missing_leaf = await _run_fb(bridge, "/cal/missing.ics", depth="0")
    assert missing_leaf.status == 404
    missing_col = await _run_fb(bridge, "/no-such-cal/", depth="1")
    assert missing_col.status == 404


@pytest.mark.spec_invariant("I-FREEBUSY-002")
@pytest.mark.parametrize(
    ("body", "depth"),
    [
        pytest.param(
            b'<?xml version="1.0"?><C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"/>',
            "1",
            id="missing-time-range",
        ),
        pytest.param(
            b'<?xml version="1.0"?><C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<C:time-range start="20260601T000000Z" end="20260602T000000Z"/>'
            b'<C:time-range start="20260602T000000Z" end="20260603T000000Z"/>'
            b"</C:free-busy-query>",
            "1",
            id="duplicate-time-range",
        ),
        pytest.param(
            _fb_query_xml("20260602T000000Z", "20260601T000000Z"),
            "1",
            id="end-before-start",
        ),
        pytest.param(
            _fb_query_xml("20260601T000000Z", "20260601T000000Z"),
            "1",
            id="end-equals-start",
        ),
        pytest.param(
            _fb_query_xml("20260601T000000", "20260602T000000Z"),
            "1",
            id="non-utc-start",
        ),
        pytest.param(
            _fb_query_xml(None, None),
            "1",
            id="empty-time-range-attrs",
        ),
        pytest.param(
            _fb_query_xml(),
            "2",
            id="invalid-depth",
        ),
    ],
)
async def test_i_freebusy_001_invalid_requests_rejected_400(
    bridge: CalDavWireBridge,
    body: bytes,
    depth: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-002: malformed free-busy-query bodies and invalid Depth return 400."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await _run_fb(bridge, "/cal/", depth=depth, body=body)
    assert (
        evaluate_raw(
            "free_busy_query_targets_and_errors",
            policy=spec_policy,
            operation={"kind": "invalid_request"},
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
@pytest.mark.parametrize(
    ("start", "end"),
    [
        pytest.param("20260601T000000Z", None, id="start-only"),
        pytest.param(None, "20260602T000000Z", id="end-only"),
    ],
)
async def test_i_freebusy_001_open_ended_time_range(
    bridge: CalDavWireBridge,
    start: str | None,
    end: str | None,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: open-ended time-range obeys FreeBusyOpenTimeRangeMode policy."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await _run_fb(bridge, "/cal/", depth="1", body=_fb_query_xml(start, end))
    assert (
        evaluate_raw(
            "free_busy_query_rollup_and_bounds",
            policy=spec_policy,
            operation={"kind": "open_time_range"},
            response={
                "status": resp.status,
                "error_tag": extract_dav_error_tag(resp.body),
                "content_type": resp.header("Content-Type"),
                "body": resp.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
async def test_i_freebusy_001_excessive_range_returns_507(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: span exceeding server limit returns 507 + DAV:number-of-matches-within-limits."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await _run_fb(
        bridge,
        "/cal/",
        depth="1",
        body=_fb_query_xml("20200101T000000Z", "20350101T000000Z"),
    )
    assert (
        evaluate_raw(
            "free_busy_query_rollup_and_bounds",
            policy=spec_policy,
            operation={"kind": "limit_exceeded"},
            response={
                "status": resp.status,
                "error_tag": extract_dav_error_tag(resp.body),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001", "I-FREEBUSY-002")
async def test_i_freebusy_001_acl_roles_and_member_filtering(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: owner, granted non-owner with per-member deny, ungranted non-owner, and anonymous."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201

    ev1 = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
        b"UID:fb-acl-1\r\nDTSTAMP:20260601T000000Z\r\n"
        b"DTSTART:20260601T090000Z\r\nDTEND:20260601T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ev2 = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
        b"UID:fb-acl-2\r\nDTSTAMP:20260601T000000Z\r\n"
        b"DTSTART:20260601T110000Z\r\nDTEND:20260601T120000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    await _put_ics(multi_user_bridge, "/cal/ev1.ics", ev1, headers=alice)
    await _put_ics(multi_user_bridge, "/cal/ev2.ics", ev2, headers=alice)

    # Unauthenticated anonymous and ungranted bob both get 404 opacity (non-xfailed security guard).
    for caller in ({}, bob):
        denied = await _run_fb(multi_user_bridge, "/cal/", depth="1", headers=caller)
        assert (
            evaluate_raw(
                "free_busy_query_targets_and_errors",
                policy=spec_policy,
                operation={"kind": "denied_opacity"},
                response={"status": denied.status},
            )
            == []
        )

    # Grant bob CALDAV:read-free-busy on /cal/ and /cal/ev1.ics, but deny it on /cal/ev2.ics.
    alice_ace = (
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    )
    grant_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        + alice_ace
        + b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    deny_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        + alice_ace
        + b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:deny><D:privilege><C:read-free-busy/></D:privilege></D:deny></D:ace>"
        b"</D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL", "/cal/", headers={**XML_HEADERS, **alice}, body=grant_xml
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL", "/cal/ev1.ics", headers={**XML_HEADERS, **alice}, body=grant_xml
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL", "/cal/ev2.ics", headers={**XML_HEADERS, **alice}, body=deny_xml
        )
    ).status == 200

    # Bob sees ev1 only (ev2 is silently excluded); alice sees both.
    assert (
        _eval_rollup(
            await _run_fb(multi_user_bridge, "/cal/", depth="1", headers=bob),
            [
                {
                    "fbtype": "BUSY",
                    "start": "20260601T090000Z",
                    "end": "20260601T100000Z",
                }
            ],
            policy=spec_policy,
        )
        == []
    )
    assert (
        _eval_rollup(
            await _run_fb(multi_user_bridge, "/cal/", depth="1", headers=alice),
            [
                {
                    "fbtype": "BUSY",
                    "start": "20260601T090000Z",
                    "end": "20260601T100000Z",
                },
                {
                    "fbtype": "BUSY",
                    "start": "20260601T110000Z",
                    "end": "20260601T120000Z",
                },
            ],
            policy=spec_policy,
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
async def test_i_freebusy_001_ordinary_mkcol_collection_returns_empty_vfreebusy(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: RFC 4791 §7.10 allows free-busy-query on regular collections."""
    assert (await bridge.request("MKCOL", "/folder/")).status == 201
    assert (
        _eval_rollup(
            await _run_fb(bridge, "/folder/", depth="1"), [], policy=spec_policy
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
async def test_i_freebusy_001_root_collection_returns_empty_vfreebusy_at_depth_0(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: RFC 4791 §7.10 allows free-busy-query on root regular collection '/'."""
    assert (
        _eval_rollup(await _run_fb(bridge, "/", depth="0"), [], policy=spec_policy)
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001", "I-FREEBUSY-002")
async def test_i_freebusy_001_root_depth_infinity_rollup_and_acl_opacity(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: root Depth:1 is empty; Depth:infinity rolls up authorized calendars with per-collection TZ."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCOL", "/folder/", headers=alice)
    ).status == 201
    mkcal_tz = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{_NYC_VTIMEZONE}</C:calendar-timezone>"
        "</D:prop></D:set></C:mkcalendar>"
    ).encode()
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/nyc/", headers={**XML_HEADERS, **alice}, body=mkcal_tz
        )
    ).status == 201
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/utc/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/private/", headers=alice)
    ).status == 201

    # 2026-06-01 is EDT (-0400): floating 09:00-10:00 in /nyc/ -> 13:00Z-14:00Z,
    # coalesced with 13:30Z-15:00Z in /utc/ -> 13:00Z-15:00Z.
    nyc_ev = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
        b"UID:fb-root-nyc\r\nDTSTAMP:20260601T000000Z\r\n"
        b"DTSTART:20260601T090000\r\nDTEND:20260601T100000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    utc_ev = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
        b"UID:fb-root-utc\r\nDTSTAMP:20260601T000000Z\r\n"
        b"DTSTART:20260601T133000Z\r\nDTEND:20260601T150000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    priv_ev = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
        b"UID:fb-root-priv\r\nDTSTAMP:20260601T000000Z\r\n"
        b"DTSTART:20260601T160000Z\r\nDTEND:20260601T170000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    await _put_ics(multi_user_bridge, "/nyc/ev.ics", nyc_ev, headers=alice)
    await _put_ics(multi_user_bridge, "/utc/ev.ics", utc_ev, headers=alice)
    await _put_ics(multi_user_bridge, "/private/ev.ics", priv_ev, headers=alice)

    # Unauthorized bob receives identical 404 opacity on /, /principals/, and /principals/alice/.
    denied_bodies: list[bytes] = []
    for path in ("/", "/principals/", "/principals/alice/", "/principals/missing/"):
        denied = await _run_fb(multi_user_bridge, path, depth="infinity", headers=bob)
        assert (
            evaluate_raw(
                "free_busy_query_targets_and_errors",
                policy=spec_policy,
                operation={"kind": "denied_opacity"},
                response={"status": denied.status},
            )
            == []
        )
        denied_bodies.append(denied.body)
    assert denied_bodies[2] == denied_bodies[3]

    assert (
        _eval_rollup(
            await _run_fb(multi_user_bridge, "/", depth="1", headers=alice),
            [],
            policy=spec_policy,
        )
        == []
    )
    assert (
        _eval_rollup(
            await _run_fb(
                multi_user_bridge, "/principals/", depth="infinity", headers=alice
            ),
            [],
            policy=spec_policy,
        )
        == []
    )
    assert (
        _eval_rollup(
            await _run_fb(multi_user_bridge, "/", depth="infinity", headers=alice),
            [
                {
                    "fbtype": "BUSY",
                    "start": "20260601T130000Z",
                    "end": "20260601T150000Z",
                },
                {
                    "fbtype": "BUSY",
                    "start": "20260601T160000Z",
                    "end": "20260601T170000Z",
                },
            ],
            policy=spec_policy,
        )
        == []
    )

    grant_bob = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    for target in ("/", "/nyc/", "/nyc/ev.ics", "/utc/", "/utc/ev.ics"):
        assert (
            await multi_user_bridge.request(
                "ACL", target, headers={**XML_HEADERS, **alice}, body=grant_bob
            )
        ).status == 200

    assert (
        _eval_rollup(
            await _run_fb(multi_user_bridge, "/", depth="infinity", headers=bob),
            [
                {
                    "fbtype": "BUSY",
                    "start": "20260601T130000Z",
                    "end": "20260601T150000Z",
                }
            ],
            policy=spec_policy,
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-002")
async def test_i_freebusy_002_unauthorized_leaf_resource_returns_404_opacity(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-FREEBUSY-001: unauthorized free-busy-query on existing leaf .ics MUST return 404, not 403."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201
    ev = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\nBEGIN:VEVENT\r\n"
        b"UID:fb-leaf-opacity\r\nDTSTAMP:20260601T000000Z\r\n"
        b"DTSTART:20260601T090000Z\r\nDTEND:20260601T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    await _put_ics(multi_user_bridge, "/cal/secret.ics", ev, headers=alice)

    resp = await _run_fb(multi_user_bridge, "/cal/secret.ics", depth="0", headers=bob)
    assert (
        evaluate_raw(
            "free_busy_query_targets_and_errors",
            policy=spec_policy,
            operation={"kind": "denied_opacity"},
            response={"status": resp.status},
        )
        == []
    )
