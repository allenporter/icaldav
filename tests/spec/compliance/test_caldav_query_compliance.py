"""Live wire compliance suite for core `calendar-multiget` and `calendar-query` filters/time-ranges (`I-QUERY-001`..`004`, `008`, `014`, `016`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from ..caldav_bridge import (
    CalDavWireBridge,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    CALDAV_DATA,
    DAV_GETETAG,
    ICS_HEADERS,
    NY_VTIMEZONE_XML,
    build_calendar_query_body,
    build_multiget_body,
    build_tz_query_body,
    extract_matched_hrefs,
    make_ics,
    multiget_ok_entry_dict,
    query_matched_response,
)


@pytest.mark.spec_invariant("I-QUERY-001")
async def test_i_query_001_multiget_ignores_depth_header_identically(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-001: Depth omitted/0/1/infinity return identical 207 results with exact values."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    ics_a = make_ics("u-a", "Alpha")
    ics_b = make_ics("u-b", "Beta")
    put_a = await bridge.request("PUT", "/work/a.ics", headers=ICS_HEADERS, body=ics_a)
    put_b = await bridge.request("PUT", "/work/b.ics", headers=ICS_HEADERS, body=ics_b)
    assert put_a.status == 201 and put_b.status == 201
    get_a = await bridge.request("GET", "/work/a.ics")
    get_b = await bridge.request("GET", "/work/b.ics")
    assert get_a.status == 200 and get_b.status == 200
    etag_a = get_a.header("ETag")
    etag_b = get_b.header("ETag")
    assert etag_a is not None and etag_b is not None

    # XML 1.0 §2.11 mandates parsers normalize CRLF -> LF in element text
    expected_values = {
        "/work/a.ics": {
            DAV_GETETAG: etag_a,
            CALDAV_DATA: get_a.body.decode("utf-8").replace("\r\n", "\n"),
        },
        "/work/b.ics": {
            DAV_GETETAG: etag_b,
            CALDAV_DATA: get_b.body.decode("utf-8").replace("\r\n", "\n"),
        },
    }
    body = build_multiget_body(
        ["/work/a.ics", "/work/b.ics"],
        props=["<D:getetag/>", "<C:calendar-data/>"],
    )

    baseline: list[dict[str, object]] | None = None
    for depth in (None, "0", "1", "infinity"):
        headers = {"Content-Type": "application/xml"}
        if depth is not None:
            headers["Depth"] = depth
        rep = await bridge.request("REPORT", "/work/", headers=headers, body=body)
        assert rep.status == 207
        ms = parse_multistatus_verbatim(rep.body)
        entries = [multiget_ok_entry_dict(e) for e in ms.entries]
        assert (
            evaluate_raw(
                "query_multiget_depth_and_prop_projection",
                policy=spec_policy,
                operation={
                    "requested_hrefs": ["/work/a.ics", "/work/b.ics"],
                    "requested_props": [DAV_GETETAG, CALDAV_DATA],
                    "expected_values": expected_values,
                },
                response={"status": rep.status, "entries": entries},
            )
            == []
        )
        if baseline is None:
            baseline = entries
        elif entries != baseline:
            raise AssertionError(
                f"Depth={depth!r} produced different multiget output than omitted Depth"
            )


@pytest.mark.spec_invariant("I-QUERY-001")
async def test_i_query_001_multiget_getetag_only_projection(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-001: requesting only <D:getetag/> returns strong ETag and no <C:calendar-data>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    put_a = await bridge.request(
        "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("u-a", "Alpha")
    )
    assert put_a.status == 201
    etag_a = put_a.header("ETag")
    assert etag_a is not None

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Content-Type": "application/xml"},
        body=build_multiget_body(["/work/a.ics"], props=["<D:getetag/>"]),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)
    entries = [multiget_ok_entry_dict(e) for e in ms.entries]
    assert (
        evaluate_raw(
            "query_multiget_depth_and_prop_projection",
            policy=spec_policy,
            operation={
                "requested_hrefs": ["/work/a.ics"],
                "requested_props": [DAV_GETETAG],
                "expected_values": {"/work/a.ics": {DAV_GETETAG: etag_a}},
            },
            response={"status": rep.status, "entries": entries},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-001")
async def test_i_query_001_multiget_exact_prop_projection_no_unsolicited_getetag(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-001: requesting only <C:calendar-data/> MUST NOT emit unsolicited <D:getetag>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    ics_a = make_ics("u-a", "Alpha")
    assert (
        await bridge.request("PUT", "/work/a.ics", headers=ICS_HEADERS, body=ics_a)
    ).status == 201
    get_a = await bridge.request("GET", "/work/a.ics")
    assert get_a.status == 200

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Content-Type": "application/xml"},
        body=build_multiget_body(["/work/a.ics"], props=["<C:calendar-data/>"]),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)
    entries = [multiget_ok_entry_dict(e) for e in ms.entries]
    assert (
        evaluate_raw(
            "query_multiget_depth_and_prop_projection",
            policy=spec_policy,
            operation={
                "requested_hrefs": ["/work/a.ics"],
                "requested_props": [CALDAV_DATA],
                "expected_values": {
                    "/work/a.ics": {
                        CALDAV_DATA: get_a.body.decode("utf-8").replace("\r\n", "\n")
                    }
                },
            },
            response={"status": rep.status, "entries": entries},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-001")
async def test_i_query_001_multiget_deduplicates_collection_hrefs(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-001 / RFC 4918 §14.24: collection multiget deduplicates repeated canonical hrefs."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/other/")).status == 201
    ics_a = make_ics("u-dedup-a", "Alpha")
    ics_b = make_ics("u-dedup-b", "Beta")
    ics_secret = make_ics("u-dedup-secret", "SecretOther")
    put_a = await bridge.request("PUT", "/work/a.ics", headers=ICS_HEADERS, body=ics_a)
    put_b = await bridge.request("PUT", "/work/b.ics", headers=ICS_HEADERS, body=ics_b)
    put_s = await bridge.request(
        "PUT", "/other/x.ics", headers=ICS_HEADERS, body=ics_secret
    )
    assert put_a.status == 201 and put_b.status == 201 and put_s.status == 201
    etag_a = put_a.header("ETag")
    etag_b = put_b.header("ETag")
    assert etag_a is not None and etag_b is not None

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Content-Type": "application/xml"},
        body=build_multiget_body(
            [
                "/work/a.ics",
                "/work/b.ics",
                "/work/a.ics",
                "/work/%61.ics",
                "/work/missing.ics",
                "/work/missing.ics",
                "/other/x.ics",
                "/other/x.ics",
            ],
            props=["<D:getetag/>", "<C:calendar-data/>"],
        ),
    )
    assert rep.status == 207
    assert b"SecretOther" not in rep.body
    ms = parse_multistatus_verbatim(rep.body)
    assert [e.href for e in ms.entries] == [
        "/work/a.ics",
        "/work/b.ics",
        "/work/missing.ics",
        "/other/x.ics",
    ]
    assert (
        evaluate_raw(
            "query_multiget_depth_and_prop_projection",
            policy=spec_policy,
            operation={
                "requested_hrefs": ["/work/a.ics", "/work/b.ics"],
                "requested_props": [DAV_GETETAG, CALDAV_DATA],
                "expected_values": {
                    "/work/a.ics": {
                        DAV_GETETAG: etag_a,
                        CALDAV_DATA: ics_a.decode("utf-8").replace("\r\n", "\n"),
                    },
                    "/work/b.ics": {
                        DAV_GETETAG: etag_b,
                        CALDAV_DATA: ics_b.decode("utf-8").replace("\r\n", "\n"),
                    },
                },
            },
            response={
                "status": rep.status,
                "entries": [multiget_ok_entry_dict(e) for e in ms.entries[:2]],
            },
        )
        == []
    )
    for err_entry in ms.entries[2:]:
        assert not err_entry.propstats
        assert len(err_entry.statuses) == 1
        assert parse_http_status_code(err_entry.statuses[0]) == 404

    allprop_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Content-Type": "application/xml"},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:allprop/><D:href>/work/a.ics</D:href><D:href>/work/a.ics</D:href>"
            b"<D:href>/work/missing.ics</D:href><D:href>/work/missing.ics</D:href>"
            b"</C:calendar-multiget>"
        ),
    )
    assert allprop_rep.status == 207
    assert [e.href for e in parse_multistatus_verbatim(allprop_rep.body).entries] == [
        "/work/a.ics",
        "/work/missing.ics",
    ]


@pytest.mark.spec_invariant("I-QUERY-002")
async def test_i_query_002_multiget_scoping_never_leaks_other_collections(
    bridge: CalDavWireBridge,
) -> None:
    """I-QUERY-002 (security guard): mixed multiget returns in-scope data and NEVER leaks other collections."""
    assert (await bridge.request("MKCALENDAR", "/cal-a/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal-b/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal-a-other/")).status == 201

    ics_valid = make_ics("u-valid", "InScopeValid")
    put_valid = await bridge.request(
        "PUT", "/cal-a/valid.ics", headers=ICS_HEADERS, body=ics_valid
    )
    put_b = await bridge.request(
        "PUT",
        "/cal-b/other.ics",
        headers=ICS_HEADERS,
        body=make_ics("u-secret-b", "SecretB"),
    )
    put_prefix = await bridge.request(
        "PUT",
        "/cal-a-other/prefix.ics",
        headers=ICS_HEADERS,
        body=make_ics("u-secret-prefix", "SecretPrefix"),
    )
    assert put_valid.status == 201 and put_b.status == 201 and put_prefix.status == 201

    get_b = await bridge.request("GET", "/cal-b/other.ics")
    get_prefix = await bridge.request("GET", "/cal-a-other/prefix.ics")
    assert get_b.status == 200 and get_prefix.status == 200

    rep = await bridge.request(
        "REPORT",
        "/cal-a/",
        headers={"Content-Type": "application/xml"},
        body=build_multiget_body(
            [
                "/cal-a/valid.ics",
                "/cal-a/missing.ics",
                "/cal-b/other.ics",
                "/cal-a-other/prefix.ics",
            ],
            props=["<D:getetag/>", "<C:calendar-data/>"],
        ),
    )
    assert rep.status == 207
    for secret in (
        b"SecretB",
        b"u-secret-b",
        b"SecretPrefix",
        b"u-secret-prefix",
        (get_b.header("ETag") or "").encode("utf-8"),
        (get_prefix.header("ETag") or "").encode("utf-8"),
    ):
        assert secret and secret not in rep.body

    ms = parse_multistatus_verbatim(rep.body)
    get_valid = await bridge.request("GET", "/cal-a/valid.ics")
    assert get_valid.status == 200
    valid_entries = [e for e in ms.entries if e.href == "/cal-a/valid.ics"]
    assert len(valid_entries) == 1
    assert multiget_ok_entry_dict(valid_entries[0])["ok_props"] == {
        DAV_GETETAG: get_valid.header("ETag"),
        CALDAV_DATA: get_valid.body.decode("utf-8").replace("\r\n", "\n"),
    }


@pytest.mark.spec_invariant("I-QUERY-002")
async def test_i_query_002_multiget_error_entries_use_direct_status(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-002: missing & out-of-scope entries in mixed multiget MUST use direct 404 DAV:status (no propstat)."""
    assert (await bridge.request("MKCALENDAR", "/cal-a/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal-b/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal-a/valid.ics",
            headers=ICS_HEADERS,
            body=make_ics("u-valid", "Valid"),
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal-b/other.ics",
            headers=ICS_HEADERS,
            body=make_ics("u-other", "Secret"),
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/cal-a/",
        headers={"Content-Type": "application/xml"},
        body=build_multiget_body(
            ["/cal-a/valid.ics", "/cal-a/missing.ics", "/cal-b/other.ics"],
            props=["<D:getetag/>", "<C:calendar-data/>"],
        ),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)
    entries = [
        {
            "href": e.href,
            "propstat_count": len(e.propstats),
            "direct_statuses": list(e.statuses),
        }
        for e in ms.entries
    ]
    assert (
        evaluate_raw(
            "query_multiget_scoping_and_error_format",
            policy=spec_policy,
            operation={
                "valid_hrefs": ["/cal-a/valid.ics"],
                "missing_hrefs": ["/cal-a/missing.ics"],
                "out_of_scope_hrefs": ["/cal-b/other.ics"],
            },
            response={"status": rep.status, "entries": entries},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-003")
@pytest.mark.parametrize(
    ("comp_name", "expected_href"),
    [
        ("VEVENT", "/work/ev.ics"),
        ("VTODO", "/work/todo.ics"),
        ("VJOURNAL", "/work/journal.ics"),
    ],
)
async def test_i_query_003_comp_filter_depth_1_matches_component_type(
    bridge: CalDavWireBridge,
    comp_name: str,
    expected_href: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-003 (passing control): Depth:1 comp-filter matches VEVENT/VTODO/VJOURNAL accurately."""
    vtodo_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VTODO\r\nUID:u-todo\r\nSUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
    )
    vjournal_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VJOURNAL\r\nUID:u-journal\r\nSUMMARY:Note\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n"
    )
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=make_ics("u-ev", "Ev")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/todo.ics", headers=ICS_HEADERS, body=vtodo_ics
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/journal.ics", headers=ICS_HEADERS, body=vjournal_ics
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(
            f'<C:comp-filter name="VCALENDAR"><C:comp-filter name="{comp_name}"/></C:comp-filter>'
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_depth_and_filters",
            policy=spec_policy,
            operation={"kind": "filter_match", "expected_hrefs": [expected_href]},
            response={
                "status": rep.status,
                "matched_hrefs": extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-003")
@pytest.mark.parametrize("depth", [None, "0"], ids=["omitted", "0"])
async def test_i_query_003_depth_zero_returns_empty_multistatus(
    bridge: CalDavWireBridge,
    depth: str | None,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-003: calendar-query on a calendar collection with Depth:0 or omitted Depth MUST return empty DAV:multistatus."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("u-a", "A")
        )
    ).status == 201

    headers = {"Content-Type": "application/xml"}
    if depth is not None:
        headers["Depth"] = depth
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers=headers,
        body=build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/></C:comp-filter>'
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_depth_and_filters",
            policy=spec_policy,
            operation={"kind": "depth_zero_collection"},
            response={
                "status": rep.status,
                "matched_hrefs": extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-003")
async def test_i_query_003_comp_filter_is_not_defined(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-003: <C:comp-filter name='VTODO'><C:is-not-defined/></C:comp-filter> excludes VTODOs."""
    vtodo_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VTODO\r\nUID:u-todo\r\nSUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
    )
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=make_ics("u-ev", "Ev")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/todo.ics", headers=ICS_HEADERS, body=vtodo_ics
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VTODO"><C:is-not-defined/></C:comp-filter>'
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_depth_and_filters",
            policy=spec_policy,
            operation={"kind": "filter_match", "expected_hrefs": ["/work/ev.ics"]},
            response={
                "status": rep.status,
                "matched_hrefs": extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-003")
async def test_i_query_003_prop_filter_text_match(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig
) -> None:
    """I-QUERY-003: <C:prop-filter name='UID'><C:text-match> MUST filter (not silently ignore)."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/work/ev1.ics",
            headers=ICS_HEADERS,
            body=make_ics("uid-target", "Target"),
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/work/ev2.ics",
            headers=ICS_HEADERS,
            body=make_ics("uid-other", "Other"),
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VEVENT">'
            '<C:prop-filter name="UID"><C:text-match>uid-target</C:text-match></C:prop-filter>'
            "</C:comp-filter>"
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_depth_and_filters",
            policy=spec_policy,
            operation={
                "kind": "filter_match",
                "expected_hrefs": ["/work/ev1.ics"],
            },
            response={
                "status": rep.status,
                "matched_hrefs": extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-016")
async def test_i_query_016_non_standard_prop_filter(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig
) -> None:
    """I-QUERY-016: non-standard X-* prop-filter MUST be rejected with CALDAV:supported-filter (or evaluated per policy)."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/work/ev1.ics",
            headers=ICS_HEADERS,
            body=make_ics("uid-x1", "X1"),
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VEVENT">'
            '<C:prop-filter name="X-ABC-GUID"><C:text-match>abc</C:text-match></C:prop-filter>'
            "</C:comp-filter>"
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_non_standard_filter_policy",
            policy=spec_policy,
            operation={"kind": "non_standard_filter", "expected_hrefs": []},
            response={
                "status": rep.status,
                "body": rep.body,
                "matched_hrefs": extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-004")
async def test_i_query_004_vevent_time_range_semantics(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-004: VEVENT time-range overlap (half-open boundaries, start-only, end-only)."""
    ev_in = make_ics("u-in", "InRange")  # 2026-07-15 10:00-11:00Z
    ev_after = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:u-after\r\n"
        b"DTSTART:20260715T110000Z\r\nDTEND:20260715T120000Z\r\n"
        b"SUMMARY:ExactEndBoundary\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request("PUT", "/work/in.ics", headers=ICS_HEADERS, body=ev_in)
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/after.ics", headers=ICS_HEADERS, body=ev_after
        )
    ).status == 201

    cases = [
        (
            '<C:time-range start="20260715T100000Z" end="20260715T110000Z"/>',
            ["/work/in.ics"],
        ),
        ('<C:time-range start="20260715T110000Z"/>', ["/work/after.ics"]),
        ('<C:time-range end="20260715T110000Z"/>', ["/work/in.ics"]),
    ]
    for range_xml, expected_hrefs in cases:
        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=build_calendar_query_body(
                '<C:comp-filter name="VCALENDAR">'
                f'<C:comp-filter name="VEVENT">{range_xml}</C:comp-filter>'
                "</C:comp-filter>"
            ),
        )
        assert (
            evaluate_raw(
                "query_calendar_time_range_semantics",
                policy=spec_policy,
                operation={"kind": "valid_range", "expected_hrefs": expected_hrefs},
                response={
                    "status": rep.status,
                    "matched_hrefs": extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-QUERY-004")
async def test_i_query_004_vjournal_time_range_semantics(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-004: VJOURNAL time-range overlap (DATE-TIME 0s, DATE +P1D, undated=FALSE)."""
    j_dt = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VJOURNAL\r\nUID:u-j-dt\r\nDTSTART:20260715T100000Z\r\n"
        b"SUMMARY:TimedJournal\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n"
    )
    j_date = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VJOURNAL\r\nUID:u-j-date\r\nDTSTART;VALUE=DATE:20260715\r\n"
        b"SUMMARY:DateJournal\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n"
    )
    j_undated = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VJOURNAL\r\nUID:u-j-none\r\n"
        b"SUMMARY:UndatedJournal\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n"
    )
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    for href, body in [
        ("/work/j-dt.ics", j_dt),
        ("/work/j-date.ics", j_date),
        ("/work/j-none.ics", j_undated),
    ]:
        assert (
            await bridge.request("PUT", href, headers=ICS_HEADERS, body=body)
        ).status == 201

    # [10:30Z, 11:00Z): DATE journal (+P1D) overlaps; DATE-TIME (10:00Z, 0s) and undated do NOT.
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VJOURNAL">'
            '<C:time-range start="20260715T103000Z" end="20260715T110000Z"/>'
            "</C:comp-filter>"
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_time_range_semantics",
            policy=spec_policy,
            operation={
                "kind": "valid_range",
                "expected_hrefs": ["/work/j-date.ics"],
            },
            response={
                "status": rep.status,
                "matched_hrefs": extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-004")
async def test_i_query_004_vtodo_undated_matches_time_range(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-004 (passing control): VTODO with no DTSTART/DUE/COMPLETED/CREATED always matches (§9.9)."""
    todo_undated = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VTODO\r\nUID:u-todo-undated\r\nSUMMARY:Anytime\r\n"
        b"END:VTODO\r\nEND:VCALENDAR\r\n"
    )
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/todo-undated.ics", headers=ICS_HEADERS, body=todo_undated
        )
    ).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VTODO">'
            '<C:time-range start="20260701T000000Z" end="20260801T000000Z"/>'
            "</C:comp-filter>"
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_time_range_semantics",
            policy=spec_policy,
            operation={
                "kind": "valid_range",
                "expected_hrefs": ["/work/todo-undated.ics"],
            },
            response={
                "status": rep.status,
                "matched_hrefs": extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-004")
@pytest.mark.parametrize(
    ("prop_line", "uid"),
    [
        (b"DUE:20260815T120000Z", "u-todo-due"),
        (b"COMPLETED:20260815T120000Z", "u-todo-completed"),
        (b"CREATED:20260815T120000Z", "u-todo-created"),
    ],
    ids=["due-only", "completed-only", "created-only"],
)
async def test_i_query_004_vtodo_due_completed_created_time_range(
    bridge: CalDavWireBridge,
    prop_line: bytes,
    uid: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-004: VTODO with only DUE, COMPLETED, or CREATED outside July MUST NOT match July."""
    todo_aug = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VTODO\r\nUID:"
        + uid.encode("ascii")
        + b"\r\n"
        + prop_line
        + b"\r\nSUMMARY:August Task\r\n"
        b"END:VTODO\r\nEND:VCALENDAR\r\n"
    )
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/todo-aug.ics", headers=ICS_HEADERS, body=todo_aug
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VTODO">'
            '<C:time-range start="20260701T000000Z" end="20260801T000000Z"/>'
            "</C:comp-filter>"
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_time_range_semantics",
            policy=spec_policy,
            operation={"kind": "valid_range", "expected_hrefs": []},
            response={
                "status": rep.status,
                "matched_hrefs": extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-004")
@pytest.mark.parametrize(
    "time_range_xml",
    [
        "<C:time-range/>",
        '<C:time-range start="20260715T120000Z" end="20260715T120000Z"/>',
        '<C:time-range start="20260715T120000Z" end="20260715T100000Z"/>',
        '<C:time-range start="20260715T100000" end="20260715T120000Z"/>',
        '<C:time-range start="20260715" end="20260716T000000Z"/>',
    ],
    ids=[
        "missing-both-attrs",
        "end-eq-start",
        "end-lt-start",
        "floating-non-utc-start",
        "date-only-non-utc-start",
    ],
)
async def test_i_query_004_invalid_time_range_rejected(
    bridge: CalDavWireBridge,
    time_range_xml: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-004: invalid <C:time-range> MUST be rejected with 400 or 403/409 + CALDAV:valid-filter."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            f'<C:comp-filter name="VEVENT">{time_range_xml}</C:comp-filter>'
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_time_range_semantics",
            policy=spec_policy,
            operation={"kind": "invalid_range"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-008")
@pytest.mark.parametrize(
    "filter_xml",
    [
        '<C:comp-filter name="VEVENT"/>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VCALENDAR"/></C:comp-filter>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO"><C:comp-filter name="VEVENT"/></C:comp-filter></C:comp-filter>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO"><C:comp-filter name="VEVENT"><C:is-not-defined/></C:comp-filter></C:comp-filter></C:comp-filter>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VALARM"/></C:comp-filter>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VJOURNAL"><C:comp-filter name="VALARM"/></C:comp-filter></C:comp-filter>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:comp-filter name="VFOO"><C:comp-filter name="VTODO"/></C:comp-filter></C:comp-filter></C:comp-filter>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="SUMMARY"><C:time-range start="20260701T000000Z" end="20260801T000000Z"/></C:prop-filter></C:comp-filter></C:comp-filter>',
        '<C:comp-filter name="VCALENDAR"><C:time-range start="20260701T000000Z" end="20260801T000000Z"/></C:comp-filter>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTIMEZONE"><C:time-range start="20260701T000000Z" end="20260801T000000Z"/></C:comp-filter></C:comp-filter>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTIMEZONE"><C:comp-filter name="STANDARD"><C:time-range start="20260701T000000Z" end="20260801T000000Z"/></C:comp-filter></C:comp-filter></C:comp-filter>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTIMEZONE"><C:comp-filter name="DAYLIGHT"><C:time-range start="20260701T000000Z" end="20260801T000000Z"/></C:comp-filter></C:comp-filter></C:comp-filter>',
    ],
    ids=[
        "non-vcalendar-root",
        "nested-vcalendar",
        "vevent-in-vtodo",
        "vevent-is-not-defined-in-vtodo",
        "valarm-in-vcalendar",
        "valarm-in-vjournal",
        "unknown-wrapper-nesting",
        "time-range-on-summary",
        "time-range-on-vcalendar",
        "time-range-on-vtimezone",
        "time-range-on-standard",
        "time-range-on-daylight",
    ],
)
async def test_i_query_008_invalid_filter_rejected_with_valid_filter(
    bridge: CalDavWireBridge,
    filter_xml: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-008: invalid component nesting, non-VCALENDAR roots, and invalid time-range targets return 403/409 <C:valid-filter/>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(filter_xml),
    )
    assert (
        evaluate_raw(
            "query_calendar_valid_filter_rules",
            policy=spec_policy,
            operation={"kind": "invalid_filter"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-008")
async def test_i_query_008_depth_zero_precedence_and_x_supported_filter(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-008: Depth:0 still validates filters; 404/ordinary-collection and X-* precedence hold."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (await bridge.request("MKCOL", "/ordinary/")).status == 201
    invalid_body = build_calendar_query_body(
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO">'
        '<C:comp-filter name="VEVENT"/></C:comp-filter></C:comp-filter>'
    )
    depth0_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=invalid_body,
    )
    assert (
        evaluate_raw(
            "query_calendar_valid_filter_rules",
            policy=spec_policy,
            operation={"kind": "invalid_filter"},
            response={"status": depth0_rep.status, "body": depth0_rep.body},
        )
        == []
    )
    assert (
        await bridge.request(
            "REPORT",
            "/missing/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=invalid_body,
        )
    ).status == 404
    ordinary_rep = await bridge.request(
        "REPORT",
        "/ordinary/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=invalid_body,
    )
    assert ordinary_rep.status == 403
    assert ET.fromstring(ordinary_rep.body).find("{DAV:}supported-report") is not None

    for x_filter in (
        '<C:comp-filter name="X-CUSTOM"/>',
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        '<C:prop-filter name="X-DATE">'
        '<C:time-range start="20260701T000000Z" end="20260801T000000Z"/>'
        "</C:prop-filter></C:comp-filter></C:comp-filter>",
    ):
        x_rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=build_calendar_query_body(x_filter),
        )
        assert x_rep.status == 403
        assert (
            ET.fromstring(x_rep.body).find(
                "{urn:ietf:params:xml:ns:caldav}supported-filter"
            )
            is not None
        )


@pytest.mark.spec_invariant("I-QUERY-008")
async def test_i_query_008_valid_hierarchy_passing_control(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-008 (passing control): valid VEVENT/VTODO/VJOURNAL/VFREEBUSY/VTIMEZONE hierarchies return 207."""
    ev_with_alarm = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VTIMEZONE\r\nTZID:UTC-Mock\r\n"
        b"BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
        b"TZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
        b"END:VTIMEZONE\r\n"
        b"BEGIN:VEVENT\r\nUID:u-alarm\r\n"
        b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        b"SUMMARY:Alarmed\r\n"
        b"BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nDESCRIPTION:Go\r\nEND:VALARM\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    todo_with_alarm = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VTODO\r\nUID:u-todo-a\r\nSUMMARY:TodoAlarm\r\n"
        b"BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nDESCRIPTION:Do\r\nEND:VALARM\r\n"
        b"END:VTODO\r\nEND:VCALENDAR\r\n"
    )
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=ev_with_alarm
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/todo.ics", headers=ICS_HEADERS, body=todo_with_alarm
        )
    ).status == 201
    for filter_xml, expected in (
        (
            '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
            '<C:prop-filter name="DTSTART">'
            '<C:time-range start="20260715T090000Z" end="20260715T110000Z"/>'
            "</C:prop-filter>"
            '<C:comp-filter name="VALARM"/>'
            "</C:comp-filter></C:comp-filter>",
            ["/work/ev.ics"],
        ),
        (
            '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO">'
            '<C:comp-filter name="VALARM"/></C:comp-filter></C:comp-filter>',
            ["/work/todo.ics"],
        ),
        (
            '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTIMEZONE">'
            '<C:comp-filter name="STANDARD"/></C:comp-filter></C:comp-filter>',
            ["/work/ev.ics"],
        ),
        (
            '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VFREEBUSY">'
            '<C:time-range start="20260715T090000Z" end="20260715T110000Z"/>'
            "</C:comp-filter></C:comp-filter>",
            [],
        ),
    ):
        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=build_calendar_query_body(filter_xml),
        )
        assert (
            evaluate_raw(
                "query_calendar_valid_filter_rules",
                policy=spec_policy,
                operation={"kind": "valid_filter", "expected_hrefs": expected},
                response={
                    "status": rep.status,
                    "matched_hrefs": extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-QUERY-014")
@pytest.mark.parametrize(
    "depth_headers",
    [
        [],
        [("Depth", "0")],
        [("Depth", "1")],
        [("Depth", "infinity")],
        [("Depth", "bogus")],
        [("Depth", "0"), ("Depth", "1")],
    ],
    ids=[
        "omitted",
        "depth-0",
        "depth-1",
        "depth-infinity",
        "bogus-ignored",
        "duplicate-ignored",
    ],
)
async def test_i_query_014_leaf_calendar_query_depth_and_filter(
    bridge: CalDavWireBridge,
    depth_headers: list[tuple[str, str]],
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-014: calendar-query on a leaf resource ignores Depth and evaluates filters."""
    assert (await bridge.request("MKCALENDAR", "/lcq/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/lcq/ev.ics", headers=ICS_HEADERS, body=make_ics("u-lcq", "Leaf")
        )
    ).status == 201
    headers = [("Content-Type", "application/xml"), *depth_headers]
    for comp, expected in (("VEVENT", ["/lcq/ev.ics"]), ("VTODO", [])):
        body = (
            '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            "<D:prop><D:getetag/></D:prop>"
            f'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="{comp}"/></C:comp-filter></C:filter>'
            "</C:calendar-query>"
        ).encode()
        rep = await bridge.request("REPORT", "/lcq/ev.ics", headers=headers, body=body)
        assert (
            evaluate_raw(
                "query_leaf_resource_reports",
                policy=spec_policy,
                operation={"kind": "leaf_calendar_query", "expected_hrefs": expected},
                response=query_matched_response(rep),
            )
            == []
        )


@pytest.mark.spec_invariant("I-QUERY-001", "I-QUERY-014")
@pytest.mark.parametrize(
    "depth_headers",
    [{}, {"Depth": "0"}, {"Depth": "1"}, {"Depth": "infinity"}, {"Depth": "bogus"}],
    ids=["omitted", "depth-0", "depth-1", "depth-infinity", "bogus-ignored"],
)
async def test_i_query_014_leaf_calendar_multiget_valid_ignores_depth(
    bridge: CalDavWireBridge,
    depth_headers: dict[str, str],
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-014: leaf calendar-multiget with one matching href ignores Depth and returns exact values."""
    assert (await bridge.request("MKCALENDAR", "/lmg/")).status == 201
    ics = make_ics("u-lmg", "LeafMG")
    put_rep = await bridge.request("PUT", "/lmg/ev.ics", headers=ICS_HEADERS, body=ics)
    assert put_rep.status == 201
    etag = put_rep.header("ETag")
    assert etag is not None
    rep = await bridge.request(
        "REPORT",
        "/lmg/ev.ics",
        headers={"Content-Type": "application/xml", **depth_headers},
        body=build_multiget_body(
            ["/lmg/ev.ics"], props=["<D:getetag/>", "<C:calendar-data/>"]
        ),
    )
    assert (
        evaluate_raw(
            "query_leaf_resource_reports",
            policy=spec_policy,
            operation={
                "kind": "leaf_calendar_multiget_valid",
                "expected_hrefs": ["/lmg/ev.ics"],
            },
            response=query_matched_response(rep),
        )
        == []
    )
    ms = parse_multistatus_verbatim(rep.body)
    assert (
        evaluate_raw(
            "query_multiget_depth_and_prop_projection",
            policy=spec_policy,
            operation={
                "requested_hrefs": ["/lmg/ev.ics"],
                "requested_props": [DAV_GETETAG, CALDAV_DATA],
                "expected_values": {
                    "/lmg/ev.ics": {
                        DAV_GETETAG: etag,
                        CALDAV_DATA: ics.decode("utf-8").replace("\r\n", "\n"),
                    }
                },
            },
            response={
                "status": rep.status,
                "entries": [multiget_ok_entry_dict(e) for e in ms.entries],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-014")
@pytest.mark.parametrize(
    "raw_hrefs_xml",
    [
        "",
        "<D:href/>",
        "<D:href>   </D:href>",
        "<D:href>/lmgbad/ev.ics</D:href><D:href/>",
        "<D:href>/lmgbad/ev.ics</D:href><D:href>/lmgbad/ev.ics</D:href>",
        "<D:href>/lmgbad/ev.ics</D:href><D:href>/lmgbad/other.ics</D:href>",
        "<D:href>/lmgbad/other.ics</D:href>",
        "<D:href>/lmgbad/ev.ics/</D:href>",
        "<D:href>https://evil.example/lmgbad/ev.ics</D:href>",
        "<D:href>//evil.example/lmgbad/ev.ics</D:href>",
        "<D:href>/lmgbad/ev.ics?x=1</D:href>",
        "<D:href>/lmgbad/../lmgbad/ev.ics</D:href>",
        "<D:href>/lmgbad/ev%FF.ics</D:href>",
    ],
    ids=[
        "zero",
        "empty",
        "whitespace",
        "valid-plus-empty",
        "duplicate",
        "two-hrefs",
        "wrong-href",
        "trailing-slash",
        "cross-origin",
        "scheme-relative",
        "query-string",
        "dot-segment",
        "invalid-utf8",
    ],
)
async def test_i_query_014_leaf_calendar_multiget_rejects_invalid_hrefs(
    bridge: CalDavWireBridge,
    raw_hrefs_xml: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-014: leaf calendar-multiget rejects zero, empty, duplicate, and non-equivalent hrefs."""
    assert (await bridge.request("MKCALENDAR", "/lmgbad/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/lmgbad/ev.ics", headers=ICS_HEADERS, body=make_ics("u-b", "B")
        )
    ).status == 201
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop><D:getetag/></D:prop>{raw_hrefs_xml}</C:calendar-multiget>"
    ).encode()
    rep = await bridge.request(
        "REPORT",
        "/lmgbad/ev.ics",
        headers={"Content-Type": "application/xml"},
        body=body,
    )
    assert (
        evaluate_raw(
            "query_leaf_resource_reports",
            policy=spec_policy,
            operation={"kind": "leaf_calendar_multiget_invalid_href"},
            response={"status": rep.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-004")
async def test_i_query_004_vfreebusy_time_range_semantics(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-004: VFREEBUSY time-range obeys DTSTART/DTEND precedence and FREEBUSY fallback (RFC 4791 §9.9)."""
    mkcal_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:supported-calendar-component-set>"
        b'<C:comp name="VFREEBUSY"/>'
        b"</C:supported-calendar-component-set></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    assert (
        await bridge.request(
            "MKCALENDAR",
            "/fb/",
            headers={"Content-Type": "application/xml"},
            body=mkcal_body,
        )
    ).status == 201
    fb_row1 = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VFREEBUSY\r\nUID:fb-r1\r\nDTSTAMP:20260701T000000Z\r\n"
        b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        b"FREEBUSY:20260715T150000Z/20260715T160000Z\r\n"
        b"END:VFREEBUSY\r\nEND:VCALENDAR\r\n"
    )
    fb_row2 = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VFREEBUSY\r\nUID:fb-r2\r\nDTSTAMP:20260701T000000Z\r\n"
        b"DTSTART:20260715T080000Z\r\nDURATION:PT2H\r\n"
        b"FREEBUSY;FBTYPE=FREE:20260715T150000Z/PT30M\r\n"
        b"FREEBUSY;FBTYPE=BUSY-TENTATIVE:20260715T180000Z/PT15M\r\n"
        b"END:VFREEBUSY\r\nEND:VCALENDAR\r\n"
    )
    fb_row3 = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VFREEBUSY\r\nUID:fb-r3\r\nDTSTAMP:20260701T000000Z\r\n"
        b"END:VFREEBUSY\r\nEND:VCALENDAR\r\n"
    )
    for href, body in (
        ("/fb/r1.ics", fb_row1),
        ("/fb/r2.ics", fb_row2),
        ("/fb/r3.ics", fb_row3),
    ):
        assert (
            await bridge.request("PUT", href, headers=ICS_HEADERS, body=body)
        ).status == 201

    for range_xml, expected_hrefs in (
        (
            '<C:time-range start="20260715T110000Z" end="20260715T120000Z"/>',
            ["/fb/r1.ics"],
        ),
        (
            '<C:time-range start="20260715T083000Z" end="20260715T090000Z"/>',
            [],
        ),
        (
            '<C:time-range start="20260715T151500Z" end="20260715T152000Z"/>',
            ["/fb/r2.ics"],
        ),
        (
            '<C:time-range start="20260715T153000Z" end="20260715T160000Z"/>',
            [],
        ),
        (
            '<C:time-range start="20260715T180500Z" end="20260715T181000Z"/>',
            ["/fb/r2.ics"],
        ),
        ('<C:time-range start="20260715T152000Z"/>', ["/fb/r2.ics"]),
    ):
        rep = await bridge.request(
            "REPORT",
            "/fb/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=build_calendar_query_body(
                '<C:comp-filter name="VCALENDAR">'
                f'<C:comp-filter name="VFREEBUSY">{range_xml}</C:comp-filter>'
                "</C:comp-filter>"
            ),
        )
        assert (
            evaluate_raw(
                "query_calendar_time_range_semantics",
                policy=spec_policy,
                operation={"kind": "valid_range", "expected_hrefs": expected_hrefs},
                response={
                    "status": rep.status,
                    "matched_hrefs": extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-QUERY-004")
async def test_i_query_004_valarm_time_range_semantics(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-004: VALARM time-range matches relative, repeating, recurring, override, absolute, and TZ-aware alarms (RFC 4791 §9.9)."""
    assert (await bridge.request("MKCALENDAR", "/alarms/")).status == 201
    ev_rec = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:a-rec\r\n"
        b"DTSTART:20260701T100000Z\r\nDTEND:20260701T110000Z\r\n"
        b"RRULE:FREQ=DAILY;COUNT=5\r\n"
        b"BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        b"END:VEVENT\r\n"
        b"BEGIN:VEVENT\r\nUID:a-rec\r\n"
        b"RECURRENCE-ID:20260703T100000Z\r\n"
        b"DTSTART:20260703T150000Z\r\nDTEND:20260703T160000Z\r\n"
        b"BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ev_repeat = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:a-rep\r\n"
        b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        b"BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\n"
        b"REPEAT:2\r\nDURATION:PT5M\r\nDESCRIPTION:R\r\nEND:VALARM\r\n"
        b"BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT60M\r\nEND:VALARM\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ev_date = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:a-date\r\n"
        b"DTSTART;VALUE=DATE:20260715\r\n"
        b"BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT1H\r\nEND:VALARM\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    todo_end = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VTODO\r\nUID:a-todo\r\n"
        b"DUE:20260715T120000Z\r\n"
        b"BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;RELATED=END:-PT30M\r\nEND:VALARM\r\n"
        b"BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;VALUE=DATE-TIME:20260716T080000Z\r\nEND:VALARM\r\n"
        b"END:VTODO\r\nEND:VCALENDAR\r\n"
    )
    for href, body in (
        ("/alarms/rec.ics", ev_rec),
        ("/alarms/rep.ics", ev_repeat),
        ("/alarms/date.ics", ev_date),
        ("/alarms/todo.ics", todo_end),
    ):
        assert (
            await bridge.request("PUT", href, headers=ICS_HEADERS, body=body)
        ).status == 201

    ny_tz_xml = f"<C:timezone>{NY_VTIMEZONE_XML}</C:timezone>"
    for comp_name, valarm_inner, extra_xml, expected_hrefs in (
        (
            "VEVENT",
            '<C:time-range start="20260704T094000Z" end="20260704T095000Z"/>',
            "",
            ["/alarms/rec.ics"],
        ),
        (
            "VEVENT",
            '<C:time-range start="20260703T094000Z" end="20260703T095000Z"/>',
            "",
            [],
        ),
        (
            "VEVENT",
            '<C:time-range start="20260703T144000Z" end="20260703T145000Z"/>',
            "",
            ["/alarms/rec.ics"],
        ),
        (
            "VEVENT",
            '<C:time-range start="20260715T095500Z" end="20260715T095600Z"/>',
            "",
            ["/alarms/rep.ics"],
        ),
        (
            "VEVENT",
            '<C:time-range start="20260715T095100Z" end="20260715T095500Z"/>',
            "",
            [],
        ),
        (
            "VEVENT",
            '<C:time-range start="20260715T100000Z" end="20260715T110000Z"/>',
            "",
            [],
        ),
        (
            "VEVENT",
            '<C:time-range start="20260715T094500Z" end="20260715T094600Z"/>'
            '<C:prop-filter name="ACTION"><C:text-match>AUDIO</C:text-match></C:prop-filter>',
            "",
            [],
        ),
        (
            "VEVENT",
            '<C:time-range start="20260715T030000Z" end="20260715T030100Z"/>',
            ny_tz_xml,
            ["/alarms/date.ics"],
        ),
        (
            "VTODO",
            '<C:time-range start="20260715T113000Z" end="20260715T113100Z"/>',
            "",
            ["/alarms/todo.ics"],
        ),
        (
            "VTODO",
            '<C:time-range start="20260716T080000Z" end="20260716T080100Z"/>',
            "",
            ["/alarms/todo.ics"],
        ),
    ):
        filter_xml = (
            '<C:comp-filter name="VCALENDAR">'
            f'<C:comp-filter name="{comp_name}">'
            f'<C:comp-filter name="VALARM">{valarm_inner}</C:comp-filter>'
            "</C:comp-filter></C:comp-filter>"
        )
        rep = await bridge.request(
            "REPORT",
            "/alarms/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=build_tz_query_body(filter_xml, extra_xml),
        )
        assert (
            evaluate_raw(
                "query_calendar_time_range_semantics",
                policy=spec_policy,
                operation={"kind": "valid_range", "expected_hrefs": expected_hrefs},
                response={
                    "status": rep.status,
                    "matched_hrefs": extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )
