"""Live wire compliance suite for `I-QUERY-001` .. `I-QUERY-004` (RFC 4791 §7.8–§7.9, §9.7, §9.9).

Runs clean-room RFC 4791 invariants against `CalDavRouter` over real HTTP via
the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
Confirmed defects in `icaldav` are tracked as explicit `@pytest.mark.xfail(strict=True)`
burndown entries rather than silently normalized away.
"""

from __future__ import annotations

import pytest

from .caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimMultiStatusEntry,
    parse_multistatus_verbatim,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import ICALDAV_SERVER_POLICY

ICS_HEADERS = {"Content-Type": "text/calendar; charset=utf-8"}
BACKENDS: tuple[StoreBackend, ...] = ("memory", "sqlite")

DAV_GETETAG = "{DAV:}getetag"
CALDAV_DATA = "{urn:ietf:params:xml:ns:caldav}calendar-data"


def _make_ics(uid: str, summary: str) -> bytes:
    return (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        f"BEGIN:VEVENT\r\nUID:{uid}\r\n"
        "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        f"SUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    ).encode("utf-8")


def _build_multiget_body(hrefs: list[str], *, props: list[str]) -> bytes:
    prop_xml = "".join(props)
    href_xml = "".join(f"<D:href>{h}</D:href>" for h in hrefs)
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop>{prop_xml}</D:prop>"
        f"{href_xml}"
        "</C:calendar-multiget>"
    ).encode("utf-8")


def _is_200_status(status: str | None) -> bool:
    if status is None:
        return False
    parts = status.split()
    return len(parts) >= 2 and parts[0].startswith("HTTP/") and parts[1] == "200"


def _multiget_ok_entry_dict(entry: VerbatimMultiStatusEntry) -> dict[str, object]:
    ok_props: dict[str, str] = {}
    non_200 = 0
    for ps in entry.propstats:
        if _is_200_status(ps.status):
            for prop in ps.props:
                assert prop.tag not in ok_props, f"Duplicate {prop.tag} in 200 propstat"
                ok_props[prop.tag] = prop.text
        else:
            non_200 += 1
    return {
        "href": entry.href,
        "ok_props": ok_props,
        "non_200_propstat_count": non_200,
        "direct_statuses": list(entry.statuses),
    }


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_001_multiget_ignores_depth_header_identically(
    backend: StoreBackend,
) -> None:
    """I-QUERY-001: Depth omitted/0/1/infinity return identical 207 results with exact values."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        ics_a = _make_ics("u-a", "Alpha")
        ics_b = _make_ics("u-b", "Beta")
        put_a = await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=ics_a
        )
        put_b = await bridge.request(
            "PUT", "/work/b.ics", headers=ICS_HEADERS, body=ics_b
        )
        assert put_a.status == 201 and put_b.status == 201
        etag_a = put_a.header("ETag")
        etag_b = put_b.header("ETag")
        assert etag_a is not None and etag_b is not None

        # XML 1.0 §2.11 mandates parsers normalize CRLF -> LF in element text
        expected_values = {
            "/work/a.ics": {
                DAV_GETETAG: etag_a,
                CALDAV_DATA: ics_a.decode("utf-8").replace("\r\n", "\n"),
            },
            "/work/b.ics": {
                DAV_GETETAG: etag_b,
                CALDAV_DATA: ics_b.decode("utf-8").replace("\r\n", "\n"),
            },
        }
        body = _build_multiget_body(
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
            entries = [_multiget_ok_entry_dict(e) for e in ms.entries]
            assert (
                evaluate_raw(
                    "query_multiget_depth_and_prop_projection",
                    policy=ICALDAV_SERVER_POLICY,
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
            else:
                assert (
                    entries == baseline
                ), f"Depth={depth!r} produced different multiget output than omitted Depth"


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_001_multiget_getetag_only_projection(
    backend: StoreBackend,
) -> None:
    """I-QUERY-001: requesting only <D:getetag/> returns strong ETag and no <C:calendar-data>."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        put_a = await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "Alpha")
        )
        assert put_a.status == 201
        etag_a = put_a.header("ETag")
        assert etag_a is not None

        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Content-Type": "application/xml"},
            body=_build_multiget_body(["/work/a.ics"], props=["<D:getetag/>"]),
        )
        assert rep.status == 207
        ms = parse_multistatus_verbatim(rep.body)
        entries = [_multiget_ok_entry_dict(e) for e in ms.entries]
        assert (
            evaluate_raw(
                "query_multiget_depth_and_prop_projection",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "requested_hrefs": ["/work/a.ics"],
                    "requested_props": [DAV_GETETAG],
                    "expected_values": {"/work/a.ics": {DAV_GETETAG: etag_a}},
                },
                response={"status": rep.status, "entries": entries},
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-QUERY-001 burndown: build_report_response always emits <D:getetag> even when only <C:calendar-data/> was requested",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_001_multiget_exact_prop_projection_no_unsolicited_getetag(
    backend: StoreBackend,
) -> None:
    """I-QUERY-001: requesting only <C:calendar-data/> MUST NOT emit unsolicited <D:getetag>."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        ics_a = _make_ics("u-a", "Alpha")
        assert (
            await bridge.request("PUT", "/work/a.ics", headers=ICS_HEADERS, body=ics_a)
        ).status == 201

        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Content-Type": "application/xml"},
            body=_build_multiget_body(["/work/a.ics"], props=["<C:calendar-data/>"]),
        )
        assert rep.status == 207
        ms = parse_multistatus_verbatim(rep.body)
        entries = [_multiget_ok_entry_dict(e) for e in ms.entries]
        assert (
            evaluate_raw(
                "query_multiget_depth_and_prop_projection",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "requested_hrefs": ["/work/a.ics"],
                    "requested_props": [CALDAV_DATA],
                    "expected_values": {
                        "/work/a.ics": {
                            CALDAV_DATA: ics_a.decode("utf-8").replace("\r\n", "\n")
                        }
                    },
                },
                response={"status": rep.status, "entries": entries},
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_002_multiget_scoping_never_leaks_other_collections(
    backend: StoreBackend,
) -> None:
    """I-QUERY-002 (non-xfail security guard): mixed multiget returns in-scope data and NEVER leaks other collections."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal-a/")).status == 201
        assert (await bridge.request("MKCALENDAR", "/cal-b/")).status == 201
        assert (await bridge.request("MKCALENDAR", "/cal-a-other/")).status == 201

        ics_valid = _make_ics("u-valid", "InScopeValid")
        put_valid = await bridge.request(
            "PUT", "/cal-a/valid.ics", headers=ICS_HEADERS, body=ics_valid
        )
        put_b = await bridge.request(
            "PUT",
            "/cal-b/other.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-secret-b", "SecretB"),
        )
        put_prefix = await bridge.request(
            "PUT",
            "/cal-a-other/prefix.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-secret-prefix", "SecretPrefix"),
        )
        assert (
            put_valid.status == 201 and put_b.status == 201 and put_prefix.status == 201
        )

        rep = await bridge.request(
            "REPORT",
            "/cal-a/",
            headers={"Content-Type": "application/xml"},
            body=_build_multiget_body(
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
            (put_b.header("ETag") or "").encode("utf-8"),
            (put_prefix.header("ETag") or "").encode("utf-8"),
        ):
            assert secret and secret not in rep.body

        ms = parse_multistatus_verbatim(rep.body)
        valid_entries = [e for e in ms.entries if e.href == "/cal-a/valid.ics"]
        assert len(valid_entries) == 1
        assert _multiget_ok_entry_dict(valid_entries[0])["ok_props"] == {
            DAV_GETETAG: put_valid.header("ETag"),
            CALDAV_DATA: ics_valid.decode("utf-8").replace("\r\n", "\n"),
        }


@pytest.mark.xfail(
    strict=True,
    reason="I-QUERY-002 burndown: build_report_response wraps 404 multiget errors in <DAV:propstat> instead of direct <DAV:status>",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_002_multiget_error_entries_use_direct_status(
    backend: StoreBackend,
) -> None:
    """I-QUERY-002: missing & out-of-scope entries in mixed multiget MUST use direct 404 DAV:status (no propstat)."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal-a/")).status == 201
        assert (await bridge.request("MKCALENDAR", "/cal-b/")).status == 201
        assert (
            await bridge.request(
                "PUT",
                "/cal-a/valid.ics",
                headers=ICS_HEADERS,
                body=_make_ics("u-valid", "Valid"),
            )
        ).status == 201
        assert (
            await bridge.request(
                "PUT",
                "/cal-b/other.ics",
                headers=ICS_HEADERS,
                body=_make_ics("u-other", "Secret"),
            )
        ).status == 201

        rep = await bridge.request(
            "REPORT",
            "/cal-a/",
            headers={"Content-Type": "application/xml"},
            body=_build_multiget_body(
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
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "valid_hrefs": ["/cal-a/valid.ics"],
                    "missing_hrefs": ["/cal-a/missing.ics"],
                    "out_of_scope_hrefs": ["/cal-b/other.ics"],
                },
                response={"status": rep.status, "entries": entries},
            )
            == []
        )


def _build_calendar_query_body(filter_xml: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:prop><D:getetag/></D:prop>"
        f"<C:filter>{filter_xml}</C:filter>"
        "</C:calendar-query>"
    ).encode("utf-8")


def _extract_matched_hrefs(body: bytes) -> list[str]:
    ms = parse_multistatus_verbatim(body)
    hrefs: list[str] = []
    for entry in ms.entries:
        assert entry.href is not None
        hrefs.append(entry.href)
    return hrefs


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("comp_name", "expected_href"),
    [
        ("VEVENT", "/work/ev.ics"),
        ("VTODO", "/work/todo.ics"),
        ("VJOURNAL", "/work/journal.ics"),
    ],
)
async def test_i_query_003_comp_filter_depth_1_matches_component_type(
    backend: StoreBackend, comp_name: str, expected_href: str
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
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-ev", "Ev")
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
            body=_build_calendar_query_body(
                f'<C:comp-filter name="VCALENDAR"><C:comp-filter name="{comp_name}"/></C:comp-filter>'
            ),
        )
        assert (
            evaluate_raw(
                "query_calendar_depth_and_filters",
                policy=ICALDAV_SERVER_POLICY,
                operation={"kind": "filter_match", "expected_hrefs": [expected_href]},
                response={
                    "status": rep.status,
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-QUERY-003 burndown: calendar-query ignores Depth:0 / absent Depth header and evaluates members",
)
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("depth", [None, "0"], ids=["omitted", "0"])
async def test_i_query_003_depth_zero_returns_empty_multistatus(
    backend: StoreBackend, depth: str | None
) -> None:
    """I-QUERY-003: calendar-query on a calendar collection with Depth:0 or omitted Depth MUST return empty DAV:multistatus."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A")
            )
        ).status == 201

        headers = {"Content-Type": "application/xml"}
        if depth is not None:
            headers["Depth"] = depth
        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers=headers,
            body=_build_calendar_query_body(
                '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/></C:comp-filter>'
            ),
        )
        assert (
            evaluate_raw(
                "query_calendar_depth_and_filters",
                policy=ICALDAV_SERVER_POLICY,
                operation={"kind": "depth_zero_collection"},
                response={
                    "status": rep.status,
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-QUERY-003 burndown: _parse_comp_filter ignores <C:is-not-defined/>",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_003_comp_filter_is_not_defined(
    backend: StoreBackend,
) -> None:
    """I-QUERY-003: <C:comp-filter name='VTODO'><C:is-not-defined/></C:comp-filter> excludes VTODOs."""
    vtodo_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VTODO\r\nUID:u-todo\r\nSUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
    )
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-ev", "Ev")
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
            body=_build_calendar_query_body(
                '<C:comp-filter name="VCALENDAR">'
                '<C:comp-filter name="VTODO"><C:is-not-defined/></C:comp-filter>'
                "</C:comp-filter>"
            ),
        )
        assert (
            evaluate_raw(
                "query_calendar_depth_and_filters",
                policy=ICALDAV_SERVER_POLICY,
                operation={"kind": "filter_match", "expected_hrefs": ["/work/ev.ics"]},
                response={
                    "status": rep.status,
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-QUERY-003 burndown: calendar-query silently ignores <C:prop-filter>",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_003_prop_filter_text_match(backend: StoreBackend) -> None:
    """I-QUERY-003: <C:prop-filter name='UID'><C:text-match> MUST filter (not silently ignore)."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT",
                "/work/ev1.ics",
                headers=ICS_HEADERS,
                body=_make_ics("uid-target", "Target"),
            )
        ).status == 201
        assert (
            await bridge.request(
                "PUT",
                "/work/ev2.ics",
                headers=ICS_HEADERS,
                body=_make_ics("uid-other", "Other"),
            )
        ).status == 201

        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=_build_calendar_query_body(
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
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "filter_match",
                    "expected_hrefs": ["/work/ev1.ics"],
                },
                response={
                    "status": rep.status,
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-QUERY-003 burndown: non-standard <C:prop-filter name='X-ABC-GUID'> is silently ignored instead of rejected with CALDAV:supported-filter",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_003_non_standard_prop_filter(backend: StoreBackend) -> None:
    """I-QUERY-003: non-standard X-* prop-filter MUST be rejected with CALDAV:supported-filter (or evaluated per policy)."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT",
                "/work/ev1.ics",
                headers=ICS_HEADERS,
                body=_make_ics("uid-x1", "X1"),
            )
        ).status == 201

        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=_build_calendar_query_body(
                '<C:comp-filter name="VCALENDAR">'
                '<C:comp-filter name="VEVENT">'
                '<C:prop-filter name="X-ABC-GUID"><C:text-match>abc</C:text-match></C:prop-filter>'
                "</C:comp-filter>"
                "</C:comp-filter>"
            ),
        )
        assert (
            evaluate_raw(
                "query_calendar_depth_and_filters",
                policy=ICALDAV_SERVER_POLICY,
                operation={"kind": "non_standard_filter", "expected_hrefs": []},
                response={
                    "status": rep.status,
                    "body": rep.body,
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_004_vevent_time_range_semantics(
    backend: StoreBackend,
) -> None:
    """I-QUERY-004: VEVENT time-range overlap (half-open boundaries, start-only, end-only)."""
    ev_in = _make_ics("u-in", "InRange")  # 2026-07-15 10:00-11:00Z
    ev_after = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:u-after\r\n"
        b"DTSTART:20260715T110000Z\r\nDTEND:20260715T120000Z\r\n"
        b"SUMMARY:ExactEndBoundary\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    async with CalDavWireBridge(backend=backend) as bridge:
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
                body=_build_calendar_query_body(
                    '<C:comp-filter name="VCALENDAR">'
                    f'<C:comp-filter name="VEVENT">{range_xml}</C:comp-filter>'
                    "</C:comp-filter>"
                ),
            )
            assert (
                evaluate_raw(
                    "query_calendar_time_range_semantics",
                    policy=ICALDAV_SERVER_POLICY,
                    operation={"kind": "valid_range", "expected_hrefs": expected_hrefs},
                    response={
                        "status": rep.status,
                        "matched_hrefs": _extract_matched_hrefs(rep.body)
                        if rep.status == 207
                        else [],
                    },
                )
                == []
            )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_004_vjournal_time_range_semantics(
    backend: StoreBackend,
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
    async with CalDavWireBridge(backend=backend) as bridge:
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
            body=_build_calendar_query_body(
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
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "valid_range",
                    "expected_hrefs": ["/work/j-date.ics"],
                },
                response={
                    "status": rep.status,
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_query_004_vtodo_undated_matches_time_range(
    backend: StoreBackend,
) -> None:
    """I-QUERY-004 (passing control): VTODO with no DTSTART/DUE/COMPLETED/CREATED always matches (§9.9)."""
    todo_undated = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VTODO\r\nUID:u-todo-undated\r\nSUMMARY:Anytime\r\n"
        b"END:VTODO\r\nEND:VCALENDAR\r\n"
    )
    async with CalDavWireBridge(backend=backend) as bridge:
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
            body=_build_calendar_query_body(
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
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "valid_range",
                    "expected_hrefs": ["/work/todo-undated.ics"],
                },
                response={
                    "status": rep.status,
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-QUERY-004 burndown: VTODO time-range filter ignores DUE/COMPLETED/CREATED per RFC 4791 §9.9",
)
@pytest.mark.parametrize("backend", BACKENDS)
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
    backend: StoreBackend, prop_line: bytes, uid: str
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
    async with CalDavWireBridge(backend=backend) as bridge:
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
            body=_build_calendar_query_body(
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
                policy=ICALDAV_SERVER_POLICY,
                operation={"kind": "valid_range", "expected_hrefs": []},
                response={
                    "status": rep.status,
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-QUERY-004 burndown: invalid CALDAV:time-range (empty, end <= start, or non-UTC) is not rejected",
)
@pytest.mark.parametrize("backend", BACKENDS)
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
    backend: StoreBackend, time_range_xml: str
) -> None:
    """I-QUERY-004: invalid <C:time-range> MUST be rejected with 400 or 403/409 + CALDAV:valid-filter."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=_build_calendar_query_body(
                '<C:comp-filter name="VCALENDAR">'
                f'<C:comp-filter name="VEVENT">{time_range_xml}</C:comp-filter>'
                "</C:comp-filter>"
            ),
        )
        assert (
            evaluate_raw(
                "query_calendar_time_range_semantics",
                policy=ICALDAV_SERVER_POLICY,
                operation={"kind": "invalid_range"},
                response={"status": rep.status, "body": rep.body},
            )
            == []
        )
