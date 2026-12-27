"""Live wire compliance suite for `I-QUERY-001` .. `I-QUERY-011` (RFC 4791 §2, §7, §7.1–§7.3, §7.5, §7.5.1, §7.8–§7.10, §9.4–§9.5, §9.7–§9.9; RFC 3744 §9.1).

Runs clean-room RFC 4791 invariants against `CalDavRouter` over real HTTP via
the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from unittest.mock import patch

import pytest

from icaldav.engine import calendar_expand

from .caldav_bridge import (
    CalDavWireBridge,
    VerbatimMultiStatusEntry,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import ExpandValueDateMode, PolicyConfig
from .wire_helpers import (
    DAV_GETETAG,
    ICS_HEADERS,
    XML_HEADERS,
    extract_dav_error_tag,
    user_headers,
)
from .wire_helpers import make_ics as _make_ics

CALDAV_DATA = "{urn:ietf:params:xml:ns:caldav}calendar-data"


def _build_multiget_body(hrefs: list[str], *, props: list[str]) -> bytes:
    prop_xml = "".join(props)
    href_xml = "".join(f"<D:href>{h}</D:href>" for h in hrefs)
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop>{prop_xml}</D:prop>"
        f"{href_xml}"
        "</C:calendar-multiget>"
    ).encode()


def _multiget_ok_entry_dict(entry: VerbatimMultiStatusEntry) -> dict[str, object]:
    ok_props: dict[str, str] = {}
    non_200 = 0
    for ps in entry.propstats:
        if parse_http_status_code(ps.status) == 200:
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


@pytest.mark.spec_invariant("I-QUERY-001")
async def test_i_query_001_multiget_ignores_depth_header_identically(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-001: Depth omitted/0/1/infinity return identical 207 results with exact values."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    ics_a = _make_ics("u-a", "Alpha")
    ics_b = _make_ics("u-b", "Beta")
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
    ics_a = _make_ics("u-a", "Alpha")
    assert (
        await bridge.request("PUT", "/work/a.ics", headers=ICS_HEADERS, body=ics_a)
    ).status == 201
    get_a = await bridge.request("GET", "/work/a.ics")
    assert get_a.status == 200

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
    ics_a = _make_ics("u-dedup-a", "Alpha")
    ics_b = _make_ics("u-dedup-b", "Beta")
    ics_secret = _make_ics("u-dedup-secret", "SecretOther")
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
        body=_build_multiget_body(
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
                "entries": [_multiget_ok_entry_dict(e) for e in ms.entries[:2]],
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
    assert put_valid.status == 201 and put_b.status == 201 and put_prefix.status == 201

    get_b = await bridge.request("GET", "/cal-b/other.ics")
    get_prefix = await bridge.request("GET", "/cal-a-other/prefix.ics")
    assert get_b.status == 200 and get_prefix.status == 200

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
        (get_b.header("ETag") or "").encode("utf-8"),
        (get_prefix.header("ETag") or "").encode("utf-8"),
    ):
        assert secret and secret not in rep.body

    ms = parse_multistatus_verbatim(rep.body)
    get_valid = await bridge.request("GET", "/cal-a/valid.ics")
    assert get_valid.status == 200
    valid_entries = [e for e in ms.entries if e.href == "/cal-a/valid.ics"]
    assert len(valid_entries) == 1
    assert _multiget_ok_entry_dict(valid_entries[0])["ok_props"] == {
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


def _build_calendar_query_body(filter_xml: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:prop><D:getetag/></D:prop>"
        f"<C:filter>{filter_xml}</C:filter>"
        "</C:calendar-query>"
    ).encode()


def _extract_matched_hrefs(body: bytes) -> list[str]:
    ms = parse_multistatus_verbatim(body)
    hrefs: list[str] = []
    for entry in ms.entries:
        assert entry.href is not None
        hrefs.append(entry.href)
    return hrefs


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
            policy=spec_policy,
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
            policy=spec_policy,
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
            policy=spec_policy,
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
            policy=spec_policy,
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
            "query_non_standard_filter_policy",
            policy=spec_policy,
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


@pytest.mark.spec_invariant("I-QUERY-004")
async def test_i_query_004_vevent_time_range_semantics(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-004: VEVENT time-range overlap (half-open boundaries, start-only, end-only)."""
    ev_in = _make_ics("u-in", "InRange")  # 2026-07-15 10:00-11:00Z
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
            body=_build_calendar_query_body(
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
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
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
            policy=spec_policy,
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
            policy=spec_policy,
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
            policy=spec_policy,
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
        body=_build_calendar_query_body(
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


@pytest.mark.spec_invariant("I-QUERY-005")
@pytest.mark.parametrize(
    "target",
    ["/", "/principals/user/", "/work/", "/work/ev.ics"],
    ids=["root", "principal", "calendar", "resource"],
)
async def test_i_query_005_supported_report_set_advertises_expand_property(
    bridge: CalDavWireBridge,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-005: DAV:supported-report-set advertises {DAV:}expand-property on every target kind."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-exp", "Exp")
        )
    ).status == 201
    rep = await bridge.request(
        "PROPFIND",
        target,
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:supported-report-set/></D:prop></D:propfind>'
        ),
    )
    ms = parse_multistatus_verbatim(rep.body)
    srs_props = ms.entries[0].propstats[0].props_by_tag("{DAV:}supported-report-set")
    assert len(srs_props) == 1
    srs_el = ET.fromstring(srs_props[0].xml)
    reports = [
        rep_child.tag
        for sr in srs_el.findall("{DAV:}supported-report")
        for rep_el in sr.findall("{DAV:}report")
        for rep_child in rep_el
    ]
    assert (
        evaluate_raw(
            "query_expand_property_report",
            policy=spec_policy,
            operation={"kind": "supported_report_set"},
            response={"status": rep.status, "supported_reports": reports},
        )
        == []
    )


def _summarize_expanded_response(resp_el: ET.Element) -> dict[str, object]:
    """Summarize one nested `<DAV:response>` element's status and 200 OK child prop tags."""
    ok_propstats = [
        ps
        for ps in resp_el.findall("{DAV:}propstat")
        if parse_http_status_code(ps.findtext("{DAV:}status")) == 200
    ]
    direct_status = resp_el.findtext("{DAV:}status")
    status = (
        200
        if ok_propstats and direct_status is None
        else parse_http_status_code(direct_status)
    )
    ok_props = [
        p.tag
        for ps in ok_propstats
        for prop_el in ps.findall("{DAV:}prop")
        for p in prop_el
    ]
    return {
        "href": resp_el.findtext("{DAV:}href") or "",
        "status": status,
        "ok_props": ok_props,
    }


@pytest.mark.spec_invariant("I-QUERY-005")
async def test_i_query_005_expand_property_replaces_hrefs_recursively(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-005: DAV:expand-property replaces DAV:href in DAV:owner (2 hops) and DAV:acl."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:expand-property xmlns:D="DAV:">'
        b'  <D:property name="owner">'
        b'    <D:property name="principal-URL">'
        b'      <D:property name="resourcetype"/>'
        b"    </D:property>"
        b"  </D:property>"
        b'  <D:property name="acl">'
        b'    <D:property name="resourcetype"/>'
        b"  </D:property>"
        b"</D:expand-property>"
    )
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=body,
    )
    ms = parse_multistatus_verbatim(rep.body)

    owner_el = ET.fromstring(
        ms.entries[0].propstats[0].props_by_tag("{DAV:}owner")[0].xml
    )
    hop1 = owner_el.find("{DAV:}response")
    assert hop1 is not None
    hop2 = hop1.find(".//{DAV:}principal-URL/{DAV:}response")
    assert hop2 is not None
    for resp_el, expected_child, raw_href_elems in (
        (hop1, ["{DAV:}principal-URL"], owner_el.findall("{DAV:}href")),
        (
            hop2,
            ["{DAV:}resourcetype"],
            hop1.findall(".//{DAV:}principal-URL/{DAV:}href"),
        ),
    ):
        assert (
            evaluate_raw(
                "query_expand_property_report",
                policy=spec_policy,
                operation={
                    "kind": "expand_success",
                    "expected_expanded_hrefs": ["/principals/user/"],
                    "expected_child_props": {"/principals/user/": expected_child},
                },
                response={
                    "status": rep.status,
                    "expanded_response_hrefs": [resp_el.findtext("{DAV:}href") or ""],
                    "expanded_responses": [_summarize_expanded_response(resp_el)],
                    "remaining_hrefs": [
                        el.text or "" for el in raw_href_elems if el.text
                    ],
                },
            )
            == []
        )

    acl_el = ET.fromstring(ms.entries[0].propstats[0].props_by_tag("{DAV:}acl")[0].xml)
    acl_nested = acl_el.findall(".//{DAV:}principal/{DAV:}response")
    assert len(acl_nested) == 1
    assert (
        evaluate_raw(
            "query_expand_property_report",
            policy=spec_policy,
            operation={
                "kind": "expand_success",
                "expected_expanded_hrefs": ["/principals/user/"],
                "expected_child_props": {"/principals/user/": ["{DAV:}resourcetype"]},
            },
            response={
                "status": rep.status,
                "expanded_response_hrefs": [
                    el.findtext("{DAV:}href") or "" for el in acl_nested
                ],
                "expanded_responses": [
                    _summarize_expanded_response(el) for el in acl_nested
                ],
                "remaining_hrefs": [
                    c.text or ""
                    for c in acl_el.findall(".//{DAV:}principal/{DAV:}href")
                    if c.text
                ],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-005")
async def test_i_query_005_expand_property_denies_unauthorized_target(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-005 (security guard): denied expanded target returns 403 and leaks zero properties."""
    acl_body = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    expand_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="owner"><D:property name="displayname"/></D:property>'
        b"</D:expand-property>"
    )
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers={"X-Test-User": "alice"}
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/",
            headers={"X-Test-User": "alice", "Content-Type": "application/xml"},
            body=acl_body,
        )
    ).status == 200
    rep = await multi_user_bridge.request(
        "REPORT",
        "/cal/",
        headers={
            "X-Test-User": "bob",
            "Depth": "0",
            "Content-Type": "application/xml",
        },
        body=expand_body,
    )
    assert ET.fromstring(rep.body).find(".//{DAV:}displayname") is None
    ms = parse_multistatus_verbatim(rep.body)
    owner_xml = ms.entries[0].propstats[0].props_by_tag("{DAV:}owner")[0].xml
    sub_resp = ET.fromstring(owner_xml).find("{DAV:}response")
    assert sub_resp is not None
    target_status = parse_http_status_code(sub_resp.findtext("{DAV:}status"))
    leaked = [
        p.tag
        for ps in sub_resp.findall("{DAV:}propstat")
        if parse_http_status_code(ps.findtext("{DAV:}status")) == 200
        for prop_el in ps.findall("{DAV:}prop")
        for p in prop_el
    ]
    assert (
        evaluate_raw(
            "query_expand_property_report",
            policy=spec_policy,
            operation={"kind": "expand_denied"},
            response={
                "status": rep.status,
                "target_status": target_status,
                "leaked_ok_props": leaked,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-005")
@pytest.mark.parametrize(
    "bad_body",
    [
        b'<D:expand-property xmlns:D="DAV:">unexpected-text</D:expand-property>',
        b'<D:expand-property xmlns:D="DAV:"><D:property/></D:expand-property>',
    ],
    ids=["unexpected-text", "missing-name"],
)
async def test_i_query_005_malformed_expand_property_returns_400(
    bridge: CalDavWireBridge,
    bad_body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-005: malformed DAV:expand-property requests return 400 Bad Request."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=bad_body,
    )
    assert (
        evaluate_raw(
            "query_expand_property_report",
            policy=spec_policy,
            operation={"kind": "invalid_request"},
            response={"status": rep.status},
        )
        == []
    )
    unknown = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=b'<X:expand-property xmlns:X="urn:wrong"/>',
    )
    assert unknown.status == 403
    assert extract_dav_error_tag(unknown.body) == "{DAV:}supported-report"


def _make_component_ics(
    comp_name: str, uid: str, summary: str, *, extra_lines: str = ""
) -> bytes:
    """Build a minimal valid VEVENT, VTODO, or VJOURNAL iCalendar payload."""
    dt_lines = (
        "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        if comp_name == "VEVENT"
        else ""
    )
    return (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        f"BEGIN:{comp_name}\r\nUID:{uid}\r\n"
        f"{dt_lines}{extra_lines}"
        f"SUMMARY:{summary}\r\n"
        f"END:{comp_name}\r\nEND:VCALENDAR\r\n"
    ).encode()


@pytest.mark.spec_invariant("I-QUERY-006")
@pytest.mark.parametrize("comp_name", ["VEVENT", "VTODO", "VJOURNAL"])
@pytest.mark.parametrize(
    ("collation_attr", "search_text", "expected_hrefs"),
    [
        (
            ' collation="i;ascii-casemap"',
            "alpha",
            ["/work/mixed.ics", "/work/upper.ics"],
        ),
        ("", "alpha", ["/work/mixed.ics", "/work/upper.ics"]),
        (' collation="default"', "alpha", ["/work/mixed.ics", "/work/upper.ics"]),
        (' collation="i;octet"', "ALPHA", ["/work/upper.ics"]),
        (' collation="i;ascii-casemap"', "café", ["/work/utf8-lower.ics"]),
        (' collation="i;octet"', "Café", ["/work/utf8-lower.ics"]),
    ],
    ids=[
        "ascii-casemap-explicit",
        "collation-omitted-defaults-ascii-casemap",
        "collation-default-aliases-ascii-casemap",
        "octet-case-sensitive",
        "ascii-casemap-non-ascii-not-folded",
        "octet-utf8-exact",
    ],
)
async def test_i_query_006_text_match_collations_across_components(
    bridge: CalDavWireBridge,
    comp_name: str,
    collation_attr: str,
    search_text: str,
    expected_hrefs: list[str],
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-006: i;ascii-casemap, default/omitted, and i;octet collations across VEVENT/VTODO/VJOURNAL."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    fixtures = [
        ("/work/mixed.ics", "u-mixed", "Project Alpha"),
        ("/work/upper.ics", "u-upper", "ALPHA Review"),
        ("/work/utf8-lower.ics", "u-utf8-l", "Café Meeting"),
        ("/work/utf8-upper.ics", "u-utf8-u", "CAFÉ Meeting"),
    ]
    for href, uid, summary in fixtures:
        body = _make_component_ics(comp_name, uid, summary)
        assert (
            await bridge.request("PUT", href, headers=ICS_HEADERS, body=body)
        ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            f'<C:comp-filter name="{comp_name}">'
            f'<C:prop-filter name="SUMMARY">'
            f"<C:text-match{collation_attr}>{search_text}</C:text-match>"
            "</C:prop-filter>"
            "</C:comp-filter>"
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_text_match_collations",
            policy=spec_policy,
            operation={"kind": "collation_match", "expected_hrefs": expected_hrefs},
            response={
                "status": rep.status,
                "matched_hrefs": _extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-006")
@pytest.mark.parametrize(
    ("collation", "negate", "search_text", "expected_hrefs"),
    [
        ("i;ascii-casemap", "yes", "cancelled", ["/work/confirmed.ics"]),
        ("i;ascii-casemap", "no", "cancelled", ["/work/cancelled.ics"]),
        ("i;octet", "yes", "CONFIRMED", ["/work/cancelled.ics"]),
    ],
    ids=["ascii-casemap-negate-yes", "ascii-casemap-negate-no", "octet-negate-yes"],
)
async def test_i_query_006_text_match_negate_condition(
    bridge: CalDavWireBridge,
    collation: str,
    negate: str,
    search_text: str,
    expected_hrefs: list[str],
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-006: CALDAV:text-match honors negate-condition='yes'/'no' with both collations."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    confirmed = _make_component_ics(
        "VEVENT", "u-conf", "Team Sync", extra_lines="STATUS:CONFIRMED\r\n"
    )
    cancelled = _make_component_ics(
        "VEVENT", "u-canc", "Old Sync", extra_lines="STATUS:CANCELLED\r\n"
    )
    assert (
        await bridge.request(
            "PUT", "/work/confirmed.ics", headers=ICS_HEADERS, body=confirmed
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/cancelled.ics", headers=ICS_HEADERS, body=cancelled
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VEVENT">'
            '<C:prop-filter name="STATUS">'
            f'<C:text-match collation="{collation}" negate-condition="{negate}">{search_text}</C:text-match>'
            "</C:prop-filter>"
            "</C:comp-filter>"
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_text_match_collations",
            policy=spec_policy,
            operation={"kind": "collation_match", "expected_hrefs": expected_hrefs},
            response={
                "status": rep.status,
                "matched_hrefs": _extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-006")
@pytest.mark.parametrize(
    ("collation", "negate", "search_text", "expected_hrefs"),
    [
        ("i;ascii-casemap", "no", "alice", ["/work/ev-alice.ics"]),
        ("i;octet", "no", "alice", []),
        ("i;octet", "no", "Alice", ["/work/ev-alice.ics"]),
        ("i;ascii-casemap", "yes", "alice", ["/work/ev-bob.ics"]),
    ],
    ids=[
        "param-ascii-casemap-match",
        "param-octet-case-mismatch",
        "param-octet-exact-match",
        "param-negate-yes",
    ],
)
async def test_i_query_006_param_filter_text_match_collations(
    bridge: CalDavWireBridge,
    collation: str,
    negate: str,
    search_text: str,
    expected_hrefs: list[str],
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-006: CALDAV:param-filter text-match honors i;ascii-casemap, i;octet, and negate-condition."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    ev_alice = _make_component_ics(
        "VEVENT",
        "u-att-a",
        "Alice Meeting",
        extra_lines='ATTENDEE;CN="Alice Smith":mailto:alice@example.com\r\n',
    )
    ev_bob = _make_component_ics(
        "VEVENT",
        "u-att-b",
        "Bob Meeting",
        extra_lines='ATTENDEE;CN="Bob Jones":mailto:bob@example.com\r\n',
    )
    assert (
        await bridge.request(
            "PUT", "/work/ev-alice.ics", headers=ICS_HEADERS, body=ev_alice
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev-bob.ics", headers=ICS_HEADERS, body=ev_bob
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VEVENT">'
            '<C:prop-filter name="ATTENDEE">'
            '<C:param-filter name="CN">'
            f'<C:text-match collation="{collation}" negate-condition="{negate}">{search_text}</C:text-match>'
            "</C:param-filter>"
            "</C:prop-filter>"
            "</C:comp-filter>"
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_text_match_collations",
            policy=spec_policy,
            operation={"kind": "collation_match", "expected_hrefs": expected_hrefs},
            response={
                "status": rep.status,
                "matched_hrefs": _extract_matched_hrefs(rep.body)
                if rep.status == 207
                else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-006")
@pytest.mark.parametrize(
    "prop_filter_xml",
    [
        '<C:prop-filter name="SUMMARY">'
        '<C:text-match collation="i;unicode-casemap">Test</C:text-match>'
        "</C:prop-filter>",
        '<C:prop-filter name="SUMMARY">'
        '<C:text-match collation="i;*">Test</C:text-match>'
        "</C:prop-filter>",
        '<C:prop-filter name="ATTENDEE">'
        '<C:param-filter name="CN">'
        '<C:text-match collation="i;bogus-collation">Alice</C:text-match>'
        "</C:param-filter>"
        "</C:prop-filter>",
    ],
    ids=["prop-unicode-casemap", "prop-wildcard-forbidden", "param-bogus-collation"],
)
async def test_i_query_006_unsupported_collation_rejected(
    bridge: CalDavWireBridge,
    prop_filter_xml: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-006: unsupported or wildcard collations return 403/409 <DAV:error><CALDAV:supported-collation/>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-col", "Test")
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            f'<C:comp-filter name="VEVENT">{prop_filter_xml}</C:comp-filter>'
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_text_match_collations",
            policy=spec_policy,
            operation={"kind": "unsupported_collation"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-006")
async def test_i_query_006_negate_condition_absent_property_does_not_match(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-006: prop-filter with negate-condition='yes' requires the property to exist (absent STATUS does not match)."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    confirmed = _make_component_ics(
        "VEVENT", "u-conf", "With Status", extra_lines="STATUS:CONFIRMED\r\n"
    )
    cancelled = _make_component_ics(
        "VEVENT", "u-canc", "Cancelled", extra_lines="STATUS:CANCELLED\r\n"
    )
    no_status = _make_component_ics("VEVENT", "u-none", "No Status Property")
    for href, body in [
        ("/work/confirmed.ics", confirmed),
        ("/work/cancelled.ics", cancelled),
        ("/work/no-status.ics", no_status),
    ]:
        assert (
            await bridge.request("PUT", href, headers=ICS_HEADERS, body=body)
        ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VEVENT">'
            '<C:prop-filter name="STATUS">'
            '<C:text-match collation="i;ascii-casemap" negate-condition="yes">cancelled</C:text-match>'
            "</C:prop-filter>"
            "</C:comp-filter>"
            "</C:comp-filter>"
        ),
    )
    assert (
        evaluate_raw(
            "query_text_match_collations",
            policy=spec_policy,
            operation={
                "kind": "collation_match",
                "expected_hrefs": ["/work/confirmed.ics"],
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


@pytest.mark.spec_invariant("I-QUERY-006")
async def test_i_query_006_collation_query_respects_acl_read_isolation(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-006: collation-filtered calendar-query respects DAV:read ACL across anonymous, non-owner, and granted roles."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/work/", headers=user_headers("alice")
        )
    ).status == 201
    for href, uid, summary in [
        ("/work/alpha.ics", "u-acl-a", "Alpha Secret"),
        ("/work/beta.ics", "u-acl-b", "Beta Secret"),
    ]:
        assert (
            await multi_user_bridge.request(
                "PUT",
                href,
                headers={**ICS_HEADERS, **user_headers("alice")},
                body=_make_ics(uid, summary),
            )
        ).status == 201

    query_body = _build_calendar_query_body(
        '<C:comp-filter name="VCALENDAR">'
        '<C:comp-filter name="VEVENT">'
        '<C:prop-filter name="SUMMARY">'
        '<C:text-match collation="i;ascii-casemap">alpha</C:text-match>'
        "</C:prop-filter>"
        "</C:comp-filter>"
        "</C:comp-filter>"
    )

    # Unauthenticated and ungranted non-owner denied without leaking hrefs
    anon_rep = await multi_user_bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=query_body,
    )
    assert anon_rep.status == 403
    assert b"alpha.ics" not in anon_rep.body

    bob_denied = await multi_user_bridge.request(
        "REPORT",
        "/work/",
        headers={
            "Depth": "1",
            "Content-Type": "application/xml",
            **user_headers("bob"),
        },
        body=query_body,
    )
    assert bob_denied.status == 403
    assert b"alpha.ics" not in bob_denied.body

    # Owner gets collation-filtered match
    alice_rep = await multi_user_bridge.request(
        "REPORT",
        "/work/",
        headers={
            "Depth": "1",
            "Content-Type": "application/xml",
            **user_headers("alice"),
        },
        body=query_body,
    )
    assert (
        evaluate_raw(
            "query_text_match_collations",
            policy=spec_policy,
            operation={
                "kind": "collation_match",
                "expected_hrefs": ["/work/alpha.ics"],
            },
            response={
                "status": alice_rep.status,
                "matched_hrefs": _extract_matched_hrefs(alice_rep.body)
                if alice_rep.status == 207
                else [],
            },
        )
        == []
    )

    # After alice grants DAV:read on /work/ and /work/alpha.ics to bob, bob gets collation-filtered match
    grant_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:"><D:ace>'
        b"<D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        b"</D:ace></D:acl>"
    )
    for target in ("/work/", "/work/alpha.ics"):
        assert (
            await multi_user_bridge.request(
                "ACL",
                target,
                headers={"Content-Type": "application/xml", **user_headers("alice")},
                body=grant_body,
            )
        ).status == 200

    bob_allowed = await multi_user_bridge.request(
        "REPORT",
        "/work/",
        headers={
            "Depth": "1",
            "Content-Type": "application/xml",
            **user_headers("bob"),
        },
        body=query_body,
    )
    assert (
        evaluate_raw(
            "query_text_match_collations",
            policy=spec_policy,
            operation={
                "kind": "collation_match",
                "expected_hrefs": ["/work/alpha.ics"],
            },
            response={
                "status": bob_allowed.status,
                "matched_hrefs": _extract_matched_hrefs(bob_allowed.body)
                if bob_allowed.status == 207
                else [],
            },
        )
        == []
    )


_I_QUERY_007_NY_VTZ = (
    "BEGIN:VCALENDAR\r\nPRODID:-//Spec//EN\r\nVERSION:2.0\r\n"
    "BEGIN:VTIMEZONE\r\nTZID:US-Eastern\r\n"
    "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"
    "TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\n"
    "TZNAME:Eastern Standard Time (US &amp; Canada)\r\nEND:STANDARD\r\n"
    "BEGIN:DAYLIGHT\r\nDTSTART:19700308T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"
    "TZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\n"
    "TZNAME:Eastern Daylight Time (US &amp; Canada)\r\nEND:DAYLIGHT\r\n"
    "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
)
_I_QUERY_007_TOKYO_VTZ = (
    "BEGIN:VCALENDAR\r\nPRODID:-//Spec//EN\r\nVERSION:2.0\r\n"
    "BEGIN:VTIMEZONE\r\nTZID:Asia/Tokyo\r\n"
    "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
    "TZOFFSETFROM:+0900\r\nTZOFFSETTO:+0900\r\nTZNAME:JST\r\n"
    "END:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n"
)


def _build_tz_query_body(filter_xml: str, extra_children: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" '
        'xmlns:X="urn:ext">'
        "<D:prop><D:getetag/></D:prop>"
        f"<C:filter>{filter_xml}</C:filter>"
        f"{extra_children}"
        "</C:calendar-query>"
    ).encode()


def _tz_query_resp(rep) -> dict[str, object]:
    return {
        "status": rep.status,
        "matched_hrefs": _extract_matched_hrefs(rep.body) if rep.status == 207 else [],
    }


@pytest.mark.spec_invariant("I-QUERY-007")
async def test_i_query_007_timezone_overrides_collection_tz_for_components_and_prop_filter(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-007: <CALDAV:timezone> overrides CALDAV:calendar-timezone for VEVENT, VTODO, VJOURNAL, DATE, and prop-filter."""
    mkcal = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{_I_QUERY_007_NY_VTZ}</C:calendar-timezone>"
        "</D:prop></D:set></C:mkcalendar>"
    ).encode()
    assert (
        await bridge.request(
            "MKCALENDAR",
            "/tzcal/",
            headers={"Content-Type": "application/xml"},
            body=mkcal,
        )
    ).status == 201

    # 2026-07-15 10:00-11:00 floating: JST=01:00-02:00Z, EDT=14:00-15:00Z.
    # DATE 2026-07-15: JST=2026-07-14T15:00Z..2026-07-15T15:00Z, EDT=2026-07-15T04:00Z..2026-07-16T04:00Z.
    fixtures = [
        (
            "/tzcal/ev-float.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
            b"BEGIN:VEVENT\r\nUID:ev-fl\r\nDTSTART:20260715T100000\r\n"
            b"DTEND:20260715T110000\r\nSUMMARY:FloatEv\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        (
            "/tzcal/ev-date.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
            b"BEGIN:VEVENT\r\nUID:ev-dt\r\nDTSTART;VALUE=DATE:20260715\r\n"
            b"SUMMARY:DateEv\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        (
            "/tzcal/ev-utc.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
            b"BEGIN:VEVENT\r\nUID:ev-utc\r\nDTSTART:20260715T140000Z\r\n"
            b"DTEND:20260715T150000Z\r\nSUMMARY:UtcEv\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        (
            "/tzcal/ev-rrule.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
            b"BEGIN:VEVENT\r\nUID:ev-rr\r\nDTSTART:20260714T100000\r\n"
            b"DTEND:20260714T110000\r\nRRULE:FREQ=DAILY;COUNT=3\r\n"
            b"SUMMARY:FloatingSeries\r\nEND:VEVENT\r\n"
            b"BEGIN:VEVENT\r\nUID:ev-rr\r\nRECURRENCE-ID:20260715T100000\r\n"
            b"DTSTART:20260715T190000\r\nDTEND:20260715T200000\r\n"
            b"SUMMARY:MovedOverride\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        (
            "/tzcal/todo-float.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
            b"BEGIN:VTODO\r\nUID:td-fl\r\nDTSTART:20260715T100000\r\n"
            b"DUE:20260715T110000\r\nSUMMARY:FloatTodo\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
        ),
        (
            "/tzcal/journal-date.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
            b"BEGIN:VJOURNAL\r\nUID:jn-dt\r\nDTSTART;VALUE=DATE:20260715\r\n"
            b"SUMMARY:DateJournal\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n",
        ),
    ]
    for href, body in fixtures:
        assert (
            await bridge.request("PUT", href, headers=ICS_HEADERS, body=body)
        ).status == 201

    jst_window = '<C:time-range start="20260715T003000Z" end="20260715T023000Z"/>'
    jst_override_window = (
        '<C:time-range start="20260715T100000Z" end="20260715T103000Z"/>'
    )
    edt_window = '<C:time-range start="20260715T140000Z" end="20260715T143000Z"/>'
    tokyo_tz_xml = f"<C:timezone>{_I_QUERY_007_TOKYO_VTZ}</C:timezone>"
    vevent_jst = f'<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">{jst_window}</C:comp-filter></C:comp-filter>'
    vevent_override = f'<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">{jst_override_window}</C:comp-filter></C:comp-filter>'
    vevent_edt = f'<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">{edt_window}</C:comp-filter></C:comp-filter>'
    # Under JST, ev-rrule's 2026-07-15 instance moved to 19:00 JST (10:00Z), leaving jst_window
    # and matching jst_override_window (alongside ev-date, which spans 2026-07-14T15Z..15T15Z in JST).
    # Under EDT fallback, ev-rrule's override is 23:00Z, so edt_window excludes it and override_window only hits ev-date.
    cases = [
        (vevent_jst, tokyo_tz_xml, ["/tzcal/ev-float.ics", "/tzcal/ev-date.ics"]),
        (
            vevent_jst,
            f"<C:timezone><![CDATA[{_I_QUERY_007_TOKYO_VTZ}]]></C:timezone>",
            ["/tzcal/ev-float.ics", "/tzcal/ev-date.ics"],
        ),
        (vevent_jst, "", []),
        (vevent_jst, "<X:timezone>ignored-foreign-ns</X:timezone>", []),
        (
            vevent_override,
            tokyo_tz_xml,
            ["/tzcal/ev-date.ics", "/tzcal/ev-rrule.ics"],
        ),
        (vevent_override, "", ["/tzcal/ev-date.ics"]),
        (
            vevent_edt,
            tokyo_tz_xml,
            ["/tzcal/ev-utc.ics", "/tzcal/ev-date.ics"],
        ),
        (
            vevent_edt,
            "",
            [
                "/tzcal/ev-float.ics",
                "/tzcal/ev-date.ics",
                "/tzcal/ev-utc.ics",
            ],
        ),
        (
            f'<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO">{jst_window}</C:comp-filter></C:comp-filter>',
            tokyo_tz_xml,
            ["/tzcal/todo-float.ics"],
        ),
        (
            f'<C:comp-filter name="VCALENDAR"><C:comp-filter name="VJOURNAL">{jst_window}</C:comp-filter></C:comp-filter>',
            tokyo_tz_xml,
            ["/tzcal/journal-date.ics"],
        ),
        (
            '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
            f'<C:prop-filter name="DTSTART">{jst_window}</C:prop-filter>'
            "</C:comp-filter></C:comp-filter>",
            tokyo_tz_xml,
            ["/tzcal/ev-float.ics", "/tzcal/ev-date.ics"],
        ),
    ]
    for filter_xml, extra, expected in cases:
        rep = await bridge.request(
            "REPORT",
            "/tzcal/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=_build_tz_query_body(filter_xml, extra),
        )
        assert (
            evaluate_raw(
                "query_calendar_timezone_override",
                policy=spec_policy,
                operation={
                    "kind": "timezone_query_resolution",
                    "expected_hrefs": expected,
                },
                response=_tz_query_resp(rep),
            )
            == []
        )

    # Leaf calendar object resource evaluates calendar-query against itself (RFC 4791 §7.8).
    leaf_rep = await bridge.request(
        "REPORT",
        "/tzcal/ev-float.ics",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_tz_query_body(vevent_jst, tokyo_tz_xml),
    )
    assert (
        evaluate_raw(
            "query_calendar_timezone_override",
            policy=spec_policy,
            operation={
                "kind": "timezone_query_resolution",
                "expected_hrefs": ["/tzcal/ev-float.ics"],
            },
            response=_tz_query_resp(leaf_rep),
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-007")
async def test_i_query_007_dst_transition_entity_encoding_and_whitespace(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-007: XML-entity-escaped DST VTIMEZONE with surrounding whitespace resolves spring-forward day."""
    assert (await bridge.request("MKCALENDAR", "/dstcal/")).status == 201
    # US-Eastern spring-forward 2026-03-08: 01:30 EST = 06:30Z; 03:30 EDT = 07:30Z.
    pre_dst = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:dst-pre\r\nDTSTART:20260308T013000\r\n"
        b"DTEND:20260308T014500\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    post_dst = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:dst-post\r\nDTSTART:20260308T033000\r\n"
        b"DTEND:20260308T034500\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    for href, body in [("/dstcal/pre.ics", pre_dst), ("/dstcal/post.ics", post_dst)]:
        assert (
            await bridge.request("PUT", href, headers=ICS_HEADERS, body=body)
        ).status == 201

    tz_xml = f"<C:timezone>\n  {_I_QUERY_007_NY_VTZ}  \n</C:timezone>"
    for tr_xml, expected in [
        (
            '<C:time-range start="20260308T061500Z" end="20260308T064500Z"/>',
            ["/dstcal/pre.ics"],
        ),
        ('<C:time-range start="20260308T051500Z" end="20260308T054500Z"/>', []),
        (
            '<C:time-range start="20260308T071500Z" end="20260308T074500Z"/>',
            ["/dstcal/post.ics"],
        ),
        ('<C:time-range start="20260308T081500Z" end="20260308T084500Z"/>', []),
    ]:
        rep = await bridge.request(
            "REPORT",
            "/dstcal/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=_build_tz_query_body(
                f'<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">{tr_xml}</C:comp-filter></C:comp-filter>',
                tz_xml,
            ),
        )
        assert (
            evaluate_raw(
                "query_calendar_timezone_override",
                policy=spec_policy,
                operation={
                    "kind": "timezone_query_resolution",
                    "expected_hrefs": expected,
                },
                response=_tz_query_resp(rep),
            )
            == []
        )


@pytest.mark.spec_invariant("I-QUERY-007")
@pytest.mark.parametrize(
    "tz_xml",
    [
        "<C:timezone/>",
        "<C:timezone>   </C:timezone>",
        "<C:timezone>NOT-ICALENDAR</C:timezone>",
        "<C:timezone>BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nEND:VCALENDAR\r\n</C:timezone>",
        "<C:timezone>BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nBEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n</C:timezone>",
        "<C:timezone>BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nBEGIN:VTIMEZONE\r\nTZID:A\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VTIMEZONE\r\nTZID:B\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n</C:timezone>",
        "<C:timezone>BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nBEGIN:VTIMEZONE\r\nTZID:A\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n</C:timezone>",
        "<C:timezone>BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n</C:timezone>",
    ],
    ids=[
        "empty",
        "whitespace",
        "garbage",
        "zero-components",
        "vevent-only",
        "two-vtimezones",
        "vtimezone-plus-vevent",
        "malformed-vtimezone",
    ],
)
@pytest.mark.parametrize("depth", ["0", "1"], ids=["depth-0", "depth-1"])
async def test_i_query_007_invalid_timezone_payload_returns_precondition_error(
    bridge: CalDavWireBridge,
    tz_xml: str,
    depth: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-007: invalid #PCDATA <CALDAV:timezone> fails with 403/409 <C:valid-calendar-data/> at Depth 0 and 1."""
    assert (await bridge.request("MKCALENDAR", "/tzerr/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/tzerr/",
        headers={"Depth": depth, "Content-Type": "application/xml"},
        body=_build_tz_query_body('<C:comp-filter name="VCALENDAR"/>', tz_xml),
    )
    assert (
        evaluate_raw(
            "query_calendar_timezone_override",
            policy=spec_policy,
            operation={"kind": "invalid_timezone"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-007")
async def test_i_query_007_depth_zero_valid_timezone_returns_empty_multistatus(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-007: Depth:0 with valid <CALDAV:timezone> returns empty 207 Multi-Status."""
    assert (await bridge.request("MKCALENDAR", "/tzd0/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/tzd0/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_tz_query_body(
            '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/></C:comp-filter>',
            f"<C:timezone>{_I_QUERY_007_TOKYO_VTZ}</C:timezone>",
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_timezone_override",
            policy=spec_policy,
            operation={"kind": "timezone_query_resolution", "expected_hrefs": []},
            response=_tz_query_resp(rep),
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-007")
@pytest.mark.parametrize(
    "tz_xml",
    [
        f"<C:timezone>{_I_QUERY_007_TOKYO_VTZ}</C:timezone><C:timezone>{_I_QUERY_007_NY_VTZ}</C:timezone>",
        "<C:timezone><X:nested/></C:timezone>",
    ],
    ids=["duplicate", "nested-xml"],
)
async def test_i_query_007_invalid_timezone_xml_structure_rejected(
    bridge: CalDavWireBridge,
    tz_xml: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-007: duplicate or nested-XML <CALDAV:timezone> is rejected with 400 or valid-calendar-data."""
    assert (await bridge.request("MKCALENDAR", "/tzxml/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/tzxml/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_tz_query_body('<C:comp-filter name="VCALENDAR"/>', tz_xml),
    )
    assert (
        evaluate_raw(
            "query_calendar_timezone_override",
            policy=spec_policy,
            operation={"kind": "invalid_timezone_xml"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-007")
@pytest.mark.parametrize(
    "tz_xml",
    [
        f"<C:timezone>{_I_QUERY_007_TOKYO_VTZ}</C:timezone>",
        "<C:timezone>INVALID</C:timezone>",
    ],
    ids=["valid-tz", "invalid-tz"],
)
async def test_i_query_007_ordinary_collection_rejects_supported_report(
    bridge: CalDavWireBridge, tz_xml: str
) -> None:
    """I-QUERY-007: ordinary MKCOL collection returns 403 <D:supported-report/> before timezone validation."""
    assert (await bridge.request("MKCOL", "/plain/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/plain/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_tz_query_body('<C:comp-filter name="VCALENDAR"/>', tz_xml),
    )
    assert rep.status == 403
    root = ET.fromstring(rep.body)
    assert root.tag == "{DAV:}error"
    assert root.find("{DAV:}supported-report") is not None


@pytest.mark.spec_invariant("I-QUERY-007")
async def test_i_query_007_timezone_query_acl_ordering_and_isolation(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-007: anonymous/non-owner invalid timezone gets need-privileges; partial read grant never leaks."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/tzacl/", headers=user_headers("alice")
        )
    ).status == 201
    floating_a = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:tz-a\r\nDTSTART:20260715T100000\r\n"
        b"DTEND:20260715T110000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    floating_b = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:tz-b\r\nDTSTART:20260715T100000\r\n"
        b"DTEND:20260715T110000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    for href, body in [("/tzacl/a.ics", floating_a), ("/tzacl/b.ics", floating_b)]:
        assert (
            await multi_user_bridge.request(
                "PUT", href, headers={**ICS_HEADERS, **user_headers("alice")}, body=body
            )
        ).status == 201

    bad_tz_body = _build_tz_query_body(
        '<C:comp-filter name="VCALENDAR"/>', "<C:timezone>INVALID</C:timezone>"
    )
    for hdrs in ({}, user_headers("bob")):
        denied = await multi_user_bridge.request(
            "REPORT",
            "/tzacl/",
            headers={"Depth": "1", "Content-Type": "application/xml", **hdrs},
            body=bad_tz_body,
        )
        assert denied.status == 403
        root = ET.fromstring(denied.body)
        assert root.find("{DAV:}need-privileges") is not None
        assert root.find("{urn:ietf:params:xml:ns:caldav}valid-calendar-data") is None

    grant_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:"><D:ace>'
        b"<D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        b"</D:ace></D:acl>"
    )
    for target in ("/tzacl/", "/tzacl/a.ics"):
        assert (
            await multi_user_bridge.request(
                "ACL",
                target,
                headers={"Content-Type": "application/xml", **user_headers("alice")},
                body=grant_body,
            )
        ).status == 200

    bob_rep = await multi_user_bridge.request(
        "REPORT",
        "/tzacl/",
        headers={
            "Depth": "1",
            "Content-Type": "application/xml",
            **user_headers("bob"),
        },
        body=_build_tz_query_body(
            '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
            '<C:time-range start="20260715T003000Z" end="20260715T023000Z"/>'
            "</C:comp-filter></C:comp-filter>",
            f"<C:timezone>{_I_QUERY_007_TOKYO_VTZ}</C:timezone>",
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_timezone_override",
            policy=spec_policy,
            operation={
                "kind": "timezone_query_resolution",
                "expected_hrefs": ["/tzacl/a.ics"],
            },
            response=_tz_query_resp(bob_rep),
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
        body=_build_calendar_query_body(filter_xml),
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
    invalid_body = _build_calendar_query_body(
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
            body=_build_calendar_query_body(x_filter),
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
            body=_build_calendar_query_body(filter_xml),
        )
        assert (
            evaluate_raw(
                "query_calendar_valid_filter_rules",
                policy=spec_policy,
                operation={"kind": "valid_filter", "expected_hrefs": expected},
                response={
                    "status": rep.status,
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
                    if rep.status == 207
                    else [],
                },
            )
            == []
        )


def _calendar_query_propstat_entries(body: bytes) -> list[dict[str, object]]:
    ms = parse_multistatus_verbatim(body)
    entries: list[dict[str, object]] = []
    for entry in ms.entries:
        ok_props: dict[str, str] = {}
        duplicate_ok_props: list[str] = []
        not_found_props: list[str] = []
        other_statuses: list[int | None] = []
        for ps in entry.propstats:
            code = parse_http_status_code(ps.status)
            if code == 200:
                for prop in ps.props:
                    if prop.tag in ok_props:
                        duplicate_ok_props.append(prop.tag)
                    else:
                        ok_props[prop.tag] = prop.text
            elif code == 404:
                for prop in ps.props:
                    not_found_props.append(prop.tag)
            else:
                other_statuses.append(code)
        entries.append(
            {
                "href": entry.href,
                "ok_props": ok_props,
                "duplicate_ok_props": duplicate_ok_props,
                "not_found_props": not_found_props,
                "other_propstat_statuses": other_statuses,
                "direct_statuses": list(entry.statuses),
            }
        )
    return entries


def _build_props_query_body(props_xml: str, *, comp_name: str = "VEVENT") -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" '
        'xmlns:X="urn:example">'
        f"<D:prop>{props_xml}</D:prop>"
        f'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="{comp_name}"/>'
        "</C:comp-filter></C:filter>"
        "</C:calendar-query>"
    ).encode()


@pytest.mark.spec_invariant("I-QUERY-009")
async def test_i_query_009_requested_live_dead_and_missing_props(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-009: calendar-query returns live/dead props (200), missing props (404), and deduped tags."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    vtodo_ics = _make_component_ics("VTODO", "u-todo-p", "TodoProps")
    vjournal_ics = _make_component_ics("VJOURNAL", "u-jour-p", "JournalProps")
    for href, body in (
        ("/work/ev.ics", _make_ics("u-prop", "Props")),
        ("/work/todo.ics", vtodo_ics),
        ("/work/journal.ics", vjournal_ics),
    ):
        assert (
            await bridge.request("PUT", href, headers=ICS_HEADERS, body=body)
        ).status == 201
    get = await bridge.request("GET", "/work/ev.ics")
    assert get.status == 200
    etag = get.header("ETag")
    assert etag is not None
    patch = await bridge.request(
        "PROPPATCH",
        "/work/ev.ics",
        headers={"Content-Type": "application/xml"},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example">'
            b"<D:set><D:prop><X:color>blue</X:color></D:prop></D:set>"
            b"</D:propertyupdate>"
        ),
    )
    assert patch.status == 207
    # RFC 4791 §9.6: CALDAV:calendar-data is not a WebDAV property and cannot be set via PROPPATCH.
    bad_shadow = await bridge.request(
        "PROPPATCH",
        "/work/ev.ics",
        headers={"Content-Type": "application/xml"},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:set><D:prop><C:calendar-data>SHADOWED</C:calendar-data></D:prop></D:set>"
            b"</D:propertyupdate>"
        ),
    )
    assert bad_shadow.status == 207
    shadow_ms = parse_multistatus_verbatim(bad_shadow.body)
    assert any(
        parse_http_status_code(ps.status) == 403
        for ps in shadow_ms.entries[0].propstats
    )

    mixed_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_props_query_body(
            "<D:getetag/><D:getetag/><C:calendar-data/><X:color/>"
            "<D:displayname/><X:missing/><X:missing/>"
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_requested_props",
            policy=spec_policy,
            operation={
                "expected_href": "/work/ev.ics",
                "expected_200_props": {
                    DAV_GETETAG: etag,
                    CALDAV_DATA: get.body.decode("utf-8").replace("\r\n", "\n"),
                    "{urn:example}color": "blue",
                },
                "expected_404_props": ["{DAV:}displayname", "{urn:example}missing"],
            },
            response={
                "status": mixed_rep.status,
                "entries": _calendar_query_propstat_entries(mixed_rep.body)
                if mixed_rep.status == 207
                else [],
            },
        )
        == []
    )

    missing_only_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_props_query_body("<X:missing/>"),
    )
    assert (
        evaluate_raw(
            "query_calendar_requested_props",
            policy=spec_policy,
            operation={
                "expected_href": "/work/ev.ics",
                "expected_200_props": {},
                "expected_404_props": ["{urn:example}missing"],
            },
            response={
                "status": missing_only_rep.status,
                "entries": _calendar_query_propstat_entries(missing_only_rep.body)
                if missing_only_rep.status == 207
                else [],
            },
        )
        == []
    )

    for comp_name, href in (
        ("VTODO", "/work/todo.ics"),
        ("VJOURNAL", "/work/journal.ics"),
    ):
        comp_get = await bridge.request("GET", href)
        comp_etag = comp_get.header("ETag")
        assert comp_get.status == 200 and comp_etag is not None
        comp_rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            body=_build_props_query_body(
                "<D:getetag/><X:missing/>", comp_name=comp_name
            ),
        )
        assert (
            evaluate_raw(
                "query_calendar_requested_props",
                policy=spec_policy,
                operation={
                    "expected_href": href,
                    "expected_200_props": {DAV_GETETAG: comp_etag},
                    "expected_404_props": ["{urn:example}missing"],
                },
                response={
                    "status": comp_rep.status,
                    "entries": _calendar_query_propstat_entries(comp_rep.body)
                    if comp_rep.status == 207
                    else [],
                },
            )
            == []
        )

    live_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=_build_props_query_body(
            "<D:getlastmodified/><D:resourcetype/><D:supported-report-set/>"
            "<D:lockdiscovery/><D:owner/><D:current-user-privilege-set/>"
        ),
    )
    assert live_rep.status == 207
    live_entries = _calendar_query_propstat_entries(live_rep.body)
    assert len(live_entries) == 1
    assert live_entries[0]["not_found_props"] == []
    live_ok = live_entries[0]["ok_props"]
    assert isinstance(live_ok, dict)
    assert set(live_ok) == {
        "{DAV:}getlastmodified",
        "{DAV:}resourcetype",
        "{DAV:}supported-report-set",
        "{DAV:}lockdiscovery",
        "{DAV:}owner",
        "{DAV:}current-user-privilege-set",
    }


@pytest.mark.spec_invariant("I-QUERY-009")
async def test_i_query_009_acl_denied_and_mixed_child_allow(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-QUERY-009 (security guard): DAV:acl denies anon/read-only/read-acl-only and filters mixed children."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/aclq/", headers=user_headers("alice")
        )
    ).status == 201
    for href, uid, summary in (
        ("/aclq/pub.ics", "u-pub", "Public"),
        ("/aclq/priv.ics", "u-priv", "Private"),
    ):
        assert (
            await multi_user_bridge.request(
                "PUT",
                href,
                headers={**ICS_HEADERS, **user_headers("alice")},
                body=_make_ics(uid, summary),
            )
        ).status == 201
    acl_query = _build_props_query_body("<D:acl/>")
    anon_denied = await multi_user_bridge.request(
        "REPORT",
        "/aclq/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=acl_query,
    )
    assert anon_denied.status == 403
    assert ET.fromstring(anon_denied.body).find("{DAV:}need-privileges") is not None

    for privs in (("<D:read/>",), ("<D:read-acl/>",)):
        grant = "".join(f"<D:privilege>{p}</D:privilege>" for p in privs)
        acl_body = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
            + f"<D:grant>{grant}</D:grant></D:ace></D:acl>".encode()
        )
        assert (
            await multi_user_bridge.request(
                "ACL",
                "/aclq/",
                headers={"Content-Type": "application/xml", **user_headers("alice")},
                body=acl_body,
            )
        ).status == 200
        denied = await multi_user_bridge.request(
            "REPORT",
            "/aclq/",
            headers={
                "Depth": "1",
                "Content-Type": "application/xml",
                **user_headers("bob"),
            },
            body=acl_query,
        )
        assert denied.status == 403
        assert ET.fromstring(denied.body).find("{DAV:}need-privileges") is not None
        assert b"Private" not in denied.body
        assert b"/aclq/priv.ics" not in denied.body

    acl_both = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege>"
        b"<D:privilege><D:read-acl/></D:privilege></D:grant></D:ace></D:acl>"
    )
    acl_read_only = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
    )
    for target, body in (
        ("/aclq/", acl_both),
        ("/aclq/pub.ics", acl_both),
        ("/aclq/priv.ics", acl_read_only),
    ):
        assert (
            await multi_user_bridge.request(
                "ACL",
                target,
                headers={"Content-Type": "application/xml", **user_headers("alice")},
                body=body,
            )
        ).status == 200
    allowed = await multi_user_bridge.request(
        "REPORT",
        "/aclq/",
        headers={
            "Depth": "1",
            "Content-Type": "application/xml",
            **user_headers("bob"),
        },
        body=acl_query,
    )
    assert allowed.status == 207
    assert b"Private" not in allowed.body
    assert b"/aclq/priv.ics" not in allowed.body
    allowed_entries = _calendar_query_propstat_entries(allowed.body)
    assert [e["href"] for e in allowed_entries] == ["/aclq/pub.ics"]
    assert allowed_entries[0]["not_found_props"] == []
    allowed_ok = allowed_entries[0]["ok_props"]
    assert isinstance(allowed_ok, dict)
    assert list(allowed_ok) == ["{DAV:}acl"]


@pytest.mark.spec_invariant("I-QUERY-010")
@pytest.mark.parametrize(
    ("target", "op_kind"),
    [
        ("/srs/", "supported_report_set_collection"),
        ("/srs/ev.ics", "supported_report_set_resource"),
    ],
    ids=["calendar-collection", "calendar-object-resource"],
)
async def test_i_query_010_supported_report_set_by_target(
    bridge: CalDavWireBridge,
    target: str,
    op_kind: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-010: calendar collections and leaf resources advertise exact supported reports without duplicates."""
    assert (await bridge.request("MKCALENDAR", "/srs/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/srs/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-srs", "SRS")
        )
    ).status == 201
    rep = await bridge.request(
        "PROPFIND",
        target,
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:supported-report-set/></D:prop></D:propfind>'
        ),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)
    assert len(ms.entries) == 1
    assert len(ms.entries[0].propstats) == 1
    assert parse_http_status_code(ms.entries[0].propstats[0].status) == 200
    srs_props = ms.entries[0].propstats[0].props_by_tag("{DAV:}supported-report-set")
    assert len(srs_props) == 1
    srs_el = ET.fromstring(srs_props[0].xml)
    reports = [
        rep_child.tag
        for sr in srs_el.findall("{DAV:}supported-report")
        for rep_el in sr.findall("{DAV:}report")
        for rep_child in rep_el
    ]
    assert (
        evaluate_raw(
            "query_report_advertisement_and_ordinary_collections",
            policy=spec_policy,
            operation={"kind": op_kind},
            response={"status": rep.status, "supported_reports": reports},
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
            "PUT", "/lcq/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-lcq", "Leaf")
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
                response=_tz_query_resp(rep),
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
    ics = _make_ics("u-lmg", "LeafMG")
    put_rep = await bridge.request("PUT", "/lmg/ev.ics", headers=ICS_HEADERS, body=ics)
    assert put_rep.status == 201
    etag = put_rep.header("ETag")
    assert etag is not None
    rep = await bridge.request(
        "REPORT",
        "/lmg/ev.ics",
        headers={"Content-Type": "application/xml", **depth_headers},
        body=_build_multiget_body(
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
            response=_tz_query_resp(rep),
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
                "entries": [_multiget_ok_entry_dict(e) for e in ms.entries],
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
            "PUT", "/lmgbad/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-b", "B")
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


@pytest.mark.spec_invariant("I-QUERY-010")
@pytest.mark.parametrize(
    "target",
    [
        "/",
        "/principals",
        "/principals/",
        "/principals/user",
        "/principals/user/",
        "/plain",
        "/plain/",
    ],
    ids=[
        "root",
        "principals-noslash",
        "principals",
        "principal-user-noslash",
        "principal-user",
        "ordinary-noslash",
        "ordinary-mkcol",
    ],
)
@pytest.mark.parametrize(
    ("report_kind", "depth"),
    [
        ("calendar-query", "0"),
        ("calendar-query", "1"),
        ("calendar-query", "infinity"),
        ("calendar-multiget", "0"),
        ("calendar-multiget", "1"),
        ("calendar-multiget", "infinity"),
        ("sync-collection", "0"),
    ],
)
async def test_i_query_010_ordinary_and_root_reject_calendar_reports(
    bridge: CalDavWireBridge,
    target: str,
    report_kind: str,
    depth: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-010: root, /principals/, mapped principals, and ordinary collections return 403 supported-report."""
    assert (await bridge.request("MKCOL", "/plain/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/secret/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/secret/ev.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-sec", "Secret"),
        )
    ).status == 201
    bodies = {
        "calendar-query": (
            b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            b"</C:calendar-query>"
        ),
        "calendar-multiget": _build_multiget_body(
            ["/secret/ev.ics"], props=["<D:getetag/>", "<C:calendar-data/>"]
        ),
        "sync-collection": (
            b'<D:sync-collection xmlns:D="DAV:">'
            b"<D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
            b"</D:sync-collection>"
        ),
    }
    rep = await bridge.request(
        "REPORT",
        target,
        headers={"Depth": depth, "Content-Type": "application/xml"},
        body=bodies[report_kind],
    )
    assert (
        evaluate_raw(
            "query_report_advertisement_and_ordinary_collections",
            policy=spec_policy,
            operation={"kind": "ordinary_collection_report"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )
    assert b"Secret" not in rep.body


@pytest.mark.spec_invariant("I-QUERY-010")
async def test_i_query_010_unmapped_targets_and_acl_roles(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-QUERY-010: unmapped targets return 404 for owners; ACL denials and partial grants enforce privileges."""
    alice_hdrs = user_headers("alice")
    bob_hdrs = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/aclrep/", headers=alice_hdrs)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/aclrep/ev.ics",
            headers={**ICS_HEADERS, **alice_hdrs},
            body=_make_ics("u-aclrep", "Private"),
        )
    ).status == 201
    cq_body = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )
    cq_acl_body = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><D:getetag/><D:acl/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )
    mg_body = _build_multiget_body(
        ["/aclrep/ev.ics"], props=["<D:getetag/>", "<C:calendar-data/>"]
    )
    for missing in ("/missing/ev.ics", "/principals/missing/"):
        assert (
            await multi_user_bridge.request(
                "REPORT",
                missing,
                headers={"Content-Type": "application/xml", **alice_hdrs},
                body=cq_body,
            )
        ).status == 404

    for target, body in (
        ("/aclrep/ev.ics", cq_body),
        ("/aclrep/ev.ics", mg_body),
        ("/", cq_body),
        ("/", mg_body),
    ):
        for hdrs in ({}, bob_hdrs):
            denied = await multi_user_bridge.request(
                "REPORT",
                target,
                headers={"Content-Type": "application/xml", **hdrs},
                body=body,
            )
            assert denied.status == 403
            root = ET.fromstring(denied.body)
            assert root.find("{DAV:}need-privileges") is not None
            assert root.find("{DAV:}supported-report") is None
            assert b"Private" not in denied.body

    def _acl_xml(priv: str) -> bytes:
        return (
            '<D:acl xmlns:D="DAV:">'
            "<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
            "<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            "<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
            f"<D:grant><D:privilege><D:{priv}/></D:privilege></D:grant></D:ace>"
            "</D:acl>"
        ).encode()

    # Grant Bob DAV:read on '/' -> still 403 supported-report (not need-privileges).
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/",
            headers={"Content-Type": "application/xml", **alice_hdrs},
            body=_acl_xml("read"),
        )
    ).status == 200
    bob_root = await multi_user_bridge.request(
        "REPORT",
        "/",
        headers={"Content-Type": "application/xml", **bob_hdrs},
        body=cq_body,
    )
    assert bob_root.status == 403
    assert ET.fromstring(bob_root.body).find("{DAV:}supported-report") is not None

    # Grant Bob DAV:read only on leaf -> 207 for getetag, 403 need-privileges for DAV:acl.
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/aclrep/ev.ics",
            headers={"Content-Type": "application/xml", **alice_hdrs},
            body=_acl_xml("read"),
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "REPORT",
            "/aclrep/ev.ics",
            headers={"Content-Type": "application/xml", **bob_hdrs},
            body=cq_body,
        )
    ).status == 207
    bob_read_acl = await multi_user_bridge.request(
        "REPORT",
        "/aclrep/ev.ics",
        headers={"Content-Type": "application/xml", **bob_hdrs},
        body=cq_acl_body,
    )
    assert bob_read_acl.status == 403
    assert ET.fromstring(bob_read_acl.body).find("{DAV:}need-privileges") is not None

    # Grant Bob DAV:read-acl only on leaf -> 403 need-privileges (DAV:read still required).
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/aclrep/ev.ics",
            headers={"Content-Type": "application/xml", **alice_hdrs},
            body=_acl_xml("read-acl"),
        )
    ).status == 200
    bob_acl_only = await multi_user_bridge.request(
        "REPORT",
        "/aclrep/ev.ics",
        headers={"Content-Type": "application/xml", **bob_hdrs},
        body=cq_acl_body,
    )
    assert bob_acl_only.status == 403
    assert ET.fromstring(bob_acl_only.body).find("{DAV:}need-privileges") is not None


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
            body=_build_calendar_query_body(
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
                    "matched_hrefs": _extract_matched_hrefs(rep.body)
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

    ny_tz_xml = f"<C:timezone>{_I_QUERY_007_NY_VTZ}</C:timezone>"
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
            body=_build_tz_query_body(filter_xml, extra_xml),
        )
        assert (
            evaluate_raw(
                "query_calendar_time_range_semantics",
                policy=spec_policy,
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


_SUPPORTED_COLLATION_SET_TAG = "{urn:ietf:params:xml:ns:caldav}supported-collation-set"
_SUPPORTED_COLLATION_TAG = "{urn:ietf:params:xml:ns:caldav}supported-collation"
_CANNOT_MODIFY_PROTECTED_TAG = "{DAV:}cannot-modify-protected-property"
_NEED_PRIVILEGES_TAG = "{DAV:}need-privileges"
_SCS_PROPFIND_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:prop><C:supported-collation-set/></D:prop></D:propfind>"
)


def _parse_supported_collation_set(
    prop_xml: str,
) -> tuple[list[str], list[str], dict[str, str]]:
    """Extract raw `<C:supported-collation>` texts without stripping whitespace."""
    root = ET.fromstring(prop_xml)
    collations: list[str] = []
    invalid: list[str] = []
    if root.text and root.text.strip():
        invalid.append("#text")
    for child in root:
        if child.tag != _SUPPORTED_COLLATION_TAG or len(child) > 0 or child.attrib:
            invalid.append(child.tag)
        else:
            collations.append(child.text if child.text is not None else "")
        if child.tail and child.tail.strip():
            invalid.append("#tail")
    return collations, invalid, dict(root.attrib)


def _extract_prop_entry(
    entry: VerbatimMultiStatusEntry, clark_tag: str
) -> tuple[int, str, list[str]]:
    found: list[tuple[int, str, list[str]]] = []
    for ps in entry.propstats:
        code = parse_http_status_code(ps.status)
        assert code is not None
        matches = ps.props_by_tag(clark_tag)
        errors = [
            child.tag for err_xml in ps.errors for child in ET.fromstring(err_xml)
        ]
        found.extend((code, prop.xml, errors) for prop in matches)
    assert len(found) == 1, f"Expected exactly 1 {clark_tag!r} entry, got {len(found)}"
    return found[0]


def _prop_200_tags(entry: VerbatimMultiStatusEntry) -> list[str]:
    return [
        prop.tag
        for ps in entry.propstats
        if parse_http_status_code(ps.status) == 200
        for prop in ps.props
    ]


@pytest.mark.spec_invariant("I-QUERY-011")
@pytest.mark.parametrize(
    "target_path", ["/cal/", "/cal/ev.ics"], ids=["calendar", "resource"]
)
async def test_i_query_011_supported_collation_set_advertised(
    bridge: CalDavWireBridge,
    target_path: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-011: calendars and calendar object resources advertise i;ascii-casemap and i;octet."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers=ICS_HEADERS,
            body=_make_ics("coll-ev@example.com", "CollationEvent"),
        )
    ).status == 201

    resp = await bridge.request(
        "PROPFIND",
        target_path,
        headers={"Depth": "0", **XML_HEADERS},
        body=_SCS_PROPFIND_BODY,
    )
    entries = parse_multistatus_verbatim(resp.body).entries
    assert len(entries) == 1
    prop_status, prop_xml, _ = _extract_prop_entry(
        entries[0], _SUPPORTED_COLLATION_SET_TAG
    )
    collations, invalid, root_attrs = _parse_supported_collation_set(prop_xml)
    assert (
        evaluate_raw(
            "query_supported_collation_set",
            policy=spec_policy,
            operation={
                "kind": "collation_set_prop",
                "supports_text_match_report": True,
            },
            response={
                "status": resp.status,
                "prop_status": prop_status,
                "collations": collations,
                "invalid_children": invalid,
                "root_attrs": root_attrs,
            },
        )
        == []
    )
    # RFC 4791 §7.5.1 defines a set; this pins icaldav's deterministic ordering.
    assert collations == ["i;ascii-casemap", "i;octet"]


@pytest.mark.spec_invariant("I-QUERY-011")
@pytest.mark.parametrize(
    "target_path",
    ["/", "/principals/", "/principals/user/", "/ordinary/"],
    ids=["root", "principals", "principal", "ordinary"],
)
async def test_i_query_011_non_text_match_resources(
    bridge: CalDavWireBridge,
    target_path: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-011: non-text-matching resources omit supported-collation-set (404)."""
    assert (await bridge.request("MKCOL", "/ordinary/")).status == 201

    resp = await bridge.request(
        "PROPFIND",
        target_path,
        headers={"Depth": "0", **XML_HEADERS},
        body=_SCS_PROPFIND_BODY,
    )
    entries = parse_multistatus_verbatim(resp.body).entries
    assert len(entries) == 1
    prop_status, _, _ = _extract_prop_entry(entries[0], _SUPPORTED_COLLATION_SET_TAG)
    assert (
        evaluate_raw(
            "query_supported_collation_set",
            policy=spec_policy,
            operation={
                "kind": "collation_set_prop",
                "supports_text_match_report": False,
            },
            response={"status": resp.status, "prop_status": prop_status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-011")
async def test_i_query_011_depth_one_allprop_include_propname_and_report_prop(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-011: Depth:1, unmapped 404, bare/empty allprop exclusion, allprop+include, propname, and calendar-query prop."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers=ICS_HEADERS,
            body=_make_ics("coll-d1@example.com", "DepthOne"),
        )
    ).status == 201
    missing = await bridge.request(
        "PROPFIND",
        "/missing/",
        headers={"Depth": "0", **XML_HEADERS},
        body=_SCS_PROPFIND_BODY,
    )
    assert missing.status == 404

    d1_resp = await bridge.request(
        "PROPFIND",
        "/cal/",
        headers={"Depth": "1", **XML_HEADERS},
        body=_SCS_PROPFIND_BODY,
    )
    d1_by_href = {e.href: e for e in parse_multistatus_verbatim(d1_resp.body).entries}
    assert set(d1_by_href) == {"/cal/", "/cal/ev.ics"}
    for href in ("/cal/", "/cal/ev.ics"):
        p_st, p_xml, _ = _extract_prop_entry(
            d1_by_href[href], _SUPPORTED_COLLATION_SET_TAG
        )
        collations, invalid, root_attrs = _parse_supported_collation_set(p_xml)
        assert (
            evaluate_raw(
                "query_supported_collation_set",
                policy=spec_policy,
                operation={
                    "kind": "collation_set_prop",
                    "supports_text_match_report": True,
                },
                response={
                    "status": d1_resp.status,
                    "prop_status": p_st,
                    "collations": collations,
                    "invalid_children": invalid,
                    "root_attrs": root_attrs,
                },
            )
            == []
        )

    bare_allprop = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
    )
    inc_allprop = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:allprop/><D:include><C:supported-collation-set/></D:include>"
        b"</D:propfind>"
    )
    propname_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
    )
    for target in ("/cal/", "/cal/ev.ics"):
        for req_body in (b"", bare_allprop):
            r = await bridge.request(
                "PROPFIND",
                target,
                headers={"Depth": "0", **XML_HEADERS},
                body=req_body,
            )
            tags = _prop_200_tags(parse_multistatus_verbatim(r.body).entries[0])
            assert (
                evaluate_raw(
                    "query_supported_collation_set",
                    policy=spec_policy,
                    operation={
                        "kind": "allprop_exclusion",
                        "bare_allprop": True,
                        "prop_tag": _SUPPORTED_COLLATION_SET_TAG,
                    },
                    response={"status": r.status, "returned_200_tags": tags},
                )
                == []
            )
        inc_r = await bridge.request(
            "PROPFIND", target, headers={"Depth": "0", **XML_HEADERS}, body=inc_allprop
        )
        inc_tags = _prop_200_tags(parse_multistatus_verbatim(inc_r.body).entries[0])
        assert (
            evaluate_raw(
                "query_supported_collation_set",
                policy=spec_policy,
                operation={
                    "kind": "allprop_exclusion",
                    "bare_allprop": False,
                    "prop_tag": _SUPPORTED_COLLATION_SET_TAG,
                },
                response={"status": inc_r.status, "returned_200_tags": inc_tags},
            )
            == []
        )
        pn_r = await bridge.request(
            "PROPFIND",
            target,
            headers={"Depth": "0", **XML_HEADERS},
            body=propname_body,
        )
        pn_tags = _prop_200_tags(parse_multistatus_verbatim(pn_r.body).entries[0])
        assert (
            evaluate_raw(
                "query_supported_collation_set",
                policy=spec_policy,
                operation={
                    "kind": "propname",
                    "supports_text_match_report": True,
                    "prop_tag": _SUPPORTED_COLLATION_SET_TAG,
                },
                response={"status": pn_r.status, "returned_200_tags": pn_tags},
            )
            == []
        )

    # calendar-query requesting <C:supported-collation-set/> returns the same valid set on matched leaf.
    q_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><C:supported-collation-set/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/>'
        b"</C:comp-filter></C:filter></C:calendar-query>"
    )
    q_resp = await bridge.request(
        "REPORT", "/cal/", headers={"Depth": "1", **XML_HEADERS}, body=q_body
    )
    q_entries = parse_multistatus_verbatim(q_resp.body).entries
    assert len(q_entries) == 1
    q_st, q_xml, _ = _extract_prop_entry(q_entries[0], _SUPPORTED_COLLATION_SET_TAG)
    q_collations, q_invalid, q_attrs = _parse_supported_collation_set(q_xml)
    assert (
        evaluate_raw(
            "query_supported_collation_set",
            policy=spec_policy,
            operation={
                "kind": "collation_set_prop",
                "supports_text_match_report": True,
            },
            response={
                "status": q_resp.status,
                "prop_status": q_st,
                "collations": q_collations,
                "invalid_children": q_invalid,
                "root_attrs": q_attrs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-011")
@pytest.mark.parametrize(
    ("target", "expected_after_status"),
    [("/cal/", 200), ("/cal/ev.ics", 200), ("/ordinary/", 404)],
    ids=["calendar", "resource", "ordinary"],
)
async def test_i_query_011_protected_against_proppatch(
    bridge: CalDavWireBridge,
    target: str,
    expected_after_status: int,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-011: protected against PROPPATCH set/remove across calendar, resource, and ordinary collections."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCOL", "/ordinary/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers=ICS_HEADERS,
            body=_make_ics("coll-prot@example.com", "Protected"),
        )
    ).status == 201

    set_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:supported-collation-set>"
        b"<C:supported-collation>i;custom</C:supported-collation>"
        b"</C:supported-collation-set></D:prop></D:set></D:propertyupdate>"
    )
    rm_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:remove><D:prop><C:supported-collation-set/></D:prop></D:remove>"
        b"</D:propertyupdate>"
    )
    for patch_body in (set_xml, rm_xml):
        patch_resp = await bridge.request(
            "PROPPATCH", target, headers=XML_HEADERS, body=patch_body
        )
        p_status, _, p_errs = _extract_prop_entry(
            parse_multistatus_verbatim(patch_resp.body).entries[0],
            _SUPPORTED_COLLATION_SET_TAG,
        )
        after_resp = await bridge.request(
            "PROPFIND",
            target,
            headers={"Depth": "0", **XML_HEADERS},
            body=_SCS_PROPFIND_BODY,
        )
        after_status, after_xml, _ = _extract_prop_entry(
            parse_multistatus_verbatim(after_resp.body).entries[0],
            _SUPPORTED_COLLATION_SET_TAG,
        )
        unchanged = after_status == expected_after_status and (
            after_status == 404
            or _parse_supported_collation_set(after_xml)[0]
            == ["i;ascii-casemap", "i;octet"]
        )
        assert (
            evaluate_raw(
                "query_supported_collation_set",
                policy=spec_policy,
                operation={
                    "kind": "protected_property_rejection",
                    "property_tag": _SUPPORTED_COLLATION_SET_TAG,
                },
                response={
                    "status": patch_resp.status,
                    "prop_status": p_status,
                    "error_conditions": p_errs,
                },
                after={"unchanged": unchanged},
            )
            == []
        )
        # Pin icaldav's exact RFC 4918 §9.2.1 SHOULD precondition code.
        assert p_errs == [_CANNOT_MODIFY_PROTECTED_TAG]


@pytest.mark.spec_invariant("I-QUERY-011")
async def test_i_query_011_mkcalendar_rejects_supported_collation_set(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-011: MKCALENDAR rejects setting protected supported-collation-set without creating collection."""
    mk_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:supported-collation-set>"
        b"<C:supported-collation>i;ascii-casemap</C:supported-collation>"
        b"</C:supported-collation-set></D:prop></D:set></C:mkcalendar>"
    )
    mk_resp = await bridge.request(
        "MKCALENDAR", "/blocked/", headers=XML_HEADERS, body=mk_body
    )
    mk_status, _, mk_errs = _extract_prop_entry(
        parse_multistatus_verbatim(mk_resp.body).entries[0],
        _SUPPORTED_COLLATION_SET_TAG,
    )
    probe = await bridge.request("PROPFIND", "/blocked/", headers={"Depth": "0"})
    assert (
        evaluate_raw(
            "query_supported_collation_set",
            policy=spec_policy,
            operation={
                "kind": "protected_property_rejection",
                "property_tag": _SUPPORTED_COLLATION_SET_TAG,
            },
            response={
                "status": mk_resp.status,
                "prop_status": mk_status,
                "error_conditions": mk_errs,
            },
            after={"unchanged": probe.status == 404},
        )
        == []
    )
    assert mk_errs == [_CANNOT_MODIFY_PROTECTED_TAG]


@pytest.mark.spec_invariant("I-QUERY-011")
async def test_i_query_011_acl_and_text_match_consistency(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-011: enforces DAV:read/write-properties ACL roles and matches text-match collations."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**user_headers("alice"), **ICS_HEADERS},
            body=_make_ics("coll-acl@example.com", "Alpha"),
        )
    ).status == 201

    # Anonymous and ungranted non-owner are denied on both collection and resource.
    for target in ("/cal/", "/cal/ev.ics"):
        for headers in ({}, user_headers("bob")):
            denied = await multi_user_bridge.request(
                "PROPFIND",
                target,
                headers={"Depth": "0", **XML_HEADERS, **headers},
                body=_SCS_PROPFIND_BODY,
            )
            assert denied.status == 403
            assert extract_dav_error_tag(denied.body) == _NEED_PRIVILEGES_TAG

    acl_read = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    for target in ("/cal/", "/cal/ev.ics"):
        assert (
            await multi_user_bridge.request(
                "ACL",
                target,
                headers={**user_headers("alice"), **XML_HEADERS},
                body=acl_read,
            )
        ).status == 200

    # Owner alice and DAV:read-granted bob can read both targets; bob cannot PROPPATCH /cal/.
    collations: list[str] = []
    for target in ("/cal/", "/cal/ev.ics"):
        for user in ("alice", "bob"):
            pf = await multi_user_bridge.request(
                "PROPFIND",
                target,
                headers={"Depth": "0", **XML_HEADERS, **user_headers(user)},
                body=_SCS_PROPFIND_BODY,
            )
            p_st, p_xml, _ = _extract_prop_entry(
                parse_multistatus_verbatim(pf.body).entries[0],
                _SUPPORTED_COLLATION_SET_TAG,
            )
            collations, invalid, root_attrs = _parse_supported_collation_set(p_xml)
            assert (
                evaluate_raw(
                    "query_supported_collation_set",
                    policy=spec_policy,
                    operation={
                        "kind": "collation_set_prop",
                        "supports_text_match_report": True,
                    },
                    response={
                        "status": pf.status,
                        "prop_status": p_st,
                        "collations": collations,
                        "invalid_children": invalid,
                        "root_attrs": root_attrs,
                    },
                )
                == []
            )

    denied_patch = await multi_user_bridge.request(
        "PROPPATCH",
        "/cal/",
        headers={**XML_HEADERS, **user_headers("bob")},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:remove><D:prop><C:supported-collation-set/></D:prop></D:remove>"
            b"</D:propertyupdate>"
        ),
    )
    assert denied_patch.status == 403
    assert extract_dav_error_tag(denied_patch.body) == _NEED_PRIVILEGES_TAG

    # Explicit deny ACE blocks bob even when followed by a grant ACE.
    acl_deny = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/",
            headers={**user_headers("alice"), **XML_HEADERS},
            body=acl_deny,
        )
    ).status == 200
    bob_denied = await multi_user_bridge.request(
        "PROPFIND",
        "/cal/",
        headers={"Depth": "0", **XML_HEADERS, **user_headers("bob")},
        body=_SCS_PROPFIND_BODY,
    )
    assert bob_denied.status == 403
    assert extract_dav_error_tag(bob_denied.body) == _NEED_PRIVILEGES_TAG

    for collation in collations:
        q_ok = _build_calendar_query_body(
            '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
            f'<C:prop-filter name="SUMMARY"><C:text-match collation="{collation}">Alpha</C:text-match></C:prop-filter>'
            "</C:comp-filter></C:comp-filter>"
        )
        rep_ok = await multi_user_bridge.request(
            "REPORT",
            "/cal/",
            headers={"Depth": "1", **XML_HEADERS, **user_headers("alice")},
            body=q_ok,
        )
        assert rep_ok.status == 207
        assert (
            evaluate_raw(
                "query_text_match_collations",
                policy=spec_policy,
                operation={
                    "kind": "collation_match",
                    "expected_hrefs": ["/cal/ev.ics"],
                },
                response={
                    "status": rep_ok.status,
                    "matched_hrefs": _extract_matched_hrefs(rep_ok.body),
                },
            )
            == []
        )
    q_bad = _build_calendar_query_body(
        '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        '<C:prop-filter name="SUMMARY"><C:text-match collation="i;unicode-casemap">Alpha</C:text-match></C:prop-filter>'
        "</C:comp-filter></C:comp-filter>"
    )
    rep_bad = await multi_user_bridge.request(
        "REPORT",
        "/cal/",
        headers={"Depth": "1", **XML_HEADERS, **user_headers("alice")},
        body=q_bad,
    )
    assert (
        evaluate_raw(
            "query_text_match_collations",
            policy=spec_policy,
            operation={"kind": "unsupported_collation"},
            response={"status": rep_bad.status, "body": rep_bad.body},
        )
        == []
    )


def _unfold_ics_lines(ics_text: str) -> list[str]:
    """Minimal clean-room RFC 5545 line unfolder without repairing values."""
    lines: list[str] = []
    for raw in ics_text.replace("\r\n", "\n").split("\n"):
        if raw.startswith((" ", "\t")) and lines:
            lines[-1] += raw[1:]
        elif raw:
            lines.append(raw)
    return lines


def _split_quoted(text: str, sep: str) -> list[str]:
    """Split `text` on `sep` outside double-quoted segments."""
    parts: list[str] = []
    buf: list[str] = []
    in_quote = False
    for ch in text:
        if ch == '"':
            in_quote = not in_quote
            buf.append(ch)
        elif ch == sep and not in_quote:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def _split_head_and_value(line: str) -> tuple[str, str]:
    """Split an iCalendar content line at the first unquoted colon."""
    in_quote = False
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quote = not in_quote
        elif ch == ":" and not in_quote:
            return line[:idx], line[idx + 1 :]
    raise AssertionError(f"iCalendar content line missing unquoted ':': {line!r}")


def _split_ics_params(head: str) -> tuple[str, dict[str, list[str]]]:
    """Split `NAME;P=V1,V2` into uppercase name and parameter map without silent overwrites."""
    parts = _split_quoted(head, ";")
    params: dict[str, list[str]] = {}
    for seg in parts[1:]:
        pname, pval = seg.split("=", 1)
        key = pname.upper()
        assert key not in params, f"Duplicate iCalendar parameter {key!r} in {head!r}"
        params[key] = [v.strip('"') for v in _split_quoted(pval, ",")]
    return parts[0].upper(), params


def _parse_ics_tree(ics_text: str) -> dict[str, object] | None:
    """Parse raw `<C:calendar-data>` text into a clean-room component tree."""
    if not ics_text:
        return None
    stack: list[dict[str, object]] = []
    root: dict[str, object] | None = None
    for line in _unfold_ics_lines(ics_text):
        upper = line.upper()
        if upper.startswith("BEGIN:"):
            node: dict[str, object] = {
                "name": line.split(":", 1)[1].upper(),
                "properties": [],
                "components": [],
            }
            if stack:
                comps = stack[-1]["components"]
                assert isinstance(comps, list)
                comps.append(node)
            stack.append(node)
        elif upper.startswith("END:"):
            finished = stack.pop()
            if not stack:
                root = finished
        else:
            head, val = _split_head_and_value(line)
            pname, params = _split_ics_params(head)
            props = stack[-1]["properties"]
            assert isinstance(props, list)
            props.append([pname, params, val])
    return root


def _missing_colon_novalue_lines(ics_text: str, names: set[str]) -> list[str]:
    """Return raw lines for `names` that do not end with ':' (RFC 4791 §9.6.4)."""
    missing: list[str] = []
    for line in _unfold_ics_lines(ics_text):
        head, _ = _split_head_and_value(line)
        pname = head.split(";", 1)[0].upper()
        if pname in names and not line.endswith(":"):
            missing.append(line)
    return missing


def _extract_single_calendar_data(
    body: bytes, *, expected_etag: str | None = None
) -> str:
    ms = parse_multistatus_verbatim(body)
    assert len(ms.entries) == 1
    found_ics: str | None = None
    seen_etag = False
    for ps in ms.entries[0].propstats:
        if parse_http_status_code(ps.status) != 200:
            continue
        for prop in ps.props:
            if prop.tag == CALDAV_DATA:
                assert (
                    found_ics is None
                ), "Duplicate CALDAV:calendar-data in 200 propstat"
                found_ics = prop.text
            elif expected_etag is not None and prop.tag == DAV_GETETAG:
                assert not seen_etag, "Duplicate DAV:getetag in 200 propstat"
                assert prop.text == expected_etag
                seen_etag = True
    assert found_ics is not None, "200 propstat missing CALDAV:calendar-data"
    assert (
        expected_etag is None or seen_etag
    ), "200 propstat missing expected DAV:getetag"
    return found_ics


def _unique_prop_map(
    props: list[object],
) -> dict[str, tuple[dict[str, list[str]], str]]:
    """Build a property map failing loudly on duplicate property names."""
    mapping: dict[str, tuple[dict[str, list[str]], str]] = {}
    for entry in props:
        assert isinstance(entry, list) and len(entry) == 3
        pname, params, val = str(entry[0]), entry[1], str(entry[2])
        assert isinstance(params, dict)
        assert pname not in mapping, f"Duplicate property {pname!r} in component"
        mapping[pname] = (params, val)
    return mapping


def _summarize_expanded_component(comp: dict[str, object]) -> dict[str, object]:
    props = comp["properties"]
    assert isinstance(props, list)
    forbidden = {"RRULE", "RDATE", "EXDATE", "EXRULE"}
    temporal = {
        "DTSTART",
        "DTEND",
        "DUE",
        "RECURRENCE-ID",
        "COMPLETED",
        "CREATED",
        "DTSTAMP",
        "LAST-MODIFIED",
    }
    single_map = _unique_prop_map(props)
    tprops = [p for p in props if p[0] in temporal]
    vd_flags = [
        "DATE" in (str(v).upper() for v in p[1].get("VALUE", [])) for p in tprops
    ]
    return {
        "comp": comp["name"],
        "dtstart": single_map["DTSTART"][1] if "DTSTART" in single_map else None,
        "summary": single_map["SUMMARY"][1] if "SUMMARY" in single_map else None,
        "recurrence_id": (
            single_map["RECURRENCE-ID"][1] if "RECURRENCE-ID" in single_map else None
        ),
        "temporal_values": [p[2] for p in tprops],
        "forbidden_props": [p[0] for p in props if p[0] in forbidden],
        "has_tzid_param": any("TZID" in p[1] for p in props),
        "has_range_param": any(
            p[0] == "RECURRENCE-ID" and "RANGE" in p[1] for p in props
        ),
        "has_value_date_param": any(vd_flags),
        "has_value_date_mismatch": any(
            is_vd != (len(str(p[2])) == 8 and str(p[2]).isdigit())
            for p, is_vd in zip(tprops, vd_flags, strict=True)
        ),
    }


def _extract_expand_summary(
    tree: dict[str, object] | None,
) -> tuple[bool, list[dict[str, object]]]:
    assert tree is not None
    comps = tree["components"]
    assert isinstance(comps, list)
    has_vtz = any(c["name"] == "VTIMEZONE" for c in comps)
    items = [
        _summarize_expanded_component(comp)
        for comp in comps
        if comp["name"] != "VTIMEZONE"
    ]
    return has_vtz, items


def _extract_limit_recurrence_summary(
    tree: dict[str, object] | None,
) -> tuple[bool, list[str], list[dict[str, object]]]:
    assert tree is not None
    comps = tree["components"]
    assert isinstance(comps, list)
    has_vtz = any(c["name"] == "VTIMEZONE" for c in comps)
    masters: list[str] = []
    overrides: list[dict[str, object]] = []
    for comp in comps:
        if comp["name"] == "VTIMEZONE":
            continue
        props = comp["properties"]
        assert isinstance(props, list)
        pmap = _unique_prop_map(props)
        if "RECURRENCE-ID" in pmap:
            rid_params, rid_val = pmap["RECURRENCE-ID"]
            entry: dict[str, object] = {
                "comp": comp["name"],
                "recurrence_id": rid_val,
                "summary": pmap["SUMMARY"][1],
            }
            if "RANGE" in rid_params:
                entry["range"] = rid_params["RANGE"]
            overrides.append(entry)
        else:
            masters.append(pmap["SUMMARY"][1])
    return has_vtz, masters, overrides


def _report_request_body(
    report_mode: str,
    href: str,
    cal_data_xml: str,
    *,
    include_etag: bool = False,
    comp_filter: str = "",
    timezone_xml: str = "",
) -> bytes:
    props_xml = f"<D:getetag/>{cal_data_xml}" if include_etag else cal_data_xml
    if report_mode.startswith("query"):
        return (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f"<D:prop>{props_xml}</D:prop>"
            f'<C:filter><C:comp-filter name="VCALENDAR">{comp_filter}</C:comp-filter></C:filter>'
            f"{timezone_xml}"
            "</C:calendar-query>"
        ).encode()
    etag_prop = ["<D:getetag/>"] if include_etag else []
    return _build_multiget_body([href], props=[*etag_prop, cal_data_xml])


def _report_target(report_mode: str, coll: str, leaf: str) -> str:
    return leaf if report_mode.endswith("leaf") else coll


_PARTIAL_SUBSET_ICS = (
    b"BEGIN:VCALENDAR\r\n"
    b"VERSION:2.0\r\n"
    b"PRODID:-//Spec//Partial//EN\r\n"
    b"BEGIN:VTIMEZONE\r\n"
    b"TZID:Custom/Zone\r\n"
    b"BEGIN:STANDARD\r\n"
    b"DTSTART:20000101T000000\r\n"
    b"TZOFFSETFROM:+0200\r\n"
    b"TZOFFSETTO:+0200\r\n"
    b"TZNAME:CZ\r\n"
    b"END:STANDARD\r\n"
    b"END:VTIMEZONE\r\n"
    b"BEGIN:VEVENT\r\n"
    b"UID:part-1\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART;TZID=Custom/Zone:20260715T100000\r\n"
    b"DURATION:PT1H\r\n"
    b"SUMMARY:Planning\r\n"
    b'ATTENDEE;CN="Alice: A.";PARTSTAT=ACCEPTED:mailto:alice@example.com\r\n'
    b"X-CUSTOM-ID;X-TAG=alpha:42\r\n"
    b"BEGIN:VALARM\r\n"
    b"ACTION:DISPLAY\r\n"
    b"TRIGGER:-PT10M\r\n"
    b"DESCRIPTION:Soon\r\n"
    b"END:VALARM\r\n"
    b"BEGIN:VLOCATION\r\n"
    b"UID:loc-1\r\n"
    b"NAME:Room A\r\n"
    b"END:VLOCATION\r\n"
    b"END:VEVENT\r\n"
    b"END:VCALENDAR\r\n"
)

_EASTERN_TZ_ICS = (
    "BEGIN:VCALENDAR\n"
    "VERSION:2.0\n"
    "PRODID:-//Spec//TZ//EN\n"
    "BEGIN:VTIMEZONE\n"
    "TZID:US/Eastern\n"
    "BEGIN:DAYLIGHT\n"
    "DTSTART:20070311T020000\n"
    "RRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=3\n"
    "TZNAME:EDT\n"
    "TZOFFSETFROM:-0500\n"
    "TZOFFSETTO:-0400\n"
    "END:DAYLIGHT\n"
    "BEGIN:STANDARD\n"
    "DTSTART:20071104T020000\n"
    "RRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11\n"
    "TZNAME:EST\n"
    "TZOFFSETFROM:-0400\n"
    "TZOFFSETTO:-0500\n"
    "END:STANDARD\n"
    "END:VTIMEZONE\n"
    "END:VCALENDAR\n"
)


@pytest.mark.spec_invariant("I-QUERY-012")
@pytest.mark.parametrize(
    "report_mode", ["query", "query-leaf", "multiget-coll", "multiget-leaf"]
)
async def test_i_query_012_partial_subset_novalue_and_x_extensions(
    bridge: CalDavWireBridge,
    report_mode: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-012: empty verbatim, comp/prop/allprop/allcomp, novalue yes/no, X-*, and ETag stability."""
    assert (await bridge.request("MKCALENDAR", "/part/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/part/ev.ics", headers=ICS_HEADERS, body=_PARTIAL_SUBSET_ICS
        )
    ).status == 201
    get_res = await bridge.request("GET", "/part/ev.ics")
    stored_text = get_res.body.decode("utf-8")
    stored_etag = get_res.header("ETag")
    assert stored_etag is not None

    target = _report_target(report_mode, "/part/", "/part/ev.ics")
    hdrs = {"Depth": "1", **XML_HEADERS}

    # 1. Empty <C:calendar-data/> returns full stored payload verbatim (LF-normalized per XML 1.0).
    rep_full = await bridge.request(
        "REPORT",
        target,
        headers=hdrs,
        body=_report_request_body(
            report_mode, "/part/ev.ics", "<C:calendar-data/>", include_etag=True
        ),
    )
    assert rep_full.status == 207
    ctypes = [v for k, v in rep_full.headers if k.lower() == "content-type"]
    assert ctypes and "xml" in ctypes[0].lower()
    assert (
        evaluate_raw(
            "query_calendar_data_subsetting",
            policy=spec_policy,
            operation={
                "kind": "full_object",
                "expected_ics": stored_text.replace("\r\n", "\n"),
            },
            response={
                "status": rep_full.status,
                "ics": _extract_single_calendar_data(
                    rep_full.body, expected_etag=stored_etag
                ),
            },
        )
        == []
    )

    # 2. Nested comp/prop + empty VTIMEZONE + novalue yes/no + quoted colon +
    #    X-* prop/param + accepted top-level X-CUSTOM selector + RFC 9073 VLOCATION.
    subset_xml = (
        "<C:calendar-data>"
        '<C:comp name="VCALENDAR">'
        '<C:prop name="VERSION"/>'
        '<C:comp name="VTIMEZONE"/>'
        '<C:comp name="X-CUSTOM"/>'
        '<C:comp name="VEVENT">'
        '<C:prop name="SUMMARY" novalue="no"/>'
        '<C:prop name="ATTENDEE" novalue="yes"/>'
        '<C:prop name="X-CUSTOM-ID"/>'
        '<C:comp name="VLOCATION"/>'
        "</C:comp>"
        "</C:comp>"
        "</C:calendar-data>"
    )
    rep_sub = await bridge.request(
        "REPORT",
        target,
        headers=hdrs,
        body=_report_request_body(
            report_mode, "/part/ev.ics", subset_xml, include_etag=True
        ),
    )
    assert rep_sub.status == 207
    sub_ics = _extract_single_calendar_data(rep_sub.body, expected_etag=stored_etag)
    expected_tree = {
        "name": "VCALENDAR",
        "properties": [["VERSION", {}, "2.0"]],
        "components": [
            {
                "name": "VTIMEZONE",
                "properties": [["TZID", {}, "Custom/Zone"]],
                "components": [
                    {
                        "name": "STANDARD",
                        "properties": [
                            ["DTSTART", {}, "20000101T000000"],
                            ["TZOFFSETFROM", {}, "+0200"],
                            ["TZOFFSETTO", {}, "+0200"],
                            ["TZNAME", {}, "CZ"],
                        ],
                        "components": [],
                    }
                ],
            },
            {
                "name": "VEVENT",
                "properties": [
                    ["SUMMARY", {}, "Planning"],
                    ["ATTENDEE", {"CN": ["Alice: A."], "PARTSTAT": ["ACCEPTED"]}, ""],
                    ["X-CUSTOM-ID", {"X-TAG": ["alpha"]}, "42"],
                ],
                "components": [
                    {
                        "name": "VLOCATION",
                        "properties": [["UID", {}, "loc-1"], ["NAME", {}, "Room A"]],
                        "components": [],
                    }
                ],
            },
        ],
    }
    assert (
        evaluate_raw(
            "query_calendar_data_subsetting",
            policy=spec_policy,
            operation={"kind": "subset", "expected_tree": expected_tree},
            response={
                "status": rep_sub.status,
                "missing_colon_props": _missing_colon_novalue_lines(
                    sub_ics, {"ATTENDEE"}
                ),
                "tree": _parse_ics_tree(sub_ics),
            },
        )
        == []
    )

    # 3. <C:allprop/> and <C:allcomp/> + combined <C:comp> with <C:expand>.
    all_xml = (
        '<C:calendar-data><C:comp name="VCALENDAR"><C:allprop/>'
        '<C:comp name="VEVENT"><C:prop name="SUMMARY"/><C:allcomp/></C:comp>'
        "</C:comp></C:calendar-data>"
    )
    rep_all = await bridge.request(
        "REPORT",
        target,
        headers=hdrs,
        body=_report_request_body(report_mode, "/part/ev.ics", all_xml),
    )
    assert rep_all.status == 207
    all_tree = {
        "name": "VCALENDAR",
        "properties": [["VERSION", {}, "2.0"], ["PRODID", {}, "-//Spec//Partial//EN"]],
        "components": [
            {
                "name": "VEVENT",
                "properties": [["SUMMARY", {}, "Planning"]],
                "components": [
                    {
                        "name": "VALARM",
                        "properties": [
                            ["ACTION", {}, "DISPLAY"],
                            ["TRIGGER", {}, "-PT10M"],
                            ["DESCRIPTION", {}, "Soon"],
                        ],
                        "components": [],
                    },
                    {
                        "name": "VLOCATION",
                        "properties": [["UID", {}, "loc-1"], ["NAME", {}, "Room A"]],
                        "components": [],
                    },
                ],
            }
        ],
    }
    assert (
        evaluate_raw(
            "query_calendar_data_subsetting",
            policy=spec_policy,
            operation={"kind": "subset", "expected_tree": all_tree},
            response={
                "status": rep_all.status,
                "missing_colon_props": [],
                "tree": _parse_ics_tree(_extract_single_calendar_data(rep_all.body)),
            },
        )
        == []
    )

    combo_xml = (
        "<C:calendar-data>"
        '<C:comp name="VCALENDAR"><C:prop name="VERSION"/>'
        '<C:comp name="VEVENT"><C:prop name="DTSTART"/><C:prop name="SUMMARY"/></C:comp></C:comp>'
        '<C:expand start="20260715T000000Z" end="20260716T000000Z"/>'
        "</C:calendar-data>"
    )
    rep_combo = await bridge.request(
        "REPORT",
        target,
        headers=hdrs,
        body=_report_request_body(report_mode, "/part/ev.ics", combo_xml),
    )
    assert rep_combo.status == 207
    combo_tree = {
        "name": "VCALENDAR",
        "properties": [["VERSION", {}, "2.0"]],
        "components": [
            {
                "name": "VEVENT",
                "properties": [
                    ["DTSTART", {}, "20260715T080000Z"],
                    ["SUMMARY", {}, "Planning"],
                ],
                "components": [],
            }
        ],
    }
    assert (
        evaluate_raw(
            "query_calendar_data_subsetting",
            policy=spec_policy,
            operation={"kind": "subset", "expected_tree": combo_tree},
            response={
                "status": rep_combo.status,
                "missing_colon_props": [],
                "tree": _parse_ics_tree(_extract_single_calendar_data(rep_combo.body)),
            },
        )
        == []
    )

    # 4. Root mismatch returns empty <C:calendar-data/>.
    rep_miss = await bridge.request(
        "REPORT",
        target,
        headers=hdrs,
        body=_report_request_body(
            report_mode,
            "/part/ev.ics",
            '<C:calendar-data><C:comp name="VTODO"/></C:calendar-data>',
        ),
    )
    assert rep_miss.status == 207
    assert (
        evaluate_raw(
            "query_calendar_data_subsetting",
            policy=spec_policy,
            operation={"kind": "subset", "expected_tree": None},
            response={
                "status": rep_miss.status,
                "missing_colon_props": [],
                "tree": _parse_ics_tree(_extract_single_calendar_data(rep_miss.body)),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-012")
@pytest.mark.parametrize(
    "bad_inner",
    [
        '<C:comp name="VEVENT"><C:allprop/><C:prop name="UID"/></C:comp>',
        '<C:comp name="VEVENT"><C:allcomp/><C:comp name="VALARM"/></C:comp>',
        '<C:comp name="VEVENT"><C:prop name="UID" novalue="maybe"/></C:comp>',
        '<C:comp name="VEVENT"/><C:comp name="VTODO"/>',
    ],
)
async def test_i_query_012_invalid_subset_matrix(
    bridge: CalDavWireBridge,
    bad_inner: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-012: malformed <C:comp>/<C:prop> XML returns 400 Bad Request."""
    assert (await bridge.request("MKCALENDAR", "/part/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/part/",
        headers={"Depth": "1", **XML_HEADERS},
        body=_report_request_body(
            "query", "/part/ev.ics", f"<C:calendar-data>{bad_inner}</C:calendar-data>"
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_data_subsetting",
            policy=spec_policy,
            operation={"kind": "invalid_subset"},
            response={"status": rep.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-012")
async def test_i_query_012_acl_and_resource_targets(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-012: anonymous/non-owner denied, read-grant allowed, ordinary 403, missing 404."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/part/", headers=user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/part/ev.ics",
            headers={**user_headers("alice"), **ICS_HEADERS},
            body=_PARTIAL_SUBSET_ICS,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "MKCOL", "/ordinary/", headers=user_headers("alice")
        )
    ).status == 201

    subset_body = _report_request_body(
        "query",
        "/part/ev.ics",
        '<C:calendar-data><C:comp name="VCALENDAR"><C:prop name="VERSION"/></C:comp></C:calendar-data>',
    )
    assert (
        await multi_user_bridge.request(
            "REPORT", "/part/", headers={"Depth": "1", **XML_HEADERS}, body=subset_body
        )
    ).status == 403
    assert (
        await multi_user_bridge.request(
            "REPORT",
            "/part/",
            headers={"Depth": "1", **user_headers("bob", xml=True)},
            body=subset_body,
        )
    ).status == 403
    grant_read = (
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>'
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL", "/part/", headers=user_headers("alice", xml=True), body=grant_read
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/part/ev.ics",
            headers=user_headers("alice", xml=True),
            body=grant_read,
        )
    ).status == 200
    rep_bob = await multi_user_bridge.request(
        "REPORT",
        "/part/",
        headers={"Depth": "1", **user_headers("bob", xml=True)},
        body=subset_body,
    )
    assert rep_bob.status == 207
    assert (
        evaluate_raw(
            "query_calendar_data_subsetting",
            policy=spec_policy,
            operation={
                "kind": "subset",
                "expected_tree": {
                    "name": "VCALENDAR",
                    "properties": [["VERSION", {}, "2.0"]],
                    "components": [],
                },
            },
            response={
                "status": rep_bob.status,
                "missing_colon_props": [],
                "tree": _parse_ics_tree(_extract_single_calendar_data(rep_bob.body)),
            },
        )
        == []
    )
    rep_ord = await multi_user_bridge.request(
        "REPORT",
        "/ordinary/",
        headers={"Depth": "1", **user_headers("alice", xml=True)},
        body=subset_body,
    )
    assert rep_ord.status == 403
    assert extract_dav_error_tag(rep_ord.body) == "{DAV:}supported-report"
    assert (
        await multi_user_bridge.request(
            "REPORT",
            "/missing/",
            headers={"Depth": "1", **user_headers("alice", xml=True)},
            body=subset_body,
        )
    ).status == 404


@pytest.mark.spec_invariant("I-QUERY-013", "I-QUERY-015")
@pytest.mark.parametrize(
    "report_mode", ["query", "query-leaf", "multiget-coll", "multiget-leaf"]
)
async def test_i_query_013_expand_limit_recurrence_and_freebusy(
    bridge: CalDavWireBridge,
    report_mode: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-013/015: expand, limit-recurrence-set, limit-freebusy-set, and span/bound errors."""
    mkcal_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:supported-calendar-component-set>"
        b'<C:comp name="VEVENT"/><C:comp name="VFREEBUSY"/>'
        b"</C:supported-calendar-component-set></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    assert (
        await bridge.request(
            "MKCALENDAR", "/temp/", headers=XML_HEADERS, body=mkcal_body
        )
    ).status == 201
    recurring_ics = (
        b"BEGIN:VCALENDAR\r\n"
        b"VERSION:2.0\r\n"
        b"PRODID:-//Spec//Temp//EN\r\n"
        b"BEGIN:VTIMEZONE\r\n"
        b"TZID:US/Eastern\r\n"
        b"BEGIN:DAYLIGHT\r\n"
        b"DTSTART:20070311T020000\r\n"
        b"RRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=3\r\n"
        b"TZNAME:EDT\r\n"
        b"TZOFFSETFROM:-0500\r\n"
        b"TZOFFSETTO:-0400\r\n"
        b"END:DAYLIGHT\r\n"
        b"BEGIN:STANDARD\r\n"
        b"DTSTART:20071104T020000\r\n"
        b"RRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11\r\n"
        b"TZNAME:EST\r\n"
        b"TZOFFSETFROM:-0400\r\n"
        b"TZOFFSETTO:-0500\r\n"
        b"END:STANDARD\r\n"
        b"END:VTIMEZONE\r\n"
        b"BEGIN:VEVENT\r\n"
        b"UID:rec-1\r\n"
        b"DTSTAMP:20060206T001121Z\r\n"
        b"DTSTART;TZID=US/Eastern:20060102T120000\r\n"
        b"DURATION:PT1H\r\n"
        b"RRULE:FREQ=DAILY;COUNT=5\r\n"
        b"SUMMARY:Event #2\r\n"
        b"END:VEVENT\r\n"
        b"BEGIN:VEVENT\r\n"
        b"UID:rec-1\r\n"
        b"DTSTAMP:20060206T001121Z\r\n"
        b"DTSTART;TZID=US/Eastern:20060104T140000\r\n"
        b"DURATION:PT1H\r\n"
        b"RECURRENCE-ID;TZID=US/Eastern:20060104T120000\r\n"
        b"SUMMARY:Event #2 bis\r\n"
        b"END:VEVENT\r\n"
        b"BEGIN:VEVENT\r\n"
        b"UID:rec-1\r\n"
        b"DTSTAMP:20060206T001121Z\r\n"
        b"DTSTART;TZID=US/Eastern:20060106T140000\r\n"
        b"DURATION:PT1H\r\n"
        b"RECURRENCE-ID;TZID=US/Eastern:20060106T120000\r\n"
        b"SUMMARY:Event #2 bis bis\r\n"
        b"END:VEVENT\r\n"
        b"END:VCALENDAR\r\n"
    )
    freebusy_ics = (
        b"BEGIN:VCALENDAR\r\n"
        b"VERSION:2.0\r\n"
        b"PRODID:-//Spec//FB//EN\r\n"
        b"BEGIN:VFREEBUSY\r\n"
        b"ORGANIZER:mailto:alice@example.com\r\n"
        b"UID:fb-spec\r\n"
        b"DTSTAMP:20060101T000000Z\r\n"
        b"DTSTART:20060101T100000Z\r\n"
        b"DTEND:20060108T100000Z\r\n"
        b"FREEBUSY;FBTYPE=BUSY-TENTATIVE:20060101T100000Z/20060101T120000Z,20060102T100000Z/20060102T120000Z\r\n"
        b"FREEBUSY;FBTYPE=FREE:20060102T230000Z/PT2H\r\n"
        b"FREEBUSY;FBTYPE=BUSY:20060103T000000Z/20060103T010000Z\r\n"
        b"END:VFREEBUSY\r\n"
        b"END:VCALENDAR\r\n"
    )
    assert (
        await bridge.request(
            "PUT", "/temp/rec.ics", headers=ICS_HEADERS, body=recurring_ics
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/temp/fb.ics", headers=ICS_HEADERS, body=freebusy_ics
        )
    ).status == 201

    hdrs = {"Depth": "1", **XML_HEADERS}
    rec_target = _report_target(report_mode, "/temp/", "/temp/rec.ics")
    fb_target = _report_target(report_mode, "/temp/", "/temp/fb.ics")

    rep_exp = await bridge.request(
        "REPORT",
        rec_target,
        headers=hdrs,
        body=_report_request_body(
            report_mode,
            "/temp/rec.ics",
            '<C:calendar-data><C:expand start="20060103T000000Z" end="20060105T000000Z"/></C:calendar-data>',
            comp_filter='<C:comp-filter name="VEVENT"/>',
        ),
    )
    assert rep_exp.status == 207
    has_vtz, expanded_items = _extract_expand_summary(
        _parse_ics_tree(_extract_single_calendar_data(rep_exp.body))
    )
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={
                "kind": "expand",
                "expected_instances": [
                    {
                        "comp": "VEVENT",
                        "dtstart": "20060103T170000Z",
                        "summary": "Event #2",
                        "recurrence_id": "20060103T170000Z",
                        "is_initial": False,
                        "is_recurring": True,
                    },
                    {
                        "comp": "VEVENT",
                        "dtstart": "20060104T190000Z",
                        "summary": "Event #2 bis",
                        "recurrence_id": "20060104T170000Z",
                        "is_initial": False,
                        "is_recurring": True,
                    },
                ],
            },
            response={
                "status": rep_exp.status,
                "has_vtimezone": has_vtz,
                "components": expanded_items,
            },
        )
        == []
    )

    rep_lim = await bridge.request(
        "REPORT",
        rec_target,
        headers=hdrs,
        body=_report_request_body(
            report_mode,
            "/temp/rec.ics",
            '<C:calendar-data><C:limit-recurrence-set start="20060103T000000Z" end="20060105T000000Z"/></C:calendar-data>',
            comp_filter='<C:comp-filter name="VEVENT"/>',
        ),
    )
    assert rep_lim.status == 207
    has_vtz, masters, overrides = _extract_limit_recurrence_summary(
        _parse_ics_tree(_extract_single_calendar_data(rep_lim.body))
    )
    assert (
        evaluate_raw(
            "query_calendar_data_limit_sets",
            policy=spec_policy,
            operation={
                "kind": "limit_recurrence_set",
                "expect_vtimezone": True,
                "expected_masters": ["Event #2"],
                "expected_overrides": [
                    {
                        "comp": "VEVENT",
                        "recurrence_id": "20060104T120000",
                        "summary": "Event #2 bis",
                    }
                ],
            },
            response={
                "status": rep_lim.status,
                "has_vtimezone": has_vtz,
                "masters": masters,
                "overrides": overrides,
            },
        )
        == []
    )

    rep_fb = await bridge.request(
        "REPORT",
        fb_target,
        headers=hdrs,
        body=_report_request_body(
            report_mode,
            "/temp/fb.ics",
            '<C:calendar-data><C:limit-freebusy-set start="20060102T000000Z" end="20060103T000000Z"/></C:calendar-data>',
            comp_filter='<C:comp-filter name="VFREEBUSY"/>',
        ),
    )
    assert rep_fb.status == 207
    fb_tree = _parse_ics_tree(_extract_single_calendar_data(rep_fb.body))
    assert fb_tree is not None
    fb_comps = fb_tree["components"]
    assert isinstance(fb_comps, list) and len(fb_comps) == 1
    fb_props = fb_comps[0]["properties"]
    assert isinstance(fb_props, list)
    other_props = [
        [p[0], p[2]]
        for p in fb_props
        if p[0] in ("ORGANIZER", "UID", "DTSTAMP", "DTSTART", "DTEND")
    ]
    fb_lines = [
        [p[1].get("FBTYPE", ["BUSY"])[0], p[2].split(",") if p[2] else []]
        for p in fb_props
        if p[0] == "FREEBUSY"
    ]
    assert (
        evaluate_raw(
            "query_calendar_data_limit_sets",
            policy=spec_policy,
            operation={
                "kind": "limit_freebusy_set",
                "expected_other_props": [
                    ["ORGANIZER", "mailto:alice@example.com"],
                    ["UID", "fb-spec"],
                    ["DTSTAMP", "20060101T000000Z"],
                    ["DTSTART", "20060101T100000Z"],
                    ["DTEND", "20060108T100000Z"],
                ],
                "expected_freebusy": [
                    ["BUSY-TENTATIVE", ["20060102T100000Z/20060102T120000Z"]],
                    ["FREE", ["20060102T230000Z/PT2H"]],
                ],
            },
            response={
                "status": rep_fb.status,
                "other_props": other_props,
                "freebusy": fb_lines,
            },
        )
        == []
    )

    rep_inv = await bridge.request(
        "REPORT",
        rec_target,
        headers=hdrs,
        body=_report_request_body(
            report_mode,
            "/temp/rec.ics",
            '<C:calendar-data><C:expand start="20060105T000000Z" end="20060103T000000Z"/></C:calendar-data>',
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={"kind": "invalid_temporal"},
            response={"status": rep_inv.status},
        )
        == []
    )
    rep_big = await bridge.request(
        "REPORT",
        rec_target,
        headers=hdrs,
        body=_report_request_body(
            report_mode,
            "/temp/rec.ics",
            '<C:calendar-data><C:expand start="20000101T000000Z" end="20100101T000000Z"/></C:calendar-data>',
        ),
    )
    big_err = extract_dav_error_tag(rep_big.body)
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={"kind": "expansion_limit"},
            response={
                "status": rep_big.status,
                "error_conditions": [big_err] if big_err else [],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-013")
@pytest.mark.parametrize(
    "bad_xml",
    [
        '<C:expand start="20260101T000000Z" end="20260102T000000Z"/>'
        '<C:limit-recurrence-set start="20260101T000000Z" end="20260102T000000Z"/>',
        '<C:expand start="20260101T000000" end="20260102T000000Z"/>',
        '<C:limit-freebusy-set start="20260101T000000Z"/>',
    ],
)
async def test_i_query_013_invalid_temporal_matrix_and_depth_zero(
    bridge: CalDavWireBridge,
    bad_xml: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-013: Depth: 0 calendar-query still rejects invalid temporal XML/bounds with 400."""
    assert (await bridge.request("MKCALENDAR", "/tz0/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/tz0/",
        headers={"Depth": "0", **XML_HEADERS},
        body=_report_request_body(
            "query", "/tz0/a.ics", f"<C:calendar-data>{bad_xml}</C:calendar-data>"
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={"kind": "invalid_temporal"},
            response={"status": rep.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-013")
async def test_i_query_013_floating_cal_tz_request_tz_acl_and_targets(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-013: CALDAV:calendar-timezone & <C:timezone> override; ACL & target checks."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    set_tz = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:set><D:prop><C:calendar-timezone>{_EASTERN_TZ_ICS}</C:calendar-timezone></D:prop></D:set>"
        "</D:propertyupdate>"
    ).encode()
    assert (
        await multi_user_bridge.request(
            "PROPPATCH", "/cal/", headers=user_headers("alice", xml=True), body=set_tz
        )
    ).status == 207
    floating_ics = (
        b"BEGIN:VCALENDAR\r\n"
        b"VERSION:2.0\r\n"
        b"PRODID:-//Spec//Float//EN\r\n"
        b"BEGIN:VEVENT\r\n"
        b"UID:fl-1\r\n"
        b"DTSTAMP:20060101T000000Z\r\n"
        b"DTSTART:20060104T100000\r\n"
        b"DURATION:PT1H\r\n"
        b"SUMMARY:Floating\r\n"
        b"END:VEVENT\r\n"
        b"END:VCALENDAR\r\n"
    )
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/fl.ics",
            headers={**user_headers("alice"), **ICS_HEADERS},
            body=floating_ics,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "MKCOL", "/ordinary/", headers=user_headers("alice")
        )
    ).status == 201

    expand_xml = '<C:calendar-data><C:expand start="20060104T000000Z" end="20060105T000000Z"/></C:calendar-data>'
    expand_mg = _build_multiget_body(["/cal/fl.ics"], props=[expand_xml])
    rep_alice = await multi_user_bridge.request(
        "REPORT", "/cal/", headers=user_headers("alice", xml=True), body=expand_mg
    )
    assert rep_alice.status == 207
    has_vtz, items = _extract_expand_summary(
        _parse_ics_tree(_extract_single_calendar_data(rep_alice.body))
    )
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={
                "kind": "expand",
                "expected_instances": [
                    {
                        "comp": "VEVENT",
                        "dtstart": "20060104T150000Z",
                        "summary": "Floating",
                        "recurrence_id": None,
                        "is_initial": True,
                        "is_recurring": False,
                    }
                ],
            },
            response={
                "status": rep_alice.status,
                "has_vtimezone": has_vtz,
                "components": items,
            },
        )
        == []
    )

    utc_tz_xml = (
        "<C:timezone>BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Spec//UTC//EN\n"
        "BEGIN:VTIMEZONE\nTZID:Spec/PlusTwo\nBEGIN:STANDARD\n"
        "DTSTART:20000101T000000\nTZOFFSETFROM:+0200\nTZOFFSETTO:+0200\nTZNAME:P2\n"
        "END:STANDARD\nEND:VTIMEZONE\nEND:VCALENDAR\n</C:timezone>"
    )
    rep_override_tz = await multi_user_bridge.request(
        "REPORT",
        "/cal/",
        headers={"Depth": "1", **user_headers("alice", xml=True)},
        body=_report_request_body(
            "query", "/cal/fl.ics", expand_xml, timezone_xml=utc_tz_xml
        ),
    )
    assert rep_override_tz.status == 207
    has_vtz, ov_items = _extract_expand_summary(
        _parse_ics_tree(_extract_single_calendar_data(rep_override_tz.body))
    )
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={
                "kind": "expand",
                "expected_instances": [
                    {
                        "comp": "VEVENT",
                        "dtstart": "20060104T080000Z",
                        "summary": "Floating",
                        "recurrence_id": None,
                        "is_initial": True,
                        "is_recurring": False,
                    }
                ],
            },
            response={
                "status": rep_override_tz.status,
                "has_vtimezone": has_vtz,
                "components": ov_items,
            },
        )
        == []
    )

    assert (
        await multi_user_bridge.request(
            "REPORT", "/cal/", headers=XML_HEADERS, body=expand_mg
        )
    ).status == 403
    rep_bob = await multi_user_bridge.request(
        "REPORT", "/cal/", headers=user_headers("bob", xml=True), body=expand_mg
    )
    assert rep_bob.status == 403
    assert extract_dav_error_tag(rep_bob.body) == _NEED_PRIVILEGES_TAG
    grant_read = (
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>'
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL", "/cal/", headers=user_headers("alice", xml=True), body=grant_read
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "REPORT", "/cal/", headers=user_headers("bob", xml=True), body=expand_mg
        )
    ).status == 207
    rep_ord = await multi_user_bridge.request(
        "REPORT", "/ordinary/", headers=user_headers("alice", xml=True), body=expand_mg
    )
    assert rep_ord.status == 403
    assert extract_dav_error_tag(rep_ord.body) == "{DAV:}supported-report"
    assert (
        await multi_user_bridge.request(
            "REPORT",
            "/missing/",
            headers=user_headers("alice", xml=True),
            body=expand_mg,
        )
    ).status == 404


@pytest.mark.spec_invariant("I-QUERY-013", "I-QUERY-015")
async def test_i_query_013_vtodo_vjournal_date_dst_cross_tz_and_this_and_future(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-013/015: VTODO, VJOURNAL, VALUE=DATE, cross-DST, cross-TZ override, moved-in/out/orphan, THISANDFUTURE."""
    assert (await bridge.request("MKCALENDAR", "/rich/")).status == 201
    vtodo_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//Todo//EN\r\n"
        b"BEGIN:VTODO\r\nUID:td-1\r\nDTSTAMP:20260301T000000Z\r\n"
        b"DUE:20260308T000000Z\r\nSUMMARY:DueAtEnd\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
    )
    vjournal_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//Jrnl//EN\r\n"
        b"BEGIN:VJOURNAL\r\nUID:jn-1\r\nDTSTAMP:20260301T000000Z\r\n"
        b"DTSTART;VALUE=DATE:20260308\r\nRDATE;VALUE=DATE:20260309\r\n"
        b"EXDATE;VALUE=DATE:20260308\r\nSUMMARY:JournalDay\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n"
    )
    allday_ev = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//Day//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:day-1\r\nDTSTAMP:20260301T000000Z\r\n"
        b"DTSTART;VALUE=DATE:20260308\r\nSUMMARY:AllDay\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    cross_tz_and_tf = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//TF//EN\r\n"
        b"BEGIN:VTIMEZONE\r\nTZID:US/Eastern\r\n"
        b"BEGIN:DAYLIGHT\r\nDTSTART:20070311T020000\r\nRRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=3\r\n"
        b"TZNAME:EDT\r\nTZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nEND:DAYLIGHT\r\n"
        b"BEGIN:STANDARD\r\nDTSTART:20071104T020000\r\nRRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11\r\n"
        b"TZNAME:EST\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
        b"BEGIN:VEVENT\r\nUID:tf-spec\r\nDTSTAMP:20260301T000000Z\r\n"
        b"DTSTART;TZID=US/Eastern:20260307T100000\r\nDURATION:PT1H\r\n"
        b"RRULE:FREQ=DAILY;COUNT=4\r\nSUMMARY:Master\r\nEND:VEVENT\r\n"
        b"BEGIN:VEVENT\r\nUID:tf-spec\r\nDTSTAMP:20260301T000000Z\r\n"
        b"DTSTART;TZID=US/Eastern:20260308T110000\r\nDURATION:PT1H\r\n"
        b"RECURRENCE-ID;TZID=US/Eastern;RANGE=THISANDFUTURE:20260308T100000\r\n"
        b"SUMMARY:Shifted\r\nEND:VEVENT\r\n"
        b"BEGIN:VEVENT\r\nUID:tf-spec\r\nDTSTAMP:20260301T000000Z\r\n"
        b"DTSTART:20260312T100000Z\r\nDURATION:PT1H\r\n"
        b"RECURRENCE-ID:20260309T140000Z\r\nSUMMARY:MovedOut\r\nEND:VEVENT\r\n"
        b"END:VCALENDAR\r\n"
    )
    orphan_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//Orph//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:orph-1\r\nDTSTAMP:20260301T000000Z\r\n"
        b"DTSTART:20260309T120000Z\r\nDURATION:PT1H\r\n"
        b"RECURRENCE-ID:20260305T120000Z\r\nSUMMARY:MovedInOrphan\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    for path, body in (
        ("/rich/td.ics", vtodo_ics),
        ("/rich/jn.ics", vjournal_ics),
        ("/rich/day.ics", allday_ev),
        ("/rich/tf.ics", cross_tz_and_tf),
        ("/rich/orph.ics", orphan_ics),
    ):
        assert (
            await bridge.request("PUT", path, headers=ICS_HEADERS, body=body)
        ).status == 201

    rep_td = await bridge.request(
        "REPORT",
        "/rich/td.ics",
        headers=XML_HEADERS,
        body=_build_multiget_body(
            ["/rich/td.ics"],
            props=[
                '<C:calendar-data><C:expand start="20260307T000000Z" end="20260308T000000Z"/></C:calendar-data>'
            ],
        ),
    )
    td_tree = _parse_ics_tree(_extract_single_calendar_data(rep_td.body))
    assert td_tree is not None and isinstance(td_tree["components"], list)
    td_pmap = _unique_prop_map(td_tree["components"][0]["properties"])
    assert td_pmap["DUE"][1] == "20260308T000000Z"
    has_vtz, td_items = _extract_expand_summary(td_tree)
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={
                "kind": "expand",
                "expected_instances": [
                    {
                        "comp": "VTODO",
                        "dtstart": None,
                        "summary": "DueAtEnd",
                        "recurrence_id": None,
                        "is_initial": True,
                        "is_recurring": False,
                    }
                ],
            },
            response={
                "status": rep_td.status,
                "has_vtimezone": has_vtz,
                "components": td_items,
            },
        )
        == []
    )

    rep_day = await bridge.request(
        "REPORT",
        "/rich/day.ics",
        headers=XML_HEADERS,
        body=_build_multiget_body(
            ["/rich/day.ics"],
            props=[
                '<C:calendar-data><C:expand start="20260308T000000Z" end="20260309T000000Z"/></C:calendar-data>'
            ],
        ),
    )
    assert rep_day.status == 207
    day_tree = _parse_ics_tree(_extract_single_calendar_data(rep_day.body))
    assert day_tree is not None and isinstance(day_tree["components"], list)
    day_pmap = _unique_prop_map(day_tree["components"][0]["properties"])
    expected_day_dtstart = {
        ExpandValueDateMode.PRESERVE_VALUE_DATE: "20260308",
        ExpandValueDateMode.CONVERT_TO_UTC: "20260308T000000Z",
    }[spec_policy.expand_value_date_mode]
    assert day_pmap["DTSTART"][1] == expected_day_dtstart
    has_vtz, day_items = _extract_expand_summary(day_tree)
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={
                "kind": "expand",
                "expected_instances": [
                    {
                        "comp": "VEVENT",
                        "dtstart": expected_day_dtstart,
                        "summary": "AllDay",
                        "recurrence_id": None,
                        "is_initial": True,
                        "is_recurring": False,
                    }
                ],
            },
            response={
                "status": rep_day.status,
                "has_vtimezone": has_vtz,
                "components": day_items,
            },
        )
        == []
    )

    rep_jn = await bridge.request(
        "REPORT",
        "/rich/jn.ics",
        headers=XML_HEADERS,
        body=_build_multiget_body(
            ["/rich/jn.ics"],
            props=[
                '<C:calendar-data><C:expand start="20260308T000000Z" end="20260310T000000Z"/></C:calendar-data>'
            ],
        ),
    )
    has_vtz, jn_items = _extract_expand_summary(
        _parse_ics_tree(_extract_single_calendar_data(rep_jn.body))
    )
    expected_jn_date = {
        ExpandValueDateMode.PRESERVE_VALUE_DATE: "20260309",
        ExpandValueDateMode.CONVERT_TO_UTC: "20260309T000000Z",
    }[spec_policy.expand_value_date_mode]
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={
                "kind": "expand",
                "expected_instances": [
                    {
                        "comp": "VJOURNAL",
                        "dtstart": expected_jn_date,
                        "summary": "JournalDay",
                        "recurrence_id": expected_jn_date,
                        "is_initial": False,
                        "is_recurring": True,
                    }
                ],
            },
            response={
                "status": rep_jn.status,
                "has_vtimezone": has_vtz,
                "components": jn_items,
            },
        )
        == []
    )

    # Cross-DST expansion: Mar 7 is EST (-0500 -> 15:00Z); Mar 8+ are EDT (-0400 -> 15:00Z shifted, 14:00Z anchor); Mar 12 is MovedOut.
    rep_tf_exp = await bridge.request(
        "REPORT",
        "/rich/tf.ics",
        headers=XML_HEADERS,
        body=_build_multiget_body(
            ["/rich/tf.ics"],
            props=[
                '<C:calendar-data><C:expand start="20260307T000000Z" end="20260313T000000Z"/></C:calendar-data>'
            ],
        ),
    )
    has_vtz, tf_exp_items = _extract_expand_summary(
        _parse_ics_tree(_extract_single_calendar_data(rep_tf_exp.body))
    )
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={
                "kind": "expand",
                "expected_instances": [
                    {
                        "comp": "VEVENT",
                        "dtstart": "20260307T150000Z",
                        "summary": "Master",
                        "recurrence_id": "20260307T150000Z",
                        "is_initial": True,
                        "is_recurring": True,
                    },
                    {
                        "comp": "VEVENT",
                        "dtstart": "20260308T150000Z",
                        "summary": "Shifted",
                        "recurrence_id": "20260308T140000Z",
                        "is_initial": False,
                        "is_recurring": True,
                    },
                    {
                        "comp": "VEVENT",
                        "dtstart": "20260310T150000Z",
                        "summary": "Shifted",
                        "recurrence_id": "20260310T140000Z",
                        "is_initial": False,
                        "is_recurring": True,
                    },
                    {
                        "comp": "VEVENT",
                        "dtstart": "20260312T100000Z",
                        "summary": "MovedOut",
                        "recurrence_id": "20260309T140000Z",
                        "is_initial": False,
                        "is_recurring": True,
                    },
                ],
            },
            response={
                "status": rep_tf_exp.status,
                "has_vtimezone": has_vtz,
                "components": tf_exp_items,
            },
        )
        == []
    )

    rep_tf_lim = await bridge.request(
        "REPORT",
        "/rich/tf.ics",
        headers=XML_HEADERS,
        body=_build_multiget_body(
            ["/rich/tf.ics"],
            props=[
                '<C:calendar-data><C:limit-recurrence-set start="20260309T000000Z" end="20260310T000000Z"/></C:calendar-data>'
            ],
        ),
    )
    has_vtz, tf_masters, tf_overrides = _extract_limit_recurrence_summary(
        _parse_ics_tree(_extract_single_calendar_data(rep_tf_lim.body))
    )
    assert (
        evaluate_raw(
            "query_calendar_data_limit_sets",
            policy=spec_policy,
            operation={
                "kind": "limit_recurrence_set",
                "expect_vtimezone": True,
                "expected_masters": ["Master"],
                "expected_overrides": [
                    {
                        "comp": "VEVENT",
                        "recurrence_id": "20260308T100000",
                        "summary": "Shifted",
                        "range": ["THISANDFUTURE"],
                    },
                    {
                        "comp": "VEVENT",
                        "recurrence_id": "20260309T140000Z",
                        "summary": "MovedOut",
                    },
                ],
            },
            response={
                "status": rep_tf_lim.status,
                "has_vtimezone": has_vtz,
                "masters": tf_masters,
                "overrides": tf_overrides,
            },
        )
        == []
    )

    rep_orph = await bridge.request(
        "REPORT",
        "/rich/orph.ics",
        headers=XML_HEADERS,
        body=_build_multiget_body(
            ["/rich/orph.ics"],
            props=[
                '<C:calendar-data><C:limit-recurrence-set start="20260309T000000Z" end="20260310T000000Z"/></C:calendar-data>'
            ],
        ),
    )
    has_vtz, orph_masters, orph_overrides = _extract_limit_recurrence_summary(
        _parse_ics_tree(_extract_single_calendar_data(rep_orph.body))
    )
    assert (
        evaluate_raw(
            "query_calendar_data_limit_sets",
            policy=spec_policy,
            operation={
                "kind": "limit_recurrence_set",
                "expect_vtimezone": False,
                "expected_masters": [],
                "expected_overrides": [
                    {
                        "comp": "VEVENT",
                        "recurrence_id": "20260305T120000Z",
                        "summary": "MovedInOrphan",
                    }
                ],
            },
            response={
                "status": rep_orph.status,
                "has_vtimezone": has_vtz,
                "masters": orph_masters,
                "overrides": orph_overrides,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-013")
async def test_i_query_013_expand_all_day_recurring_with_timezone(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-013: recurring `VALUE=DATE` expansion uses `<C:timezone>` for overlap without shifting date type."""
    assert (await bridge.request("MKCALENDAR", "/allday-tz/")).status == 201
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//AllDay//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:allday-tz-1\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART;VALUE=DATE:20281017\r\nRRULE:FREQ=DAILY;COUNT=2\r\n"
        b"SUMMARY:AllDayRecur\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await bridge.request("PUT", "/allday-tz/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201

    la_vtz = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//TZ//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:America/Los_Angeles\r\n"
        "BEGIN:DAYLIGHT\r\nDTSTART:20070311T020000\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"
        "TZOFFSETFROM:-0800\r\nTZOFFSETTO:-0700\r\nTZNAME:PDT\r\nEND:DAYLIGHT\r\n"
        "BEGIN:STANDARD\r\nDTSTART:20071104T020000\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"
        "TZOFFSETFROM:-0700\r\nTZOFFSETTO:-0800\r\nTZNAME:PST\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
    )
    # 2028-10-18T06:00Z is 2028-10-17 23:00 PDT, so BOTH Oct 17 and Oct 18 overlap [2028-10-18T06:00Z, 2028-10-24T06:00Z).
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:prop><C:calendar-data>"
        '<C:expand start="20281018T060000Z" end="20281024T060000Z"/>'
        "</C:calendar-data></D:prop>"
        '<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        '<C:time-range start="20281018T060000Z" end="20281024T060000Z"/>'
        "</C:comp-filter></C:comp-filter></C:filter>"
        f"<C:timezone><![CDATA[{la_vtz}]]></C:timezone>"
        "</C:calendar-query>"
    ).encode()
    rep = await bridge.request(
        "REPORT",
        "/allday-tz/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=body,
    )
    assert rep.status == 207
    has_vtz, items = _extract_expand_summary(
        _parse_ics_tree(_extract_single_calendar_data(rep.body))
    )
    expected_by_mode = {
        ExpandValueDateMode.PRESERVE_VALUE_DATE: [
            {
                "comp": "VEVENT",
                "dtstart": "20281017",
                "summary": "AllDayRecur",
                "recurrence_id": "20281017",
                "is_initial": True,
                "is_recurring": True,
            },
            {
                "comp": "VEVENT",
                "dtstart": "20281018",
                "summary": "AllDayRecur",
                "recurrence_id": "20281018",
                "is_initial": False,
                "is_recurring": True,
            },
        ],
        ExpandValueDateMode.CONVERT_TO_UTC: [
            {
                "comp": "VEVENT",
                "dtstart": "20281017T070000Z",
                "summary": "AllDayRecur",
                "recurrence_id": "20281017T070000Z",
                "is_initial": True,
                "is_recurring": True,
            },
            {
                "comp": "VEVENT",
                "dtstart": "20281018T070000Z",
                "summary": "AllDayRecur",
                "recurrence_id": "20281018T070000Z",
                "is_initial": False,
                "is_recurring": True,
            },
        ],
    }
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={
                "kind": "expand",
                "expected_instances": expected_by_mode[
                    spec_policy.expand_value_date_mode
                ],
            },
            response={
                "status": rep.status,
                "has_vtimezone": has_vtz,
                "components": items,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-013")
async def test_i_query_013_instance_count_limit_returns_postcondition(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-013: expanding > MAX_EXPAND_INSTANCES fails with 403/409/507 + postcondition."""
    # Lower the in-process limit so local runs don't expand 50k instances; heavy_ics
    # still carries COUNT=50005 so live external servers hit their real cap.
    with patch.object(calendar_expand, "MAX_EXPAND_INSTANCES", 50):
        assert (await bridge.request("MKCALENDAR", "/lim/")).status == 201
        heavy_ics = (
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//Heavy//EN\r\n"
            b"BEGIN:VEVENT\r\nUID:heavy-1\r\nDTSTAMP:20260101T000000Z\r\n"
            b"DTSTART:20260101T000000Z\r\nDURATION:PT1M\r\n"
            b"RRULE:FREQ=MINUTELY;COUNT=50005\r\nSUMMARY:Minutely\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        assert (
            await bridge.request(
                "PUT", "/lim/h.ics", headers=ICS_HEADERS, body=heavy_ics
            )
        ).status == 201
        rep = await bridge.request(
            "REPORT",
            "/lim/",
            headers={"Depth": "1", **XML_HEADERS},
            body=_report_request_body(
                "query",
                "/lim/h.ics",
                '<C:calendar-data><C:expand start="20260101T000000Z" end="20260301T000000Z"/></C:calendar-data>',
            ),
        )
    err = extract_dav_error_tag(rep.body)
    assert (
        evaluate_raw(
            "query_calendar_data_expand",
            policy=spec_policy,
            operation={"kind": "expansion_limit"},
            response={"status": rep.status, "error_conditions": [err] if err else []},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-017")
@pytest.mark.parametrize("selector", ["<D:allprop/>", "<D:propname/>"])
async def test_i_query_017_allprop_and_propname_query_and_multiget(
    bridge: CalDavWireBridge,
    selector: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-017: calendar-query and calendar-multiget support DAV:allprop and DAV:propname."""
    assert (await bridge.request("MKCALENDAR", "/sel/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/sel/a.ics", headers=ICS_HEADERS, body=_make_ics("sel-1", "A")
        )
    ).status == 201

    is_propname = selector == "<D:propname/>"
    forbidden = (
        []
        if is_propname
        else [
            "{DAV:}acl",
            "{DAV:}current-user-privilege-set",
            "{urn:ietf:params:xml:ns:caldav}supported-collation-set",
        ]
    )
    cq = await bridge.request(
        "REPORT",
        "/sel/",
        headers={"Depth": "1", **XML_HEADERS},
        body=(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f'{selector}<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            "</C:calendar-query>"
        ).encode(),
    )
    cq_ms = parse_multistatus_verbatim(cq.body)
    assert (
        evaluate_raw(
            "query_report_prop_selectors_and_hrefs",
            policy=spec_policy,
            operation={
                "kind": "allprop_or_propname",
                "expect_empty_values": is_propname,
                "expected_found_hrefs": ["/sel/a.ics"],
                "expected_missing_hrefs": [],
                "forbidden_tags": forbidden,
            },
            response={
                "status": cq.status,
                "entries": [_multiget_ok_entry_dict(e) for e in cq_ms.entries],
            },
        )
        == []
    )

    # Depth:0 on collection returns empty 207 for calendar-query, ignored by calendar-multiget.
    cq0 = await bridge.request(
        "REPORT",
        "/sel/",
        headers={"Depth": "0", **XML_HEADERS},
        body=(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f'{selector}<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            "</C:calendar-query>"
        ).encode(),
    )
    assert cq0.status == 207 and not parse_multistatus_verbatim(cq0.body).entries

    mg = await bridge.request(
        "REPORT",
        "/sel/",
        headers={"Depth": "0", **XML_HEADERS},
        body=(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f"{selector}<D:href>/sel/a.ics</D:href><D:href>/sel/miss.ics</D:href>"
            "</C:calendar-multiget>"
        ).encode(),
    )
    mg_ms = parse_multistatus_verbatim(mg.body)
    assert (
        evaluate_raw(
            "query_report_prop_selectors_and_hrefs",
            policy=spec_policy,
            operation={
                "kind": "allprop_or_propname",
                "expect_empty_values": is_propname,
                "expected_found_hrefs": ["/sel/a.ics"],
                "expected_missing_hrefs": ["/sel/miss.ics"],
                "forbidden_tags": forbidden,
            },
            response={
                "status": mg.status,
                "entries": [_multiget_ok_entry_dict(e) for e in mg_ms.entries],
            },
        )
        == []
    )

    leaf_mg = await bridge.request(
        "REPORT",
        "/sel/a.ics",
        headers=XML_HEADERS,
        body=(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f"{selector}<D:href>/sel/a.ics</D:href>"
            "</C:calendar-multiget>"
        ).encode(),
    )
    leaf_ms = parse_multistatus_verbatim(leaf_mg.body)
    assert (
        evaluate_raw(
            "query_report_prop_selectors_and_hrefs",
            policy=spec_policy,
            operation={
                "kind": "allprop_or_propname",
                "expect_empty_values": is_propname,
                "expected_found_hrefs": ["/sel/a.ics"],
                "expected_missing_hrefs": [],
                "forbidden_tags": forbidden,
            },
            response={
                "status": leaf_mg.status,
                "entries": [_multiget_ok_entry_dict(e) for e in leaf_ms.entries],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-017")
async def test_i_query_017_propname_omits_restricted_props_for_read_only_user(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-017: DAV:propname omits DAV:acl for a non-owner granted only DAV:read."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/priv/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/priv/a.ics",
            headers={**ICS_HEADERS, **alice},
            body=_make_ics("acl-sel-1", "A"),
        )
    ).status == 201
    acl_body = (
        b'<D:acl xmlns:D="DAV:"><D:ace>'
        b"<D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        b"</D:ace></D:acl>"
    )
    for target in ("/priv/", "/priv/a.ics"):
        grant = await multi_user_bridge.request(
            "ACL", target, headers={**XML_HEADERS, **alice}, body=acl_body
        )
        assert grant.status == 200

    rep = await multi_user_bridge.request(
        "REPORT",
        "/priv/",
        headers={"Depth": "1", **XML_HEADERS, **bob},
        body=(
            b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<D:propname/><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
            b"</C:calendar-query>"
        ),
    )
    ms = parse_multistatus_verbatim(rep.body)
    assert (
        evaluate_raw(
            "query_report_prop_selectors_and_hrefs",
            policy=spec_policy,
            operation={
                "kind": "allprop_or_propname",
                "expect_empty_values": True,
                "expected_found_hrefs": ["/priv/a.ics"],
                "expected_missing_hrefs": [],
                "forbidden_tags": ["{DAV:}acl", "{DAV:}current-user-privilege-set"],
            },
            response={
                "status": rep.status,
                "entries": [_multiget_ok_entry_dict(e) for e in ms.entries],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-017")
@pytest.mark.parametrize(
    "body",
    [
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:allprop/><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>",
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:allprop/><D:include><D:owner/></D:include><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>",
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:allprop/><D:prop><D:getetag/></D:prop><D:href>/selbad/a.ics</D:href>"
        b"</C:calendar-multiget>",
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b"</C:calendar-multiget>",
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop><D:href>   </D:href>"
        b"</C:calendar-multiget>",
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop><D:href>/selbad/a.ics</D:href><D:href>   </D:href>"
        b"</C:calendar-multiget>",
    ],
    ids=[
        "query-mixed",
        "query-include",
        "multiget-mixed",
        "multiget-empty-hrefs",
        "multiget-whitespace-href",
        "multiget-valid-plus-whitespace-href",
    ],
)
async def test_i_query_017_invalid_selectors_and_empty_hrefs_rejected(
    bridge: CalDavWireBridge,
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-017: invalid selectors, DAV:include, and empty multiget href lists return 400."""
    assert (await bridge.request("MKCALENDAR", "/selbad/")).status == 201
    resp = await bridge.request(
        "REPORT", "/selbad/", headers={"Depth": "1", **XML_HEADERS}, body=body
    )
    assert (
        evaluate_raw(
            "query_report_prop_selectors_and_hrefs",
            policy=spec_policy,
            operation={"kind": "invalid_selector_or_empty_hrefs"},
            response={"status": resp.status, "entries": []},
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-018")
@pytest.mark.parametrize(
    ("attrs", "supported"),
    [
        ('content-type="text/calendar" version="2.0"', True),
        ('content-type="text/calendar; charset=utf-8"', True),
        ('content-type="text/calendar; charset=us-ascii"', True),
        ('content-type="text/plain"', False),
        ('content-type="text/calendar; charset=latin-1"', False),
        ('content-type=""', False),
        ('version="1.0"', False),
        ('version="3.0"', False),
        ('version=""', False),
    ],
    ids=[
        "valid-both",
        "valid-utf8-charset",
        "valid-us-ascii-charset",
        "text-plain",
        "bad-charset",
        "empty-content-type",
        "version-1-0",
        "version-3-0",
        "empty-version",
    ],
)
async def test_i_query_018_calendar_data_attrs_precondition(
    bridge: CalDavWireBridge,
    attrs: str,
    supported: bool,
    spec_policy: PolicyConfig,
) -> None:
    """I-QUERY-018: calendar-query, calendar-multiget, and sync-collection validate calendar-data attrs."""
    assert (await bridge.request("MKCALENDAR", "/cdattr/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/cdattr/a.ics", headers=ICS_HEADERS, body=_make_ics("cd-1", "A")
        )
    ).status == 201
    query_body = (
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop><C:calendar-data {attrs}/></D:prop>"
        '<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        "</C:calendar-query>"
    ).encode()
    requests = (
        ("/cdattr/", "0", query_body),
        ("/cdattr/", "1", query_body),
        (
            "/cdattr/",
            "1",
            (
                '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                f"<D:prop><C:calendar-data {attrs}/></D:prop>"
                "<D:href>/cdattr/a.ics</D:href>"
                "</C:calendar-multiget>"
            ).encode(),
        ),
        (
            "/cdattr/a.ics",
            "0",
            (
                '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                f"<D:prop><C:calendar-data {attrs}/></D:prop>"
                "<D:href>/cdattr/a.ics</D:href>"
                "</C:calendar-multiget>"
            ).encode(),
        ),
        (
            "/cdattr/",
            "0",
            (
                '<D:sync-collection xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                "<D:sync-token/><D:sync-level>1</D:sync-level>"
                f"<D:prop><C:calendar-data {attrs}/></D:prop>"
                "</D:sync-collection>"
            ).encode(),
        ),
    )
    kind = "supported_attrs" if supported else "unsupported_attrs"
    for target, depth, body in requests:
        resp = await bridge.request(
            "REPORT", target, headers={"Depth": depth, **XML_HEADERS}, body=body
        )
        assert (
            evaluate_raw(
                "query_supported_calendar_data_attrs",
                policy=spec_policy,
                operation={"kind": kind},
                response={
                    "status": resp.status,
                    "error_tag": extract_dav_error_tag(resp.body),
                },
            )
            == []
        )
    if not supported:
        miss = await bridge.request(
            "REPORT",
            "/missing/",
            headers={"Depth": "1", **XML_HEADERS},
            body=query_body,
        )
        assert miss.status == 404
