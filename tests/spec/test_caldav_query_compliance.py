"""Live wire compliance suite for `I-QUERY-001` .. `I-QUERY-002` (RFC 4791 §7.9 calendar-multiget).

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
