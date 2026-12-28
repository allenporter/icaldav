"""Live wire compliance suite for `calendar-data` partial projection and recurrence/freebusy expansion (`I-QUERY-012`, `013`)."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from icaldav.engine import duration

from ..caldav_bridge import (
    CalDavWireBridge,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import ExpandValueDateMode, PolicyConfig
from ..wire_helpers import (
    CALDAV_DATA,
    DAV_GETETAG,
    DAV_NEED_PRIVILEGES,
    ICS_HEADERS,
    XML_HEADERS,
    build_multiget_body,
    extract_dav_error_tag,
    user_headers,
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
    return build_multiget_body([href], props=[*etag_prop, cal_data_xml])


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
    expand_mg = build_multiget_body(["/cal/fl.ics"], props=[expand_xml])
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
    assert extract_dav_error_tag(rep_bob.body) == DAV_NEED_PRIVILEGES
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
        body=build_multiget_body(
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
        body=build_multiget_body(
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
        body=build_multiget_body(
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
        body=build_multiget_body(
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
        body=build_multiget_body(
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
        body=build_multiget_body(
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
    with patch.object(duration, "MAX_EXPAND_INSTANCES", 50):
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
