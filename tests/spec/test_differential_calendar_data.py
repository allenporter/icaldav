"""Randomized differential PBT suite for `CALDAV:calendar-data` (RFC 4791 §7.6, §9.6).

Compares `icaldav`'s partial retrieval (`<C:comp>`, `<C:allcomp>`, `<C:allprop>`,
`<C:prop novalue='yes|no'/>`, `X-*`), `<C:expand>`, `<C:limit-recurrence-set>`,
and `<C:limit-freebusy-set>` against the zero-`icaldav`, zero-`ical` clean-room
reference evaluator in `calendar_data_oracle.py`, both directly and over live
HTTP/XML `REPORT` round-trips (`calendar-query` and `calendar-multiget`).
"""

from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, date, datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from icaldav.engine.calendar_data import (
    CalendarCompSpec,
    CalendarDataSpec,
    CalendarPropSpec,
    apply_calendar_data_spec,
)
from icaldav.engine.time_range import TimeRange

from .caldav_bridge import (
    CalDavWireBridge,
    ReusableBridgePool,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from .calendar_data_oracle import (
    ExpectedInstance,
    IcsComp,
    OracleCompRule,
    OraclePropRule,
    OracleTimeRange,
    expand_calendar_oracle,
    extract_limit_recurrence_wire_summary,
    format_utc,
    is_valid_utc_token,
    limit_freebusy_tree,
    limit_recurrence_set_oracle,
    missing_colon_novalue_lines,
    parse_ics_tree,
    project_calendar_tree,
    summarize_expanded_wire_tree,
)
from .wire_helpers import ICS_HEADERS, XML_HEADERS

_CALDAV_DATA_TAG = "{urn:ietf:params:xml:ns:caldav}calendar-data"
_PLUS_0530 = timezone(timedelta(hours=5, minutes=30))
_CUSTOM_TZ_ID = "Spec/Plus0530"
_NY = ZoneInfo("America/New_York")
_BERLIN = ZoneInfo("Europe/Berlin")
_TZ_MAP: dict[str, tzinfo] = {
    _CUSTOM_TZ_ID: _PLUS_0530,
    "America/New_York": _NY,
    "Europe/Berlin": _BERLIN,
    "UTC": UTC,
}
_CUSTOM_VTIMEZONE = (
    "BEGIN:VTIMEZONE",
    f"TZID:{_CUSTOM_TZ_ID}",
    "BEGIN:STANDARD",
    "DTSTART:20000101T000000",
    "TZOFFSETFROM:+0530",
    "TZOFFSETTO:+0530",
    "TZNAME:P530",
    "END:STANDARD",
    "END:VTIMEZONE",
)
_NY_VTIMEZONE = (
    "BEGIN:VTIMEZONE",
    "TZID:America/New_York",
    "BEGIN:DAYLIGHT",
    "DTSTART:20070311T020000",
    "RRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=3",
    "TZNAME:EDT",
    "TZOFFSETFROM:-0500",
    "TZOFFSETTO:-0400",
    "END:DAYLIGHT",
    "BEGIN:STANDARD",
    "DTSTART:20071104T020000",
    "RRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11",
    "TZNAME:EST",
    "TZOFFSETFROM:-0400",
    "TZOFFSETTO:-0500",
    "END:STANDARD",
    "END:VTIMEZONE",
)
_BERLIN_VTIMEZONE = (
    "BEGIN:VTIMEZONE",
    "TZID:Europe/Berlin",
    "BEGIN:DAYLIGHT",
    "DTSTART:19810329T020000",
    "RRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3",
    "TZNAME:CEST",
    "TZOFFSETFROM:+0100",
    "TZOFFSETTO:+0200",
    "END:DAYLIGHT",
    "BEGIN:STANDARD",
    "DTSTART:19961027T030000",
    "RRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10",
    "TZNAME:CET",
    "TZOFFSETFROM:+0200",
    "TZOFFSETTO:+0100",
    "END:STANDARD",
    "END:VTIMEZONE",
)
_VTIMEZONES_BY_MODE: dict[str, tuple[str, ...]] = {
    "custom": _CUSTOM_VTIMEZONE,
    "ny": _NY_VTIMEZONE,
    "berlin": _BERLIN_VTIMEZONE,
}
_FB_TYPES = ("BUSY", "FREE", "BUSY-UNAVAILABLE", "BUSY-TENTATIVE")


def _vcal(*body_lines: str) -> str:
    return (
        "\r\n".join(
            [
                "BEGIN:VCALENDAR",
                "VERSION:2.0",
                "PRODID:-//Diff//Spec//EN",
                *body_lines,
                "END:VCALENDAR",
            ]
        )
        + "\r\n"
    )


def _vevent(uid: str, summary: str, *extra: str) -> tuple[str, ...]:
    return (
        "BEGIN:VEVENT",
        f"UID:{uid}",
        "DTSTAMP:20260101T000000Z",
        *extra,
        f"SUMMARY:{summary}",
        "END:VEVENT",
    )


def _to_engine_comp(rule: OracleCompRule) -> CalendarCompSpec:
    return CalendarCompSpec(
        name=rule.name,
        all_prop=rule.all_prop,
        props=tuple(
            CalendarPropSpec(name=p.name, novalue=p.novalue) for p in rule.props
        ),
        all_comp=rule.all_comp,
        comps=tuple(_to_engine_comp(c) for c in rule.comps),
    )


def _rule_to_xml(rule: OracleCompRule) -> str:
    if rule.is_empty:
        return f'<C:comp name="{rule.name}"/>'
    parts: list[str] = []
    if rule.all_prop:
        parts.append("<C:allprop/>")
    else:
        for prop in rule.props:
            nv = ' novalue="yes"' if prop.novalue else ' novalue="no"'
            parts.append(f'<C:prop name="{prop.name}"{nv}/>')
    if rule.all_comp:
        parts.append("<C:allcomp/>")
    else:
        parts.extend(_rule_to_xml(child) for child in rule.comps)
    return f'<C:comp name="{rule.name}">{"".join(parts)}</C:comp>'


def _build_report_xml(mode: str, href: str, cal_data_xml: str) -> bytes:
    if mode == "multiget":
        return (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f"<D:prop><D:getetag/>{cal_data_xml}</D:prop><D:href>{href}</D:href>"
            "</C:calendar-multiget>"
        ).encode()
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop><D:getetag/>{cal_data_xml}</D:prop>"
        '<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        "</C:calendar-query>"
    ).encode()


def _extract_single_report_data(
    body: bytes, expected_href: str, expected_etag: str
) -> str:
    ms = parse_multistatus_verbatim(body)
    assert len(ms.entries) == 1
    entry = ms.entries[0]
    assert entry.href == expected_href
    assert len(entry.propstats) == 1
    ps = entry.propstats[0]
    assert parse_http_status_code(ps.status) == 200
    assert ps.errors == ()
    etags = ps.props_by_tag("{DAV:}getetag")
    assert len(etags) == 1 and etags[0].text == expected_etag
    cal_props = ps.props_by_tag(_CALDAV_DATA_TAG)
    assert len(cal_props) == 1
    return cal_props[0].text


_LIVE_BRIDGE = ReusableBridgePool()


@pytest.fixture(scope="module", autouse=True)
def _close_live_bridge() -> Generator[None]:
    yield
    _LIVE_BRIDGE.close()


def _live_report_roundtrip(
    ics: str,
    cal_xml: str,
    mode: str,
    *,
    collection: str = "/c/",
    default_tz: tzinfo = UTC,
    allow_freebusy: bool = False,
) -> tuple[str, str]:
    """PUT `ics`, execute `REPORT` (`query`/`multiget`), and return `(stored_ics, response_ics)`."""
    unique_collection = _LIVE_BRIDGE.next_collection(collection)
    href = f"{unique_collection}item.ics"

    async def _run(bridge: CalDavWireBridge) -> tuple[str, str]:
        mkcal_body = (
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:set><D:prop><C:supported-calendar-component-set>"
                b'<C:comp name="VEVENT"/><C:comp name="VFREEBUSY"/>'
                b"</C:supported-calendar-component-set></D:prop></D:set>"
                b"</C:mkcalendar>"
            )
            if allow_freebusy
            else None
        )
        mk_hdrs = XML_HEADERS if allow_freebusy else None
        assert (
            await bridge.request(
                "MKCALENDAR", unique_collection, headers=mk_hdrs, body=mkcal_body
            )
        ).status == 201
        try:
            if default_tz == _NY:
                tz_body = (
                    '<?xml version="1.0" encoding="utf-8"?>'
                    '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                    "<D:set><D:prop><C:calendar-timezone>"
                    + _vcal(*_NY_VTIMEZONE).replace("\r\n", "\n")
                    + "</C:calendar-timezone></D:prop></D:set></D:propertyupdate>"
                ).encode()
                assert (
                    await bridge.request(
                        "PROPPATCH",
                        unique_collection,
                        headers=XML_HEADERS,
                        body=tz_body,
                    )
                ).status == 207
            assert (
                await bridge.request(
                    "PUT", href, headers=ICS_HEADERS, body=ics.encode("utf-8")
                )
            ).status == 201
            get_res = await bridge.request("GET", href)
            etag = get_res.header("ETag")
            assert etag is not None
            rep = await bridge.request(
                "REPORT",
                unique_collection,
                headers={"Depth": "1", **XML_HEADERS},
                body=_build_report_xml(mode, href, cal_xml),
            )
            assert rep.status == 207
            return get_res.body.decode("utf-8"), _extract_single_report_data(
                rep.body, href, etag
            )
        finally:
            await bridge.request("DELETE", unique_collection)

    return _LIVE_BRIDGE.run("memory", _run)


_BOOL = st.booleans()
_COMP_MODE_ST = st.sampled_from(["empty", "allprop", "props"])
_CHILD_MODE_ST = st.sampled_from(["none", "allcomp", "subset"])
_DAY_CHOICES_ST = st.sampled_from(
    [
        (2026, 1, 10),
        (2026, 3, 7),
        (2026, 3, 28),
        (2026, 10, 24),
        (2026, 10, 31),
    ]
)
_START_HOUR_ST = st.sampled_from([0, 9, 12, 22])
_FREQ_ST = st.sampled_from(["DAILY", "WEEKLY"])
_INTERVAL_ST = st.integers(min_value=1, max_value=2)
_COUNT_ST = st.integers(min_value=2, max_value=5)
_DATE_DUR_ST = st.sampled_from(["P1D", "P2D"])
_DT_DUR_ST = st.sampled_from(["PT1H", "PT2H", "P1D", "PT24H"])
_WIN_HOUR_ST = st.sampled_from([0, 1, 4, 5, 12, 23])
_WIN_MIN_ST = st.sampled_from([0, 30])
_WIN_SPAN_H_ST = st.sampled_from([1, 6, 24, 72])
_FB_WIN_S_ST = st.integers(min_value=0, max_value=48)
_FB_WIN_SPAN_ST = st.integers(min_value=1, max_value=48)
_FB_LINE_CNT_ST = st.integers(min_value=1, max_value=4)
_FB_TOK_CNT_ST = st.integers(min_value=1, max_value=3)
_FB_START_H_ST = st.integers(min_value=0, max_value=96)
_FB_TYPE_ST = st.sampled_from(_FB_TYPES)
_EX_IDX_BY_COUNT = {c: st.integers(min_value=0, max_value=c - 1) for c in (2, 3, 4, 5)}


def _comp_rule_strategy(
    name: str,
    prop_pool: list[str],
    child_strategies: list[st.SearchStrategy[OracleCompRule]],
) -> st.SearchStrategy[OracleCompRule]:
    prop_list_st = st.lists(
        st.sampled_from(prop_pool), max_size=len(prop_pool), unique=True
    )

    @st.composite
    def _build(draw: st.DrawFn) -> OracleCompRule:
        mode = draw(_COMP_MODE_ST)
        props: tuple[OraclePropRule, ...] = ()
        if mode == "props":
            chosen = draw(prop_list_st)
            props = tuple(OraclePropRule(name=p, novalue=draw(_BOOL)) for p in chosen)
        all_comp = False
        comps: tuple[OracleCompRule, ...] = ()
        if child_strategies and mode != "empty":
            c_mode = draw(_CHILD_MODE_ST)
            if c_mode == "allcomp":
                all_comp = True
            elif c_mode == "subset":
                comps = tuple(draw(s) for s in child_strategies if draw(_BOOL))
        return OracleCompRule(
            name=name,
            all_prop=(mode == "allprop"),
            props=props,
            all_comp=all_comp,
            comps=comps,
        )

    return _build()


_VALARM_RULE = _comp_rule_strategy(
    "VALARM", ["ACTION", "TRIGGER", "DESCRIPTION", "X-AL"], []
)
_VLOCATION_RULE = _comp_rule_strategy("VLOCATION", ["UID", "NAME", "X-CODE"], [])
_VEVENT_RULE = _comp_rule_strategy(
    "VEVENT",
    ["UID", "DTSTAMP", "DTSTART", "SUMMARY", "ATTENDEE", "X-CUSTOM"],
    [_VALARM_RULE, _VLOCATION_RULE],
)
_VTODO_RULE = _comp_rule_strategy("VTODO", ["UID", "SUMMARY"], [])
_XCUSTOM_RULE = _comp_rule_strategy("X-CUSTOM", ["UID", "X-NOTE", "X-CODE"], [])
_VCAL_RULE = _comp_rule_strategy(
    "VCALENDAR",
    ["VERSION", "PRODID", "X-CAL-TAG"],
    [_VEVENT_RULE, _VTODO_RULE, _XCUSTOM_RULE],
)
_ROOT_PROJECTION_RULE = st.one_of(_VCAL_RULE, st.just(OracleCompRule(name="VTODO")))


def _projection_payload_strategy(
    *, include_xml_special: bool = False, allow_top_level_x: bool = False
) -> st.SearchStrategy[str]:
    safe_text = st.text(
        alphabet=st.characters(
            whitelist_categories=("L", "N"),
            whitelist_characters=" -_:&<>éΩ" if include_xml_special else " -_:",
        ),
        min_size=1,
        max_size=12,
    )

    @st.composite
    def _build(draw: st.DrawFn) -> str:
        summary = draw(safe_text)
        x_val = draw(safe_text)
        x_param = draw(safe_text)
        if allow_top_level_x and draw(_BOOL):
            return _vcal(
                f"X-CAL-TAG:{x_val}",
                "BEGIN:X-CUSTOM",
                "UID:x-proj-1",
                f'X-NOTE;X-TAG="{x_param}":{summary}',
                f"X-CODE:{x_val}",
                "END:X-CUSTOM",
            )
        extra: list[str] = [
            "DTSTART:20260715T100000Z",
            f'ATTENDEE;CN="Alice: {x_param}";PARTSTAT=ACCEPTED:mailto:alice@example.com',
        ]
        if draw(st.booleans()):
            extra.append("ATTENDEE;ROLE=OPT-PARTICIPANT:mailto:bob@example.com")
        extra.append(f'X-CUSTOM;X-TAG="{x_param}":val-{x_val}')
        if draw(st.booleans()):
            extra.extend(
                [
                    "BEGIN:VALARM",
                    "ACTION:DISPLAY",
                    "TRIGGER:-PT15M",
                    f"DESCRIPTION:{summary}",
                    f"X-AL:{x_val}",
                    "END:VALARM",
                ]
            )
        if draw(st.booleans()):
            extra.extend(
                [
                    "BEGIN:VLOCATION",
                    "UID:loc-1",
                    f"NAME:{summary}",
                    f"X-CODE:{x_val}",
                    "END:VLOCATION",
                ]
            )
        return _vcal(f"X-CAL-TAG:{x_val}", *_vevent("proj-1", summary, *extra))

    return _build()


def _opt_temporal(val: date | datetime | None) -> str | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return format_utc(val)
    return val.strftime("%Y%m%d")


def _is_valid_date_token(token: str) -> bool:
    if len(token) != 8 or not token.isdigit():
        return False
    try:
        date.fromisoformat(token)
    except ValueError:
        return False
    return True


def _check_rid_contract(actual_rid: object, exp: ExpectedInstance) -> None:
    if not exp.is_recurring:
        assert (
            actual_rid is None
        ), f"Non-recurring component leaked RECURRENCE-ID: {actual_rid!r}"
        return
    exp_rid = _opt_temporal(exp.recurrence_id)
    assert exp_rid is not None
    if not exp.is_initial:
        assert (
            actual_rid == exp_rid
        ), f"Non-initial RECURRENCE-ID {actual_rid!r} != {exp_rid!r}"
        return
    assert actual_rid in (
        None,
        exp_rid,
    ), f"Initial RECURRENCE-ID {actual_rid!r} != {exp_rid!r}"


def _assert_expand_matches(actual_ics: str, expected: list[ExpectedInstance]) -> None:
    tree = parse_ics_tree(actual_ics)
    assert tree is not None
    has_vtz, actual_items = summarize_expanded_wire_tree(tree)
    assert has_vtz is False, f"Expanded payload retained VTIMEZONE:\n{actual_ics}"
    assert (
        len(actual_items) == len(expected)
    ), f"Instance count mismatch: actual={actual_items!r}\nexpected={expected!r}\nics={actual_ics}"
    actual_sorted = sorted(
        actual_items,
        key=lambda item: (
            str(item["comp"]),
            str(item["dtstart"] or ""),
            str(item["summary"]),
            item["recurrence_id"] is not None,
            str(item["recurrence_id"] or ""),
        ),
    )
    exp_sorted = sorted(
        expected,
        key=lambda item: (
            item.comp,
            _opt_temporal(item.dtstart) or "",
            item.summary,
            item.recurrence_id is not None,
            _opt_temporal(item.recurrence_id) or "",
        ),
    )
    for actual, exp in zip(actual_sorted, exp_sorted, strict=True):
        assert actual["forbidden_props"] == [], f"Retained recurrence props: {actual!r}"
        assert actual["has_tzid_param"] is False, f"Retained TZID param: {actual!r}"
        assert actual["has_range_param"] is False, f"Retained RANGE param: {actual!r}"
        assert (
            actual["has_value_date_mismatch"] is False
        ), f"VALUE=DATE param mismatch: {actual!r}"
        tvals = actual["temporal_values"]
        assert isinstance(tvals, list)
        assert all(
            is_valid_utc_token(str(tv)) or _is_valid_date_token(str(tv)) for tv in tvals
        ), f"Invalid temporal token: {tvals!r}"
        assert actual["has_value_date_param"] is any(
            _is_valid_date_token(str(tv)) for tv in tvals
        ), f"VALUE=DATE presence mismatch: {actual!r}"
        assert (actual["comp"], actual["dtstart"], actual["summary"]) == (
            exp.comp,
            _opt_temporal(exp.dtstart),
            exp.summary,
        )
        if exp.requires_dtend:
            assert actual["dtend"] == _opt_temporal(
                exp.dtend
            ), f"Expected DTEND {_opt_temporal(exp.dtend)!r}, got {actual['dtend']!r}"
        elif actual["dtend"] is not None:
            assert actual["dtend"] == _opt_temporal(exp.dtend)
        _check_rid_contract(actual["recurrence_id"], exp)


def _format_local_or_utc(dt: datetime, mode: str) -> tuple[str, str]:
    if mode == "utc":
        return "", dt.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    if mode == "floating":
        return "", dt.strftime("%Y%m%dT%H%M%S")
    if mode == "ny":
        return ";TZID=America/New_York", dt.strftime("%Y%m%dT%H%M%S")
    if mode == "berlin":
        return ";TZID=Europe/Berlin", dt.strftime("%Y%m%dT%H%M%S")
    if mode == "custom":
        return f";TZID={_CUSTOM_TZ_ID}", dt.strftime("%Y%m%dT%H%M%S")
    return ";VALUE=DATE", dt.strftime("%Y%m%d")


def _mode_tz(mode: str) -> tzinfo:
    return {
        "utc": UTC,
        "floating": _NY,
        "ny": _NY,
        "berlin": _BERLIN,
        "custom": _PLUS_0530,
        "date": _NY,
    }[mode]


def _build_master_end_line(
    base_local: datetime, dur_str: str, mode: str, zone: tzinfo, use_dtend: bool
) -> str:
    if not use_dtend:
        return f"DURATION:{dur_str}"
    span = (
        timedelta(days=int(dur_str[1:-1]))
        if dur_str.endswith("D")
        else timedelta(hours=int(dur_str[2:-1]))
    )
    end_local = (
        datetime(
            (base_local.date() + span).year,
            (base_local.date() + span).month,
            (base_local.date() + span).day,
            0,
            0,
            tzinfo=zone,
        )
        if mode == "date"
        else (base_local.astimezone(UTC) + span).astimezone(zone)
    )
    e_param, e_tok = _format_local_or_utc(end_local, mode)
    return f"DTEND{e_param}:{e_tok}"


def _draw_rdate_line(
    draw: st.DrawFn,
    base_local: datetime,
    offset_days: int,
    start_hour: int,
    mode: str,
    zone: tzinfo,
) -> str:
    rd_date = base_local.date() + timedelta(days=offset_days)
    rd_dt = datetime(
        rd_date.year, rd_date.month, rd_date.day, start_hour, 0, tzinfo=zone
    )
    if mode == "utc" and draw(st.booleans()):
        rhs = (
            format_utc(rd_dt + timedelta(hours=draw(st.sampled_from([1, 4]))))
            if draw(st.booleans())
            else draw(st.sampled_from(["PT1H", "PT4H"]))
        )
        return f"RDATE;VALUE=PERIOD:{format_utc(rd_dt)}/{rhs}"
    rd_param, rd_tok = _format_local_or_utc(rd_dt, mode)
    return f"RDATE{rd_param}:{rd_tok}"


def _draw_override_blocks(
    draw: st.DrawFn,
    base_local: datetime,
    count: int,
    step_days: int,
    start_hour: int,
    mode: str,
    zone: tzinfo,
    *,
    allow_this_and_future: bool,
) -> list[str]:
    lines: list[str] = []
    used: set[int] = set()
    for ov_num in range(draw(st.integers(min_value=0, max_value=2))):
        idx = draw(st.integers(min_value=0, max_value=count - 1))
        if idx in used:
            continue
        used.add(idx)
        orig_day = base_local.date() + timedelta(days=idx * step_days)
        orig_dt = datetime(
            orig_day.year, orig_day.month, orig_day.day, start_hour, 0, tzinfo=zone
        )
        new_day = orig_day + timedelta(days=draw(st.sampled_from([-2, 0, 2, 4])))
        hour_shift = 0 if mode == "date" else draw(st.sampled_from([-3, 0, 3]))
        new_dt = datetime(
            new_day.year,
            new_day.month,
            new_day.day,
            (start_hour + hour_shift) % 24,
            0,
            tzinfo=zone,
        )
        ov_param, new_tok = _format_local_or_utc(new_dt, mode)
        rid_param, rid_tok = _format_local_or_utc(orig_dt, mode)
        range_sfx = (
            ";RANGE=THISANDFUTURE"
            if allow_this_and_future and draw(st.booleans())
            else ""
        )
        end_line = (
            _build_master_end_line(
                new_dt,
                draw(st.sampled_from(["P1D", "P2D"])),
                mode,
                zone,
                draw(st.booleans()),
            )
            if mode == "date"
            else f"DURATION:{draw(st.sampled_from(['PT30M', 'PT3H', 'P1D', 'PT24H']))}"
        )
        lines.extend(
            _vevent(
                "rec-pbt-1",
                f"Override-{ov_num}",
                f"DTSTART{ov_param}:{new_tok}",
                end_line,
                f"RECURRENCE-ID{rid_param}{range_sfx}:{rid_tok}",
            )
        )
    return lines


def _recurring_vevent_case_strategy(
    *,
    allow_this_and_future: bool,
    allow_orphan: bool = False,
    modes: tuple[str, ...] = ("utc", "floating", "ny", "berlin", "custom", "date"),
) -> st.SearchStrategy[tuple[str, OracleTimeRange, tzinfo]]:
    mode_st = st.sampled_from(modes)

    @st.composite
    def _build(draw: st.DrawFn) -> tuple[str, OracleTimeRange, tzinfo]:
        mode = draw(mode_st)
        default_tz = _NY if mode in ("floating", "date") else UTC
        zone = _mode_tz(mode)
        base_day = draw(_DAY_CHOICES_ST)
        start_hour = 0 if mode == "date" else draw(_START_HOUR_ST)
        base_local = datetime(
            base_day[0], base_day[1], base_day[2], start_hour, 0, tzinfo=zone
        )
        param, start_tok = _format_local_or_utc(base_local, mode)
        freq = draw(_FREQ_ST)
        interval = draw(_INTERVAL_ST)
        count = draw(_COUNT_ST)
        step_days = interval * (7 if freq == "WEEKLY" else 1)
        dur_str = draw(_DATE_DUR_ST if mode == "date" else _DT_DUR_ST)
        end_line = _build_master_end_line(
            base_local,
            dur_str,
            mode,
            zone,
            draw(_BOOL),
        )
        master_extra = [
            f"DTSTART{param}:{start_tok}",
            end_line,
            f"RRULE:FREQ={freq};INTERVAL={interval};COUNT={count}",
        ]
        if draw(_BOOL):
            ex_day = base_local.date() + timedelta(
                days=draw(_EX_IDX_BY_COUNT[count]) * step_days
            )
            ex_dt = base_local.replace(
                year=ex_day.year, month=ex_day.month, day=ex_day.day
            )
            ex_param, ex_tok = _format_local_or_utc(ex_dt, mode)
            master_extra.append(f"EXDATE{ex_param}:{ex_tok}")
        if draw(_BOOL):
            master_extra.append(
                _draw_rdate_line(
                    draw, base_local, count * step_days + 1, start_hour, mode, zone
                )
            )
        lines = [
            *_VTIMEZONES_BY_MODE.get(mode, ()),
            *_vevent("rec-pbt-1", "Master", *master_extra),
            *_draw_override_blocks(
                draw,
                base_local,
                count,
                step_days,
                start_hour,
                mode,
                zone,
                allow_this_and_future=allow_this_and_future,
            ),
        ]
        if allow_orphan and draw(_BOOL):
            orph_day = base_local.date() + timedelta(days=1)
            orph_dt = datetime(
                orph_day.year, orph_day.month, orph_day.day, start_hour, 0, tzinfo=zone
            )
            orph_param, orph_tok = _format_local_or_utc(orph_dt, mode)
            lines.extend(
                _vevent(
                    "orphan-1",
                    "Orphan",
                    f"DTSTART{orph_param}:{orph_tok}",
                    _build_master_end_line(
                        orph_dt, dur_str, mode, zone, mode == "date"
                    ),
                    f"RECURRENCE-ID{orph_param}:{orph_tok}",
                )
            )
        # Include US/EU DST transition hours (01:00Z, 04:00Z) and :30 offsets.
        win_day = base_local.date() + timedelta(
            days=draw(st.integers(min_value=-2, max_value=count * step_days + 2))
        )
        win_start = datetime(
            win_day.year,
            win_day.month,
            win_day.day,
            draw(_WIN_HOUR_ST),
            draw(_WIN_MIN_ST),
            tzinfo=UTC,
        )
        window = OracleTimeRange(
            start=win_start,
            end=win_start + timedelta(hours=draw(_WIN_SPAN_H_ST)),
        )
        return _vcal(*lines), window, default_tz

    return _build()


def _freebusy_case_strategy(
    *, allow_zero_duration: bool = True, allow_huge_duration: bool = True
) -> st.SearchStrategy[tuple[str, OracleTimeRange]]:
    dur_choices = ["PT1H", "PT6H", "P1D"]
    if allow_zero_duration:
        dur_choices.append("PT0S")
    if allow_huge_duration:
        dur_choices.append("P3650000D")
    dur_st = st.sampled_from(dur_choices)
    len_st = st.sampled_from(
        [0, 1, 4, 12, 24] if allow_zero_duration else [1, 4, 12, 24]
    )

    @st.composite
    def _build(draw: st.DrawFn) -> tuple[str, OracleTimeRange]:
        base = datetime(2026, 7, 10, 0, 0, tzinfo=UTC)
        win_s = base + timedelta(hours=draw(_FB_WIN_S_ST))
        win_e = win_s + timedelta(hours=draw(_FB_WIN_SPAN_ST))
        fb_lines: list[str] = [
            "BEGIN:VFREEBUSY",
            "UID:fb-pbt-1",
            "DTSTAMP:20260701T000000Z",
            "ORGANIZER:mailto:alice@example.com",
            f"DTSTART:{format_utc(base)}",
            f"DTEND:{format_utc(base + timedelta(days=5))}",
        ]
        for _ in range(draw(_FB_LINE_CNT_ST)):
            fbtype = draw(_FB_TYPE_ST)
            tokens: list[str] = []
            for _ in range(draw(_FB_TOK_CNT_ST)):
                p_start = base + timedelta(hours=draw(_FB_START_H_ST))
                rhs = (
                    draw(dur_st)
                    if draw(_BOOL)
                    else format_utc(p_start + timedelta(hours=draw(len_st)))
                )
                tokens.append(f"{format_utc(p_start)}/{rhs}")
            param = "" if fbtype == "BUSY" and draw(_BOOL) else f";FBTYPE={fbtype}"
            fb_lines.append(f"FREEBUSY{param}:{','.join(tokens)}")
        fb_lines.append("END:VFREEBUSY")
        return _vcal(*fb_lines), OracleTimeRange(start=win_s, end=win_e)

    return _build()


def _assert_projected_matches(
    actual_ics: str, root: IcsComp, rule: OracleCompRule
) -> None:
    expected = project_calendar_tree(root, rule)
    actual = parse_ics_tree(actual_ics)
    assert (actual.as_tree_dict() if actual is not None else None) == (
        expected.as_tree_dict() if expected is not None else None
    )
    assert missing_colon_novalue_lines(actual_ics, rule) == []


@pytest.mark.spec_invariant("I-QUERY-012")
@given(
    ics=_projection_payload_strategy(allow_top_level_x=True),
    rule=_ROOT_PROJECTION_RULE,
)
def test_diff_calendar_data_projection_direct(ics: str, rule: OracleCompRule) -> None:
    """I-QUERY-012: `<C:comp>`, `<C:allcomp>`, `<C:allprop>`, `novalue`, and `X-*` match oracle."""
    root = parse_ics_tree(ics)
    assert root is not None
    actual_ics = apply_calendar_data_spec(
        ics, CalendarDataSpec(comp=_to_engine_comp(rule))
    )
    _assert_projected_matches(actual_ics, root, rule)


@pytest.mark.spec_invariant("I-QUERY-012")
@settings(max_examples=20)
@given(
    ics=_projection_payload_strategy(include_xml_special=True),
    rule=_ROOT_PROJECTION_RULE,
    mode=st.sampled_from(["query", "multiget"]),
)
def test_diff_calendar_data_projection_live(
    ics: str, rule: OracleCompRule, mode: str
) -> None:
    """I-QUERY-012: live HTTP/XML REPORT projection matches clean-room oracle."""
    stored, actual_ics = _live_report_roundtrip(
        ics,
        f"<C:calendar-data>{_rule_to_xml(rule)}</C:calendar-data>",
        mode,
        collection="/p/",
    )
    root = parse_ics_tree(stored)
    assert root is not None
    _assert_projected_matches(actual_ics, root, rule)


@pytest.mark.spec_invariant("I-QUERY-012")
@settings(max_examples=20)
@given(
    ics=_projection_payload_strategy(include_xml_special=True),
    mode=st.sampled_from(["query", "multiget"]),
)
def test_diff_calendar_data_empty_returns_verbatim_live(ics: str, mode: str) -> None:
    """I-QUERY-012: empty `<C:calendar-data/>` returns the stored resource verbatim (LF-normalized)."""
    stored, actual_ics = _live_report_roundtrip(
        ics, "<C:calendar-data/>", mode, collection="/pv/"
    )
    assert actual_ics == stored.replace("\r\n", "\n")


@pytest.mark.spec_invariant("I-QUERY-012")
@settings(max_examples=20)
@given(
    ics=_projection_payload_strategy(include_xml_special=True),
    mode=st.sampled_from(["query", "multiget"]),
    prop_order=st.sampled_from(
        [
            (
                '<C:prop name="ATTENDEE" novalue="yes"/>',
                '<C:prop name="ATTENDEE" novalue="no"/>',
            ),
            (
                '<C:prop name="ATTENDEE" novalue="no"/>',
                '<C:prop name="ATTENDEE" novalue="yes"/>',
            ),
        ]
    ),
    comp_order=st.sampled_from(
        [
            (
                '<C:comp name="VEVENT"><C:prop name="SUMMARY"/></C:comp>',
                '<C:comp name="VEVENT"/>',
            ),
            (
                '<C:comp name="VEVENT"/>',
                '<C:comp name="VEVENT"><C:prop name="SUMMARY"/></C:comp>',
            ),
        ]
    ),
)
def test_diff_calendar_data_duplicate_merge_live(
    ics: str, mode: str, prop_order: tuple[str, str], comp_order: tuple[str, str]
) -> None:
    """I-QUERY-012: duplicate `<C:prop>`/`<C:comp>` merge order-independently in XML."""
    prop_xml = (
        f'<C:calendar-data><C:comp name="VCALENDAR"><C:comp name="VEVENT">'
        f"{prop_order[0]}{prop_order[1]}</C:comp></C:comp></C:calendar-data>"
    )
    stored, actual_prop = _live_report_roundtrip(ics, prop_xml, mode, collection="/mp/")
    root = parse_ics_tree(stored)
    assert root is not None
    dup_prop_rule = OracleCompRule(
        name="VCALENDAR",
        comps=(
            OracleCompRule(
                name="VEVENT",
                props=(
                    OraclePropRule(name="ATTENDEE", novalue=True),
                    OraclePropRule(name="ATTENDEE", novalue=False),
                ),
            ),
        ),
    )
    _assert_projected_matches(actual_prop, root, dup_prop_rule)

    comp_xml = (
        f'<C:calendar-data><C:comp name="VCALENDAR">{comp_order[0]}{comp_order[1]}'
        "</C:comp></C:calendar-data>"
    )
    _, actual_comp = _live_report_roundtrip(ics, comp_xml, mode, collection="/mc/")
    dup_comp_rule = OracleCompRule(
        name="VCALENDAR",
        comps=(
            OracleCompRule(name="VEVENT", props=(OraclePropRule(name="SUMMARY"),)),
            OracleCompRule(name="VEVENT"),
        ),
    )
    _assert_projected_matches(actual_comp, root, dup_comp_rule)


@pytest.mark.spec_invariant("I-QUERY-013")
@given(
    case=_recurring_vevent_case_strategy(
        allow_this_and_future=False,
        modes=("utc", "floating", "ny", "berlin", "custom", "date"),
    )
)
def test_diff_calendar_data_expand_recurring_direct(
    case: tuple[str, OracleTimeRange, tzinfo],
) -> None:
    """I-QUERY-013: `<C:expand>` matches clean-room oracle across RRULE/RDATE/EXDATE/overrides/TZ."""
    ics, window, default_tz = case
    root = parse_ics_tree(ics)
    assert root is not None
    expected = expand_calendar_oracle(
        root, window, default_tz=default_tz, tz_map=_TZ_MAP
    )
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=default_tz), expected
    )


@pytest.mark.spec_invariant("I-QUERY-013")
@given(
    comp_kind=st.sampled_from(
        [
            "vtodo_dtstart_due",
            "vtodo_dur",
            "vtodo_dtstart_only",
            "vtodo_due",
            "vtodo_completed_created",
            "vtodo_completed_only",
            "vtodo_created",
            "vtodo_bare",
            "vjournal_dt",
            "vjournal_date",
        ]
    ),
    win_offset_h=st.sampled_from([-24, -1, 0, 1, 24]),
    win_span_h=st.sampled_from([1, 24, 48]),
)
def test_diff_calendar_data_expand_vtodo_and_vjournal_direct(
    comp_kind: str, win_offset_h: int, win_span_h: int
) -> None:
    """I-QUERY-013: `<C:expand>` covers all 8 VTODO rows and VJOURNAL rows of RFC 4791 §9.9."""
    base = datetime(2026, 7, 15, 12, 0, tzinfo=UTC)
    window = OracleTimeRange(
        start=base + timedelta(hours=win_offset_h),
        end=base + timedelta(hours=win_offset_h + win_span_h),
    )
    bodies = {
        "vtodo_dtstart_due": "BEGIN:VTODO\r\nUID:t0\r\nDTSTAMP:20260701T000000Z\r\nDTSTART:20260715T110000Z\r\nDUE:20260715T130000Z\r\nSUMMARY:SD\r\nEND:VTODO",
        "vtodo_dur": "BEGIN:VTODO\r\nUID:t1\r\nDTSTAMP:20260701T000000Z\r\nDTSTART:20260715T120000Z\r\nDURATION:PT2H\r\nSUMMARY:Dur\r\nEND:VTODO",
        "vtodo_dtstart_only": "BEGIN:VTODO\r\nUID:t2\r\nDTSTAMP:20260701T000000Z\r\nDTSTART:20260715T120000Z\r\nSUMMARY:StartOnly\r\nEND:VTODO",
        "vtodo_due": "BEGIN:VTODO\r\nUID:t3\r\nDTSTAMP:20260701T000000Z\r\nDUE:20260715T120000Z\r\nSUMMARY:DueOnly\r\nEND:VTODO",
        "vtodo_completed_created": "BEGIN:VTODO\r\nUID:t4\r\nDTSTAMP:20260701T000000Z\r\nCREATED:20260715T100000Z\r\nCOMPLETED:20260715T140000Z\r\nSUMMARY:CC\r\nEND:VTODO",
        "vtodo_completed_only": "BEGIN:VTODO\r\nUID:t5\r\nDTSTAMP:20260701T000000Z\r\nCOMPLETED:20260715T120000Z\r\nSUMMARY:CompOnly\r\nEND:VTODO",
        "vtodo_created": "BEGIN:VTODO\r\nUID:t6\r\nDTSTAMP:20260701T000000Z\r\nCREATED:20260715T120000Z\r\nSUMMARY:CreatedOnly\r\nEND:VTODO",
        "vtodo_bare": "BEGIN:VTODO\r\nUID:t7\r\nDTSTAMP:20260701T000000Z\r\nSUMMARY:Bare\r\nEND:VTODO",
        "vjournal_dt": "BEGIN:VJOURNAL\r\nUID:j1\r\nDTSTAMP:20260701T000000Z\r\nDTSTART:20260715T120000Z\r\nSUMMARY:JournalDT\r\nEND:VJOURNAL",
        "vjournal_date": "BEGIN:VJOURNAL\r\nUID:j2\r\nDTSTAMP:20260701T000000Z\r\nDTSTART;VALUE=DATE:20260715\r\nRDATE;VALUE=DATE:20260716\r\nEXDATE;VALUE=DATE:20260715\r\nSUMMARY:JournalDate\r\nEND:VJOURNAL",
    }
    ics = _vcal(bodies[comp_kind])
    root = parse_ics_tree(ics)
    assert root is not None
    expected = expand_calendar_oracle(root, window, default_tz=UTC, tz_map=_TZ_MAP)
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=UTC), expected
    )


@pytest.mark.spec_invariant("I-QUERY-013")
@settings(max_examples=20)
@given(
    case=_recurring_vevent_case_strategy(
        allow_this_and_future=True,
        modes=("utc", "floating", "ny", "berlin", "custom", "date"),
    ),
    mode=st.sampled_from(["query", "multiget"]),
)
def test_diff_calendar_data_expand_live(
    case: tuple[str, OracleTimeRange, tzinfo], mode: str
) -> None:
    """I-QUERY-013: live HTTP/XML REPORT `<C:expand>` matches clean-room oracle."""
    ics, window, default_tz = case
    root = parse_ics_tree(ics)
    assert root is not None
    expected = expand_calendar_oracle(
        root, window, default_tz=default_tz, tz_map=_TZ_MAP
    )
    cal_xml = (
        "<C:calendar-data>"
        f'<C:expand start="{format_utc(window.start)}" end="{format_utc(window.end)}"/>'
        "</C:calendar-data>"
    )
    _, actual_ics = _live_report_roundtrip(
        ics, cal_xml, mode, collection="/e/", default_tz=default_tz
    )
    _assert_expand_matches(actual_ics, expected)


@pytest.mark.spec_invariant("I-QUERY-013", "I-QUERY-015")
@given(
    rdate_form=st.sampled_from(["20260715T140000Z", "PT4H"]),
    win_hour=st.sampled_from([8, 10, 12, 14]),
)
def test_diff_expand_and_limit_rdate_period_override_direct(
    rdate_form: str, win_hour: int
) -> None:
    """I-QUERY-013/015: `RDATE;VALUE=PERIOD` overridden and moved outside window."""
    ics = _vcal(
        *_vevent(
            "rdp-1",
            "Master",
            "DTSTART:20260710T100000Z",
            "DURATION:PT1H",
            f"RDATE;VALUE=PERIOD:20260715T100000Z/{rdate_form}",
        ),
        *_vevent(
            "rdp-1",
            "OvPeriod",
            "DTSTART:20260720T100000Z",
            "DURATION:PT30M",
            "RECURRENCE-ID:20260715T100000Z",
        ),
    )
    win_start = datetime(2026, 7, 15, win_hour, 0, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=1))
    root = parse_ics_tree(ics)
    assert root is not None
    tr = TimeRange(format_utc(window.start), format_utc(window.end))
    act_lim = parse_ics_tree(
        apply_calendar_data_spec(
            ics, CalendarDataSpec(limit_recurrence_set=tr), default_tz=UTC
        )
    )
    assert act_lim is not None
    assert extract_limit_recurrence_wire_summary(
        act_lim
    ) == limit_recurrence_set_oracle(root, window, default_tz=UTC, tz_map=_TZ_MAP)
    _assert_expand_matches(
        apply_calendar_data_spec(ics, CalendarDataSpec(expand=tr), default_tz=UTC),
        expand_calendar_oracle(root, window, default_tz=UTC, tz_map=_TZ_MAP),
    )


@pytest.mark.spec_invariant("I-QUERY-013")
@given(summary_tag=st.sampled_from(["alpha", "beta-1", "custom_tag"]))
def test_diff_expand_preserves_x_extensions_without_master_leak(
    summary_tag: str,
) -> None:
    """I-QUERY-013: `<C:expand>` keeps VLOCATION and X-* props/params on matching source only."""
    ics = _vcal(
        "BEGIN:VEVENT",
        "UID:x-1",
        "DTSTAMP:20260701T000000Z",
        "DTSTART:20260710T100000Z",
        "DURATION:PT1H",
        "RRULE:FREQ=DAILY;COUNT=3",
        "ATTENDEE;CN=A:mailto:a@example.com",
        f"ATTENDEE;CN=B;X-ROLE={summary_tag}:mailto:b@example.com",
        f"SUMMARY;X-TAG={summary_tag}:Master",
        "X-MASTER-PROP:keep",
        "BEGIN:VLOCATION",
        "UID:loc-m",
        "NAME:Room M",
        "END:VLOCATION",
        "END:VEVENT",
        *_vevent(
            "x-1",
            "Ov",
            "DTSTART:20260711T140000Z",
            "DURATION:PT1H",
            "RECURRENCE-ID:20260711T100000Z",
            "X-OVERRIDE-PROP:yes",
        ),
    )
    tree = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(expand=TimeRange("20260711T000000Z", "20260713T000000Z")),
            default_tz=UTC,
        )
    )
    assert tree is not None
    by_summary: dict[str, IcsComp] = {}
    for comp in tree.components:
        sum_prop = comp.first_prop("SUMMARY")
        assert sum_prop is not None
        by_summary[sum_prop.value] = comp
    master_inst = by_summary["Master"]
    ov_inst = by_summary["Ov"]
    assert master_inst.first_prop("X-MASTER-PROP") is not None
    assert [c.name for c in master_inst.components] == ["VLOCATION"]
    master_sum = master_inst.first_prop("SUMMARY")
    assert master_sum is not None and master_sum.param_values("X-TAG") == (summary_tag,)
    attendees = master_inst.props_named("ATTENDEE")
    assert len(attendees) == 2 and attendees[1].param_values("X-ROLE") == (summary_tag,)
    assert ov_inst.first_prop("X-OVERRIDE-PROP") is not None
    assert ov_inst.first_prop("X-MASTER-PROP") is None
    assert ov_inst.components == ()


@pytest.mark.spec_invariant("I-QUERY-013")
@given(
    ov_shift_h=st.sampled_from([-3, 0, 3]),
    ov_dur_h=st.sampled_from([1, 4]),
    win_day=st.sampled_from([10, 11, 12, 13, 14]),
    win_hour=st.sampled_from([0, 9, 12, 15]),
)
def test_diff_expand_this_and_future_direct(
    ov_shift_h: int, ov_dur_h: int, win_day: int, win_hour: int
) -> None:
    """I-QUERY-013: `<C:expand>` with `RANGE=THISANDFUTURE` override."""
    ics = _vcal(
        *_vevent(
            "exp-tf-1",
            "Master",
            "DTSTART:20260710T100000Z",
            "DURATION:PT1H",
            "RRULE:FREQ=DAILY;COUNT=5",
        ),
        *_vevent(
            "exp-tf-1",
            "Future",
            f"DTSTART:20260712T{10 + ov_shift_h:02d}0000Z",
            f"DURATION:PT{ov_dur_h}H",
            "RECURRENCE-ID;RANGE=THISANDFUTURE:20260712T100000Z",
        ),
    )
    win_start = datetime(2026, 7, win_day, win_hour, 0, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=6))
    root = parse_ics_tree(ics)
    assert root is not None
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=UTC),
        expand_calendar_oracle(root, window, default_tz=UTC, tz_map=_TZ_MAP),
    )


@pytest.mark.spec_invariant("I-QUERY-013")
@given(
    base_day=st.sampled_from([(2026, 3, 8), (2026, 11, 1)]),
    win_hour=st.sampled_from([0, 4, 5, 6, 12]),
)
def test_diff_expand_implicit_all_day_dst_direct(
    base_day: tuple[int, int, int], win_hour: int
) -> None:
    """I-QUERY-013: implicit 1-day `VALUE=DATE` VEVENT preserves `VALUE=DATE` without synthesizing `DTEND`."""
    d_tok = f"{base_day[0]:04d}{base_day[1]:02d}{base_day[2]:02d}"
    ics = _vcal(*_vevent("ad-1", "AllDay", f"DTSTART;VALUE=DATE:{d_tok}"))
    win_start = datetime(base_day[0], base_day[1], base_day[2], win_hour, 0, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=72))
    root = parse_ics_tree(ics)
    assert root is not None
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=_NY),
        expand_calendar_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP),
    )


@pytest.mark.spec_invariant("I-QUERY-013")
@given(base_day=st.sampled_from([(2026, 3, 8), (2026, 11, 1)]))
def test_control_expand_value_date_without_duration_dst(
    base_day: tuple[int, int, int],
) -> None:
    """Passing control (#399): `VALUE=DATE` VEVENT without `DURATION` uses nominal day bounds."""
    d_tok = f"{base_day[0]:04d}{base_day[1]:02d}{base_day[2]:02d}"
    ics = _vcal(*_vevent("ctrl-1", "AllDayCtrl", f"DTSTART;VALUE=DATE:{d_tok}"))
    nxt = datetime(
        base_day[0], base_day[1], base_day[2], tzinfo=UTC
    ).date() + timedelta(days=1)
    win_start = datetime(nxt.year, nxt.month, nxt.day, 4, 30, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=1))
    root = parse_ics_tree(ics)
    assert root is not None
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=_NY),
        expand_calendar_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP),
    )


@pytest.mark.spec_invariant("I-QUERY-013")
@pytest.mark.parametrize(
    ("todo_lines", "probe_day"),
    [
        (
            ("DTSTART;VALUE=DATE:20260308", "DUE;VALUE=DATE:20260309"),
            (2026, 3, 9),
        ),
        (
            ("DTSTART;VALUE=DATE:20260715", "DURATION:P1D"),
            (2026, 7, 16),
        ),
    ],
)
def test_control_expand_vtodo_due_dst_and_non_dst_p1d(
    todo_lines: tuple[str, ...], probe_day: tuple[int, int, int]
) -> None:
    """Passing control (#399): VTODO `DTSTART+DUE` across DST and non-DST `P1D` pass."""
    ics = _vcal(
        "BEGIN:VTODO",
        "UID:tc-1",
        "DTSTAMP:20260101T000000Z",
        *todo_lines,
        "SUMMARY:TC",
        "END:VTODO",
    )
    win_start = datetime(probe_day[0], probe_day[1], probe_day[2], 4, 30, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=1))
    root = parse_ics_tree(ics)
    assert root is not None
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=_NY),
        expand_calendar_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP),
    )


@pytest.mark.spec_invariant("I-QUERY-015")
@pytest.mark.parametrize(
    ("master_start", "master_end", "ov_rid", "ov_start", "ov_end", "probe_day"),
    [
        (
            "DTSTART;VALUE=DATE:20260714",
            "DTEND;VALUE=DATE:20260715",
            "RECURRENCE-ID;VALUE=DATE:20260715",
            "DTSTART;VALUE=DATE:20260722",
            "DTEND;VALUE=DATE:20260723",
            (2026, 7, 16),
        ),
        (
            "DTSTART;VALUE=DATE:20260714",
            "DURATION:P1D",
            "RECURRENCE-ID;VALUE=DATE:20260715",
            "DTSTART;VALUE=DATE:20260722",
            "DURATION:P1D",
            (2026, 7, 16),
        ),
    ],
)
def test_control_limit_recurrence_set_non_dst_dtend_and_p1d(
    master_start: str,
    master_end: str,
    ov_rid: str,
    ov_start: str,
    ov_end: str,
    probe_day: tuple[int, int, int],
) -> None:
    """Passing control (#399): `<C:limit-recurrence-set>` with non-DST `DTEND` and `P1D` passes."""
    ics = _vcal(
        *_vevent(
            "lrc-1", "Master", master_start, master_end, "RRULE:FREQ=DAILY;COUNT=3"
        ),
        *_vevent("lrc-1", "MovedOut", ov_start, ov_end, ov_rid),
    )
    win_start = datetime(probe_day[0], probe_day[1], probe_day[2], 4, 30, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=1))
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=_NY,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP)


@pytest.mark.spec_invariant("I-QUERY-015")
def test_limit_recurrence_set_value_date_dtend_dst() -> None:
    """Regression (#399): `<C:limit-recurrence-set>` preserves nominal days for `VALUE=DATE` `DTEND`."""
    ics = _vcal(
        *_vevent(
            "lrd-1",
            "Master",
            "DTSTART;VALUE=DATE:20260307",
            "DTEND;VALUE=DATE:20260308",
            "RRULE:FREQ=DAILY;COUNT=3",
        ),
        *_vevent(
            "lrd-1",
            "MovedOut",
            "DTSTART;VALUE=DATE:20260315",
            "DTEND;VALUE=DATE:20260316",
            "RECURRENCE-ID;VALUE=DATE:20260308",
        ),
    )
    window = OracleTimeRange(
        start=datetime(2026, 3, 9, 4, 30, tzinfo=UTC),
        end=datetime(2026, 3, 9, 5, 30, tzinfo=UTC),
    )
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=_NY,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP)


@pytest.mark.spec_invariant("I-QUERY-013")
@pytest.mark.parametrize(
    ("dtstart_line", "probe_day"),
    [
        ("DTSTART;VALUE=DATE:20260308", (2026, 3, 9)),
        ("DTSTART;TZID=America/New_York:20260308T000000", (2026, 3, 9)),
        ("DTSTART:20261101T000000", (2026, 11, 2)),
    ],
)
def test_expand_vevent_nominal_p1d_dst(
    dtstart_line: str, probe_day: tuple[int, int, int]
) -> None:
    """Regression (#399): `VEVENT` with `DURATION:P1D` uses nominal calendar days across DST."""
    ics = _vcal(*_vevent("p1d-1", "NominalDay", dtstart_line, "DURATION:P1D"))
    win_start = datetime(probe_day[0], probe_day[1], probe_day[2], 4, 30, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=1))
    root = parse_ics_tree(ics)
    assert root is not None
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=_NY),
        expand_calendar_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP),
    )


@pytest.mark.spec_invariant("I-QUERY-013")
def test_expand_vtodo_nominal_p1d_dst() -> None:
    """Regression (#399): `VTODO` with `DURATION:P1D` uses nominal calendar days across DST."""
    ics = _vcal(
        "BEGIN:VTODO",
        "UID:tp1d-1",
        "DTSTAMP:20260101T000000Z",
        "DTSTART;VALUE=DATE:20260308",
        "DURATION:P1D",
        "SUMMARY:TodoDay",
        "END:VTODO",
    )
    window = OracleTimeRange(
        start=datetime(2026, 3, 9, 4, 30, tzinfo=UTC),
        end=datetime(2026, 3, 9, 5, 30, tzinfo=UTC),
    )
    root = parse_ics_tree(ics)
    assert root is not None
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=_NY),
        expand_calendar_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP),
    )


@pytest.mark.spec_invariant("I-QUERY-015")
def test_limit_recurrence_set_nominal_p1d_dst() -> None:
    """Regression (#399): `<C:limit-recurrence-set>` uses nominal days for `P1D` overrides across DST."""
    ics = _vcal(
        *_vevent(
            "lp1d-1",
            "Master",
            "DTSTART;VALUE=DATE:20260307",
            "DURATION:P1D",
            "RRULE:FREQ=DAILY;COUNT=3",
        ),
        *_vevent(
            "lp1d-1",
            "MovedOut",
            "DTSTART;VALUE=DATE:20260315",
            "DURATION:P1D",
            "RECURRENCE-ID;VALUE=DATE:20260308",
        ),
    )
    window = OracleTimeRange(
        start=datetime(2026, 3, 9, 4, 30, tzinfo=UTC),
        end=datetime(2026, 3, 9, 5, 30, tzinfo=UTC),
    )
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=_NY,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP)


@pytest.mark.spec_invariant("I-QUERY-015")
def test_control_limit_recurrence_set_tzid_this_and_future() -> None:
    """Passing control (#401): `TZID` `DATE-TIME` with `RANGE=THISANDFUTURE` does not crash."""
    ics = _vcal(
        *_NY_VTIMEZONE,
        *_vevent(
            "tf-ctrl-1",
            "Master",
            "DTSTART;TZID=America/New_York:20260110T000000",
            "DURATION:PT1H",
            "RRULE:FREQ=WEEKLY;INTERVAL=1;COUNT=2",
        ),
        *_vevent(
            "tf-ctrl-1",
            "Future",
            "DTSTART;TZID=America/New_York:20260110T020000",
            "DURATION:PT30M",
            "RECURRENCE-ID;TZID=America/New_York;RANGE=THISANDFUTURE:20260110T000000",
        ),
    )
    window = OracleTimeRange(
        start=datetime(2026, 1, 17, 6, 30, tzinfo=UTC),
        end=datetime(2026, 1, 17, 8, 0, tzinfo=UTC),
    )
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=_NY,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP)


@pytest.mark.spec_invariant("I-QUERY-015")
def test_limit_recurrence_set_floating_this_and_future() -> None:
    """Regression test (#401): floating `DATE-TIME` with `RANGE=THISANDFUTURE` in `<C:limit-recurrence-set>`."""
    ics = _vcal(
        *_vevent(
            "tf-fl-1",
            "Master",
            "DTSTART:20260110T000000",
            "DURATION:PT1H",
            "RRULE:FREQ=WEEKLY;INTERVAL=1;COUNT=2",
        ),
        *_vevent(
            "tf-fl-1",
            "Future",
            "DTSTART:20260110T020000",
            "DURATION:PT30M",
            "RECURRENCE-ID;RANGE=THISANDFUTURE:20260110T000000",
        ),
    )
    window = OracleTimeRange(
        start=datetime(2026, 1, 17, 6, 30, tzinfo=UTC),
        end=datetime(2026, 1, 17, 8, 0, tzinfo=UTC),
    )
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=_NY,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP)


@pytest.mark.spec_invariant("I-QUERY-015")
@given(
    case=_recurring_vevent_case_strategy(
        allow_this_and_future=True,
        allow_orphan=True,
        modes=("utc", "floating", "ny", "berlin", "custom", "date"),
    )
)
def test_diff_calendar_data_limit_recurrence_set_direct(
    case: tuple[str, OracleTimeRange, tzinfo],
) -> None:
    """I-QUERY-015: `<C:limit-recurrence-set>` keeps masters + impacting overrides (incl. THISANDFUTURE)."""
    ics, window, default_tz = case
    root = parse_ics_tree(ics)
    assert root is not None
    spec = CalendarDataSpec(
        limit_recurrence_set=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(ics, spec, default_tz=default_tz)
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(
        root, window, default_tz=default_tz, tz_map=_TZ_MAP
    )


@pytest.mark.spec_invariant("I-QUERY-015")
@given(
    base_day=st.sampled_from(
        [(2026, 3, 7), (2026, 3, 28), (2026, 10, 24), (2026, 10, 31)]
    ),
    zone_name=st.sampled_from(["America/New_York", "Europe/Berlin"]),
    start_hour=st.sampled_from([0, 9, 22]),
    day_shift=st.sampled_from([-1, 0, 1]),
    hour_shift=st.sampled_from([-1, 0, 1]),
    master_dur=st.sampled_from(["PT1H", "PT3H"]),
    ov_dur=st.sampled_from(["PT30M", "PT4H"]),
    win_day_offset=st.sampled_from([0, 1, 2, 3]),
    win_hour=st.sampled_from([0, 4, 6, 12, 18]),
)
def test_diff_limit_recurrence_set_this_and_future_dst_direct(
    base_day: tuple[int, int, int],
    zone_name: str,
    start_hour: int,
    day_shift: int,
    hour_shift: int,
    master_dur: str,
    ov_dur: str,
    win_day_offset: int,
    win_hour: int,
) -> None:
    """I-QUERY-015: `RANGE=THISANDFUTURE` override shifting/resizing across valid DST wall times."""
    zone = ZoneInfo(zone_name)
    tz_lines = _NY_VTIMEZONE if zone_name == "America/New_York" else _BERLIN_VTIMEZONE
    base_local = datetime(
        base_day[0], base_day[1], base_day[2], start_hour, 0, tzinfo=zone
    )
    orig_day = base_local.date() + timedelta(days=1)
    orig_local = datetime(
        orig_day.year, orig_day.month, orig_day.day, start_hour, 0, tzinfo=zone
    )
    new_day = orig_day + timedelta(days=day_shift)
    new_local = datetime(
        new_day.year,
        new_day.month,
        new_day.day,
        (start_hour + hour_shift) % 24,
        0,
        tzinfo=zone,
    )
    ics = _vcal(
        *tz_lines,
        *_vevent(
            "tf-dst-1",
            "Master",
            f"DTSTART;TZID={zone_name}:{base_local.strftime('%Y%m%dT%H%M%S')}",
            f"DURATION:{master_dur}",
            "RRULE:FREQ=DAILY;COUNT=5",
        ),
        *_vevent(
            "tf-dst-1",
            "ShiftedFuture",
            f"DTSTART;TZID={zone_name}:{new_local.strftime('%Y%m%dT%H%M%S')}",
            f"DURATION:{ov_dur}",
            f"RECURRENCE-ID;TZID={zone_name};RANGE=THISANDFUTURE:{orig_local.strftime('%Y%m%dT%H%M%S')}",
        ),
    )
    w_day = base_local.date() + timedelta(days=win_day_offset)
    win_start = datetime(w_day.year, w_day.month, w_day.day, win_hour, 0, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=6))
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=UTC,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=UTC, tz_map=_TZ_MAP)


@pytest.mark.spec_invariant("I-QUERY-015")
@settings(max_examples=20)
@given(
    case=_recurring_vevent_case_strategy(
        allow_this_and_future=True,
        allow_orphan=False,
        modes=("utc", "floating", "ny", "berlin", "custom", "date"),
    ),
    mode=st.sampled_from(["query", "multiget"]),
)
def test_diff_calendar_data_limit_recurrence_set_live(
    case: tuple[str, OracleTimeRange, tzinfo], mode: str
) -> None:
    """I-QUERY-015: live HTTP/XML REPORT `<C:limit-recurrence-set>` matches clean-room oracle."""
    ics, window, default_tz = case
    root = parse_ics_tree(ics)
    assert root is not None
    expected = limit_recurrence_set_oracle(
        root, window, default_tz=default_tz, tz_map=_TZ_MAP
    )
    cal_xml = (
        "<C:calendar-data>"
        f'<C:limit-recurrence-set start="{format_utc(window.start)}" end="{format_utc(window.end)}"/>'
        "</C:calendar-data>"
    )
    _, actual_ics = _live_report_roundtrip(
        ics, cal_xml, mode, collection="/lr/", default_tz=default_tz
    )
    actual_root = parse_ics_tree(actual_ics)
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(actual_root) == expected


@pytest.mark.spec_invariant("I-QUERY-015")
@given(case=_freebusy_case_strategy(allow_zero_duration=True, allow_huge_duration=True))
def test_diff_calendar_data_limit_freebusy_set_direct(
    case: tuple[str, OracleTimeRange],
) -> None:
    """I-QUERY-015: `<C:limit-freebusy-set>` keeps only strictly overlapping periods, no empty lines."""
    ics, window = case
    root = parse_ics_tree(ics)
    assert root is not None
    expected = limit_freebusy_tree(root, window, default_tz=UTC)
    spec = CalendarDataSpec(
        limit_freebusy_set=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    actual_ics = apply_calendar_data_spec(ics, spec, default_tz=UTC)
    actual_root = parse_ics_tree(actual_ics)
    assert actual_root is not None
    assert actual_root.as_tree_dict() == expected.as_tree_dict()
    assert all(
        prop.value != ""
        for comp in actual_root.components
        for prop in comp.props_named("FREEBUSY")
    )


@pytest.mark.spec_invariant("I-QUERY-015")
@settings(max_examples=20)
@given(
    fb_case=_freebusy_case_strategy(
        allow_zero_duration=False, allow_huge_duration=True
    ),
    mode=st.sampled_from(["query", "multiget"]),
)
def test_diff_calendar_data_limit_freebusy_set_live(
    fb_case: tuple[str, OracleTimeRange], mode: str
) -> None:
    """I-QUERY-015: live HTTP/XML REPORT `<C:limit-freebusy-set>` matches clean-room oracle."""
    ics, window = fb_case
    root = parse_ics_tree(ics)
    assert root is not None
    expected = limit_freebusy_tree(root, window, default_tz=UTC)
    cal_xml = (
        "<C:calendar-data>"
        f'<C:limit-freebusy-set start="{format_utc(window.start)}" end="{format_utc(window.end)}"/>'
        "</C:calendar-data>"
    )
    _, actual_ics = _live_report_roundtrip(
        ics, cal_xml, mode, collection="/fb/", allow_freebusy=True
    )
    actual_root = parse_ics_tree(actual_ics)
    assert actual_root is not None
    assert actual_root.as_tree_dict() == expected.as_tree_dict()


def _build_mixed_combo_ics(fb_comp: IcsComp) -> str:
    fb_lines = [
        f"{p.name}:{p.value}"
        if not p.params
        else f"{p.name};{';'.join(k + '=' + ','.join(v) for k, v in p.params)}:{p.value}"
        for p in fb_comp.properties
    ]
    return _vcal(
        *_vevent(
            "combo-1",
            "Combo",
            "DTSTART:20260710T100000Z",
            "DURATION:PT1H",
            "RRULE:FREQ=DAILY;COUNT=4",
        ),
        *_vevent(
            "combo-1",
            "ComboOv",
            "DTSTART:20260711T150000Z",
            "DURATION:PT1H",
            "RECURRENCE-ID:20260711T100000Z",
        ),
        "BEGIN:VFREEBUSY",
        *fb_lines,
        "END:VFREEBUSY",
    )


def _child_rule(rule: OracleCompRule, name: str) -> OracleCompRule | None:
    if rule.is_empty or rule.all_comp:
        return OracleCompRule(name=name)
    return next((c for c in rule.comps if c.name.upper() == name.upper()), None)


def _assert_combo_expanded_vevents(
    actual_root: IcsComp, exp_instances: list[ExpectedInstance], rule: OracleCompRule
) -> None:
    vevent_rule = _child_rule(rule, "VEVENT")
    actual_events = [c for c in actual_root.components if c.name == "VEVENT"]
    if vevent_rule is None:
        assert actual_events == []
        return
    assert len(actual_events) == len(exp_instances)
    exp_by_key = sorted(
        (
            _opt_temporal(inst.dtstart),
            inst.summary,
            _opt_temporal(inst.recurrence_id),
            inst.is_initial,
        )
        for inst in exp_instances
    )
    wants_all = vevent_rule.is_empty or vevent_rule.all_prop
    prop_nv = {p.name.upper(): p.novalue for p in vevent_rule.props}
    for comp in actual_events:
        assert all(
            p.name not in {"RRULE", "RDATE", "EXDATE", "EXRULE"}
            for p in comp.properties
        )
        assert all(not p.param_values("TZID") for p in comp.properties)
        assert all(not p.param_values("RANGE") for p in comp.properties)
        for prop in comp.properties:
            assert wants_all or prop.name in prop_nv
            if not wants_all and prop_nv[prop.name]:
                assert prop.value == ""
    if wants_all or (
        prop_nv.get("DTSTART") is False and prop_nv.get("SUMMARY") is False
    ):
        act_keys = sorted(
            (
                (
                    dt_p.value
                    if (dt_p := comp.first_prop("DTSTART")) is not None
                    else None
                ),
                (
                    sum_p.value
                    if (sum_p := comp.first_prop("SUMMARY")) is not None
                    else ""
                ),
            )
            for comp in actual_events
        )
        assert act_keys == sorted((k[0], k[1]) for k in exp_by_key)


@pytest.mark.spec_invariant("I-QUERY-012", "I-QUERY-013", "I-QUERY-015")
@given(
    rule=_VCAL_RULE,
    fb_case=_freebusy_case_strategy(
        allow_zero_duration=False, allow_huge_duration=True
    ),
)
def test_diff_calendar_data_expand_plus_freebusy_plus_comp_direct(
    rule: OracleCompRule, fb_case: tuple[str, OracleTimeRange]
) -> None:
    """I-QUERY-012/013/015: `<C:expand>` + `<C:limit-freebusy-set>` + `<C:comp>` matches oracle."""
    fb_ics, window = fb_case
    fb_root = parse_ics_tree(fb_ics)
    assert fb_root is not None
    ics = _build_mixed_combo_ics(fb_root.components[0])
    root = parse_ics_tree(ics)
    assert root is not None
    tr = TimeRange(format_utc(window.start), format_utc(window.end))
    actual_ics = apply_calendar_data_spec(
        ics,
        CalendarDataSpec(comp=_to_engine_comp(rule), expand=tr, limit_freebusy_set=tr),
        default_tz=UTC,
    )
    actual_root = parse_ics_tree(actual_ics)
    assert actual_root is not None
    limited_fb = limit_freebusy_tree(root, window, default_tz=UTC)
    exp_non_ev = project_calendar_tree(
        IcsComp(
            name="VCALENDAR",
            properties=limited_fb.properties,
            components=tuple(c for c in limited_fb.components if c.name != "VEVENT"),
        ),
        rule,
    )
    assert exp_non_ev is not None
    assert actual_root.properties == exp_non_ev.properties
    assert [c.as_tree_dict() for c in actual_root.components if c.name != "VEVENT"] == [
        c.as_tree_dict() for c in exp_non_ev.components
    ]
    _assert_combo_expanded_vevents(
        actual_root, expand_calendar_oracle(limited_fb, window, default_tz=UTC), rule
    )
    assert missing_colon_novalue_lines(actual_ics, rule) == []


@pytest.mark.spec_invariant("I-QUERY-012", "I-QUERY-015")
@given(
    rule=_VCAL_RULE,
    fb_case=_freebusy_case_strategy(
        allow_zero_duration=False, allow_huge_duration=True
    ),
)
def test_diff_calendar_data_limit_recurrence_plus_freebusy_plus_comp_direct(
    rule: OracleCompRule, fb_case: tuple[str, OracleTimeRange]
) -> None:
    """I-QUERY-012/015: `<C:limit-recurrence-set>` + `<C:limit-freebusy-set>` + `<C:comp>` matches oracle."""
    fb_ics, window = fb_case
    fb_root = parse_ics_tree(fb_ics)
    assert fb_root is not None
    ics = _build_mixed_combo_ics(fb_root.components[0])
    root = parse_ics_tree(ics)
    assert root is not None
    tr = TimeRange(format_utc(window.start), format_utc(window.end))
    actual_ics = apply_calendar_data_spec(
        ics,
        CalendarDataSpec(
            comp=_to_engine_comp(rule), limit_recurrence_set=tr, limit_freebusy_set=tr
        ),
        default_tz=UTC,
    )
    actual_root = parse_ics_tree(actual_ics)
    assert actual_root is not None
    limited_fb = limit_freebusy_tree(root, window, default_tz=UTC)
    has_vtz, exp_masters, exp_overrides = limit_recurrence_set_oracle(
        limited_fb, window, default_tz=UTC, tz_map=_TZ_MAP
    )
    assert not has_vtz
    allowed_sigs = set(exp_masters) | set(exp_overrides)
    kept_ev_comps = tuple(
        c
        for c in limited_fb.components
        if c.name == "VEVENT"
        and (c.name, tuple((p.name, p.params, p.value) for p in c.properties))
        in allowed_sigs
    )
    exp_full = IcsComp(
        name="VCALENDAR",
        properties=limited_fb.properties,
        components=tuple(
            (*kept_ev_comps, *[c for c in limited_fb.components if c.name != "VEVENT"])
        ),
    )
    exp_proj = project_calendar_tree(exp_full, rule)
    assert exp_proj is not None
    assert actual_root.as_tree_dict() == exp_proj.as_tree_dict()
    assert missing_colon_novalue_lines(actual_ics, rule) == []
