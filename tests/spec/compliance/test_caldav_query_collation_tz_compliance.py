"""Live wire compliance suite for `calendar-query` collations, timezones, and `supported-collation-set` (`I-QUERY-006`, `007`, `011`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from ..caldav_bridge import (
    CalDavWireBridge,
    VerbatimMultiStatusEntry,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    DAV_NEED_PRIVILEGES,
    ICS_HEADERS,
    NY_VTIMEZONE_XML,
    XML_HEADERS,
    build_calendar_query_body,
    build_tz_query_body,
    extract_dav_error_tag,
    extract_matched_hrefs,
    make_component_ics,
    make_ics,
    query_matched_response,
    user_headers,
)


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
        body = make_component_ics(comp_name, uid, summary)
        assert (
            await bridge.request("PUT", href, headers=ICS_HEADERS, body=body)
        ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(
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
                "matched_hrefs": extract_matched_hrefs(rep.body)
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
    confirmed = make_component_ics(
        "VEVENT", "u-conf", "Team Sync", extra_lines="STATUS:CONFIRMED\r\n"
    )
    cancelled = make_component_ics(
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
        body=build_calendar_query_body(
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
                "matched_hrefs": extract_matched_hrefs(rep.body)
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
    ev_alice = make_component_ics(
        "VEVENT",
        "u-att-a",
        "Alice Meeting",
        extra_lines='ATTENDEE;CN="Alice Smith":mailto:alice@example.com\r\n',
    )
    ev_bob = make_component_ics(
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
        body=build_calendar_query_body(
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
                "matched_hrefs": extract_matched_hrefs(rep.body)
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
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=make_ics("u-col", "Test")
        )
    ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        body=build_calendar_query_body(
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
    confirmed = make_component_ics(
        "VEVENT", "u-conf", "With Status", extra_lines="STATUS:CONFIRMED\r\n"
    )
    cancelled = make_component_ics(
        "VEVENT", "u-canc", "Cancelled", extra_lines="STATUS:CANCELLED\r\n"
    )
    no_status = make_component_ics("VEVENT", "u-none", "No Status Property")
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
        body=build_calendar_query_body(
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
                "matched_hrefs": extract_matched_hrefs(rep.body)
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
                body=make_ics(uid, summary),
            )
        ).status == 201

    query_body = build_calendar_query_body(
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
                "matched_hrefs": extract_matched_hrefs(alice_rep.body)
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
                "matched_hrefs": extract_matched_hrefs(bob_allowed.body)
                if bob_allowed.status == 207
                else [],
            },
        )
        == []
    )


_I_QUERY_007_TOKYO_VTZ = (
    "BEGIN:VCALENDAR\r\nPRODID:-//Spec//EN\r\nVERSION:2.0\r\n"
    "BEGIN:VTIMEZONE\r\nTZID:Asia/Tokyo\r\n"
    "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
    "TZOFFSETFROM:+0900\r\nTZOFFSETTO:+0900\r\nTZNAME:JST\r\n"
    "END:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n"
)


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
        f"<C:calendar-timezone>{NY_VTIMEZONE_XML}</C:calendar-timezone>"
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
            body=build_tz_query_body(filter_xml, extra),
        )
        assert (
            evaluate_raw(
                "query_calendar_timezone_override",
                policy=spec_policy,
                operation={
                    "kind": "timezone_query_resolution",
                    "expected_hrefs": expected,
                },
                response=query_matched_response(rep),
            )
            == []
        )

    # Leaf calendar object resource evaluates calendar-query against itself (RFC 4791 §7.8).
    leaf_rep = await bridge.request(
        "REPORT",
        "/tzcal/ev-float.ics",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=build_tz_query_body(vevent_jst, tokyo_tz_xml),
    )
    assert (
        evaluate_raw(
            "query_calendar_timezone_override",
            policy=spec_policy,
            operation={
                "kind": "timezone_query_resolution",
                "expected_hrefs": ["/tzcal/ev-float.ics"],
            },
            response=query_matched_response(leaf_rep),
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

    tz_xml = f"<C:timezone>\n  {NY_VTIMEZONE_XML}  \n</C:timezone>"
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
            body=build_tz_query_body(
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
                response=query_matched_response(rep),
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
        body=build_tz_query_body('<C:comp-filter name="VCALENDAR"/>', tz_xml),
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
        body=build_tz_query_body(
            '<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/></C:comp-filter>',
            f"<C:timezone>{_I_QUERY_007_TOKYO_VTZ}</C:timezone>",
        ),
    )
    assert (
        evaluate_raw(
            "query_calendar_timezone_override",
            policy=spec_policy,
            operation={"kind": "timezone_query_resolution", "expected_hrefs": []},
            response=query_matched_response(rep),
        )
        == []
    )


@pytest.mark.spec_invariant("I-QUERY-007")
@pytest.mark.parametrize(
    "tz_xml",
    [
        f"<C:timezone>{_I_QUERY_007_TOKYO_VTZ}</C:timezone><C:timezone>{NY_VTIMEZONE_XML}</C:timezone>",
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
        body=build_tz_query_body('<C:comp-filter name="VCALENDAR"/>', tz_xml),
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
        body=build_tz_query_body('<C:comp-filter name="VCALENDAR"/>', tz_xml),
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

    bad_tz_body = build_tz_query_body(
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
        body=build_tz_query_body(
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
            response=query_matched_response(bob_rep),
        )
        == []
    )


_SUPPORTED_COLLATION_SET_TAG = "{urn:ietf:params:xml:ns:caldav}supported-collation-set"


_SUPPORTED_COLLATION_TAG = "{urn:ietf:params:xml:ns:caldav}supported-collation"


_CANNOT_MODIFY_PROTECTED_TAG = "{DAV:}cannot-modify-protected-property"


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
            body=make_ics("coll-ev@example.com", "CollationEvent"),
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
            body=make_ics("coll-d1@example.com", "DepthOne"),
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
            body=make_ics("coll-prot@example.com", "Protected"),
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
            body=make_ics("coll-acl@example.com", "Alpha"),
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
            assert extract_dav_error_tag(denied.body) == DAV_NEED_PRIVILEGES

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
    assert extract_dav_error_tag(denied_patch.body) == DAV_NEED_PRIVILEGES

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
    assert extract_dav_error_tag(bob_denied.body) == DAV_NEED_PRIVILEGES

    for collation in collations:
        q_ok = build_calendar_query_body(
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
                    "matched_hrefs": extract_matched_hrefs(rep_ok.body),
                },
            )
            == []
        )
    q_bad = build_calendar_query_body(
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
