"""Unit tests for CalDAV REPORT XML request generation and parsing."""

from typing import Any

import pytest

from icaldav.engine.models import (
    CalendarMultigetQuery,
    CalendarQuery,
)
from icaldav.xml.report import (
    DEFAULT_MAX_MULTIGET_HREFS,
    MAX_COMP_FILTER_DEPTH,
    build_calendar_multiget_xml,
    build_calendar_query_xml,
    parse_calendar_multiget,
    parse_calendar_query,
    parse_principal_property_search,
    parse_sync_collection,
)


def test_build_and_parse_calendar_query() -> None:
    """Test building and parsing a calendar-query REPORT XML body."""
    xml_bytes = build_calendar_query_xml(
        component="VEVENT",
        time_start="20260701T000000Z",
        time_end="20260801T000000Z",
        props=["getetag", "calendar-data"],
    )
    assert b"calendar-query" in xml_bytes
    assert b"20260701T000000Z" in xml_bytes

    req = parse_calendar_query(xml_bytes)
    assert isinstance(req, CalendarQuery)
    prop_names = [p.name for p in req.props]
    assert "getetag" in prop_names
    assert "calendar-data" in prop_names
    assert req.comp_filter.name == "VCALENDAR"
    assert len(req.comp_filter.comp_filters) == 1
    vevent_filter = req.comp_filter.comp_filters[0]
    assert vevent_filter.name == "VEVENT"
    assert vevent_filter.time_range is not None
    assert vevent_filter.time_range.start == "20260701T000000Z"
    assert vevent_filter.time_range.end == "20260801T000000Z"


def test_parse_calendar_query_invalid() -> None:
    """Test parse_calendar_query raises ValueError when missing required filter."""
    invalid_xml = b"""<?xml version="1.0" encoding="utf-8"?>
    <c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">
        <d:prop><d:getetag/></d:prop>
    </c:calendar-query>
    """
    with pytest.raises(ValueError, match="missing required"):
        parse_calendar_query(invalid_xml)


def test_build_and_parse_calendar_multiget() -> None:
    """Test building and parsing a calendar-multiget REPORT XML body."""
    hrefs = ["/work/event1.ics", "/work/event2.ics"]
    xml_bytes = build_calendar_multiget_xml(hrefs=hrefs)
    assert b"calendar-multiget" in xml_bytes
    assert b"/work/event1.ics" in xml_bytes

    req = parse_calendar_multiget(xml_bytes)
    assert isinstance(req, CalendarMultigetQuery)
    assert req.hrefs == hrefs
    prop_names = [p.name for p in req.props]
    assert "getetag" in prop_names
    assert "calendar-data" in prop_names


def test_parse_principal_property_search() -> None:
    """Test parsing a principal-property-search REPORT XML request."""
    search_xml = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:principal-property-search xmlns:d="DAV:">
        <d:property-search>
            <d:prop><d:displayname/></d:prop>
            <d:match>bernard</d:match>
        </d:property-search>
    </d:principal-property-search>
    """
    req = parse_principal_property_search(search_xml)
    assert len(req.criteria) == 1
    assert req.criteria[0].prop_tag == "displayname"
    assert req.criteria[0].match == "bernard"

    assert parse_principal_property_search(b"").criteria == []


def test_parse_calendar_query_prop_and_param_filters() -> None:
    """Parse nested comp-filter, is-not-defined, prop-filter, param-filter, and text-match."""
    xml_bytes = b"""<?xml version="1.0" encoding="utf-8"?>
    <c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">
        <d:prop><c:calendar-data/></d:prop>
        <c:filter>
            <c:comp-filter name="VCALENDAR">
                <c:comp-filter name="VTODO"><c:is-not-defined/></c:comp-filter>
                <c:comp-filter name="VEVENT">
                    <c:prop-filter name="ATTENDEE">
                        <c:text-match collation="i;octet" negate-condition="yes">bob</c:text-match>
                        <c:param-filter name="PARTSTAT">
                            <c:text-match>ACCEPTED</c:text-match>
                        </c:param-filter>
                    </c:prop-filter>
                </c:comp-filter>
            </c:comp-filter>
        </c:filter>
    </c:calendar-query>
    """
    req = parse_calendar_query(xml_bytes)
    assert len(req.comp_filter.comp_filters) == 2
    vtodo_f, vevent_f = req.comp_filter.comp_filters
    assert vtodo_f.name == "VTODO" and vtodo_f.is_not_defined is True
    assert len(vevent_f.prop_filters) == 1
    pf = vevent_f.prop_filters[0]
    assert pf.name == "ATTENDEE"
    assert pf.text_match is not None
    assert pf.text_match.text == "bob"
    assert pf.text_match.collation == "i;octet"
    assert pf.text_match.negate_condition is True
    assert len(pf.param_filters) == 1
    assert pf.param_filters[0].name == "PARTSTAT"
    assert pf.param_filters[0].text_match is not None
    assert pf.param_filters[0].text_match.text == "ACCEPTED"


@pytest.mark.parametrize(
    "filter_inner",
    [
        '<c:comp-filter name="VCALENDAR"><c:comp-filter/></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:is-not-defined/><c:comp-filter name="VALARM"/></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range start="20260701T000000Z"/><c:time-range end="20260801T000000Z"/></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="UID"><c:is-not-defined/><c:text-match>a</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="DTSTART"><c:time-range start="20260701T000000Z"/><c:text-match>2026</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="UID"><c:text-match>a</c:text-match><c:text-match>b</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="UID"><c:text-match negate-condition="maybe">a</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="ATTENDEE"><c:param-filter name="CN"><c:is-not-defined/><c:is-not-defined/></c:param-filter></c:prop-filter></c:comp-filter></c:comp-filter>',
    ],
    ids=[
        "missing-comp-name",
        "comp-is-not-defined-with-child",
        "comp-duplicate-time-range",
        "prop-is-not-defined-with-text-match",
        "prop-time-range-with-text-match",
        "prop-duplicate-text-match",
        "invalid-negate-condition",
        "param-duplicate-is-not-defined",
    ],
)
def test_parse_calendar_query_rejects_malformed_filters(filter_inner: str) -> None:
    """RFC 4791 §9.7: malformed or duplicate filter child elements raise ValueError."""
    xml_bytes = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        f"<d:prop><d:getetag/></d:prop><c:filter>{filter_inner}</c:filter>"
        "</c:calendar-query>"
    ).encode()
    with pytest.raises(ValueError):
        parse_calendar_query(xml_bytes)


@pytest.mark.parametrize(
    "parser",
    [
        parse_calendar_query,
        parse_calendar_multiget,
        parse_principal_property_search,
        parse_sync_collection,
    ],
)
def test_report_parsers_convert_parse_error_to_value_error(parser) -> None:
    """Malformed XML raises ValueError instead of leaking ET.ParseError."""
    with pytest.raises(ValueError, match="Invalid XML"):
        parser(b"<unclosed")


def _nested_comp_filter_xml(levels: int) -> bytes:
    """Build a calendar-query XML payload with `levels` nested `<C:comp-filter>` elements."""
    opening = "".join(f'<c:comp-filter name="C{i}">' for i in range(levels))
    closing = "</c:comp-filter>" * levels
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        f"<d:prop><d:getetag/></d:prop><c:filter>{opening}{closing}</c:filter>"
        "</c:calendar-query>"
    ).encode()


def test_parse_calendar_query_comp_filter_depth_cap() -> None:
    """Recursive comp-filter parsing allows MAX_COMP_FILTER_DEPTH and rejects deeper trees."""
    ok_req = parse_calendar_query(_nested_comp_filter_xml(MAX_COMP_FILTER_DEPTH))
    node = ok_req.comp_filter
    names = [node.name]
    while node.comp_filters:
        node = node.comp_filters[0]
        names.append(node.name)
    assert names == [f"C{i}" for i in range(MAX_COMP_FILTER_DEPTH)]

    with pytest.raises(ValueError, match="nesting depth"):
        parse_calendar_query(_nested_comp_filter_xml(MAX_COMP_FILTER_DEPTH + 1))


def test_parse_calendar_query_rejects_doctype() -> None:
    """calendar-query REPORT rejects <!DOCTYPE> declarations with ValueError."""
    payload = (
        b'<!DOCTYPE c:calendar-query [<!ENTITY x "y">]>'
        b'<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav">'
        b'<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
        b"</c:calendar-query>"
    )
    with pytest.raises(ValueError, match="DOCTYPE"):
        parse_calendar_query(payload)


def _multiget_xml_raw(inner_children: str) -> bytes:
    """Build a raw calendar-multiget XML payload with custom child elements."""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav" '
        'xmlns:d="DAV:" xmlns:x="urn:ext">'
        f"{inner_children}"
        "</c:calendar-multiget>"
    ).encode()


def test_parse_calendar_multiget_href_cap_boundary_and_none() -> None:
    """parse_calendar_multiget enforces default/custom href caps and supports None."""
    exact_default = build_calendar_multiget_xml(
        hrefs=[f"/work/e{i}.ics" for i in range(DEFAULT_MAX_MULTIGET_HREFS)]
    )
    assert len(parse_calendar_multiget(exact_default).hrefs) == (
        DEFAULT_MAX_MULTIGET_HREFS
    )

    over_default = build_calendar_multiget_xml(
        hrefs=[f"/work/e{i}.ics" for i in range(DEFAULT_MAX_MULTIGET_HREFS + 1)]
    )
    with pytest.raises(
        ValueError,
        match=f"href element count exceeds limit of {DEFAULT_MAX_MULTIGET_HREFS}",
    ):
        parse_calendar_multiget(over_default)

    assert len(parse_calendar_multiget(over_default, max_hrefs=None).hrefs) == (
        DEFAULT_MAX_MULTIGET_HREFS + 1
    )

    exact_custom = build_calendar_multiget_xml(hrefs=["/work/a.ics", "/work/b.ics"])
    assert len(parse_calendar_multiget(exact_custom, max_hrefs=2).hrefs) == 2


def test_parse_calendar_multiget_counts_duplicates_empty_foreign_ns_and_aborts_early() -> (
    None
):
    """Cap counts duplicate, empty, whitespace, and foreign-ns hrefs; depth-3 hrefs are ignored."""
    duplicates = _multiget_xml_raw("<d:href>/work/a.ics</d:href>" * 3)
    with pytest.raises(ValueError, match="href element count exceeds limit of 2"):
        parse_calendar_multiget(duplicates, max_hrefs=2)

    empty_and_ws = _multiget_xml_raw(
        "<d:href/><d:href>   </d:href><d:href>/work/a.ics</d:href>"
    )
    with pytest.raises(ValueError, match="href element count exceeds limit of 2"):
        parse_calendar_multiget(empty_and_ws, max_hrefs=2)

    empty_within_cap = _multiget_xml_raw("<d:href/><d:href>/work/a.ics</d:href>")
    assert parse_calendar_multiget(empty_within_cap, max_hrefs=2).hrefs == [
        "/work/a.ics"
    ]

    foreign_ns = _multiget_xml_raw("<d:href>/a</d:href><x:href>/b</x:href>")
    with pytest.raises(ValueError, match="href element count exceeds limit of 1"):
        parse_calendar_multiget(foreign_ns, max_hrefs=1)

    nested_in_prop = _multiget_xml_raw(
        "<d:prop><d:href/><d:href/></d:prop><d:href>/work/a.ics</d:href>"
    )
    assert parse_calendar_multiget(nested_in_prop, max_hrefs=1).hrefs == ["/work/a.ics"]

    trailing_broken = (
        b'<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        b"<d:href/><d:href/><d:href/><broken"
    )
    with pytest.raises(ValueError, match="href element count exceeds limit of 2"):
        parse_calendar_multiget(trailing_broken, max_hrefs=2)


@pytest.mark.parametrize(
    "bad_limit", [0, -1, True, False, 1.5, float("nan"), float("inf")]
)
def test_parse_calendar_multiget_rejects_invalid_max_hrefs(bad_limit: Any) -> None:
    """parse_calendar_multiget rejects non-positive, boolean, and non-int max_hrefs values."""
    xml_bytes = build_calendar_multiget_xml(hrefs=["/work/a.ics"])
    with pytest.raises(ValueError, match="positive integer"):
        parse_calendar_multiget(xml_bytes, max_hrefs=bad_limit)
