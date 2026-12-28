"""Unit tests for CalDAV REPORT XML request generation and parsing."""

from typing import Any

import pytest

from icaldav.engine.models import CalendarMultigetQuery, CalendarQuery
from icaldav.protocol import CALDAV
from icaldav.webdav.engine.models import PropertyExpandSpec, PropfindMode
from icaldav.webdav.protocol import DAV
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.principal_report import (
    MAX_EXPAND_PROPERTY_DEPTH,
    MAX_EXPAND_PROPERTY_NODES,
    PrincipalMatchSpec,
    build_principal_property_search_xml,
    build_principal_search_property_set_xml,
    parse_acl_principal_prop_set,
    parse_expand_property,
    parse_principal_match,
    parse_principal_property_search,
    parse_principal_search_property_set,
)
from icaldav.webdav.xml.sync import build_sync_collection_xml
from icaldav.xml.calendar_data import MAX_COMP_FILTER_DEPTH
from icaldav.xml.report import (
    DEFAULT_MAX_MULTIGET_HREFS,
    build_calendar_multiget_xml,
    build_calendar_query_xml,
    parse_calendar_multiget,
    parse_calendar_query,
    parse_free_busy_query,
    parse_leaf_calendar_multiget,
    parse_sync_collection,
)


def test_build_and_parse_calendar_query() -> None:
    """Test building and parsing a calendar-query REPORT XML body."""
    custom_tag = PropertyTag("urn:custom", "marker")
    xml_bytes = build_calendar_query_xml(
        component="VEVENT",
        time_start="20260701T000000Z",
        time_end="20260801T000000Z",
        props=[
            PropertyTag(DAV, "getetag"),
            PropertyTag(CALDAV, "calendar-data"),
            custom_tag,
        ],
    )
    assert b"calendar-query" in xml_bytes
    assert b"20260701T000000Z" in xml_bytes

    req = parse_calendar_query(xml_bytes)
    assert isinstance(req, CalendarQuery)
    assert req.props == [
        PropertyTag(DAV, "getetag"),
        PropertyTag(CALDAV, "calendar-data"),
        custom_tag,
    ]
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
    assert req.criteria[0].prop_tag == PropertyTag(DAV, "displayname")
    assert req.criteria[0].match == "bernard"
    assert req.props is None
    assert req.apply_to_principal_collection_set is False

    with pytest.raises(ValueError, match="Empty XML payload"):
        parse_principal_property_search(b"")


def test_parse_principal_property_search_multi_prop_and_apply_to_pcs() -> None:
    """Multi-property <DAV:property-search>, optional <DAV:prop>, and apply-to-principal-collection-set."""
    search_xml = (
        b'<d:principal-property-search xmlns:d="DAV:" '
        b'xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:x="urn:ext">'
        b"<x:custom-hint>ignored</x:custom-hint>"
        b"<d:property-search>"
        b"<d:prop><d:displayname/><c:calendar-user-address-set/></d:prop>"
        b"<d:match>alice</d:match>"
        b"</d:property-search>"
        b"<d:prop><d:displayname/></d:prop>"
        b"<d:apply-to-principal-collection-set/>"
        b"</d:principal-property-search>"
    )
    req = parse_principal_property_search(search_xml)
    assert [(c.prop_tag, c.match) for c in req.criteria] == [
        (PropertyTag(DAV, "displayname"), "alice"),
        (PropertyTag(CALDAV, "calendar-user-address-set"), "alice"),
    ]
    assert req.props == (PropertyTag(DAV, "displayname"),)
    assert req.apply_to_principal_collection_set is True


@pytest.mark.parametrize(
    "bad_xml",
    [
        b'<d:principal-property-search xmlns:d="DAV:"/>',
        b'<d:principal-property-search xmlns:d="DAV:"><d:prop><d:displayname/></d:prop></d:principal-property-search>',
        b'<d:principal-property-search xmlns:d="DAV:">text<d:property-search><d:prop><d:displayname/></d:prop><d:match>a</d:match></d:property-search></d:principal-property-search>',
        b'<d:principal-property-search xmlns:d="DAV:"><d:property-search><d:prop><d:displayname/></d:prop><d:match>a</d:match></d:property-search><d:prop/><d:prop/></d:principal-property-search>',
        b'<d:principal-property-search xmlns:d="DAV:"><d:property-search><d:prop><d:displayname/></d:prop><d:match>a</d:match></d:property-search><d:apply-to-principal-collection-set>x</d:apply-to-principal-collection-set></d:principal-property-search>',
        b'<d:principal-property-search xmlns:d="DAV:"><d:property-search><d:prop><d:displayname/></d:prop><d:match>a</d:match></d:property-search><d:bogus/></d:principal-property-search>',
        b'<d:principal-property-search xmlns:d="DAV:"><d:property-search><d:prop/><d:match>a</d:match></d:property-search></d:principal-property-search>',
        b'<d:principal-property-search xmlns:d="DAV:"><d:property-search><d:prop><d:displayname/></d:prop><d:match><d:bad/>a</d:match></d:property-search></d:principal-property-search>',
    ],
    ids=[
        "empty-root",
        "missing-property-search",
        "text-in-root",
        "duplicate-prop",
        "non-empty-apply-pcs",
        "unexpected-dav-child",
        "empty-search-prop",
        "element-inside-match",
    ],
)
def test_parse_principal_property_search_rejects_invalid_dtd(bad_xml: bytes) -> None:
    """RFC 3744 §9.4: invalid cardinality, reserved elements, or #PCDATA violations raise ValueError."""
    with pytest.raises(ValueError):
        parse_principal_property_search(bad_xml)


def test_parse_principal_property_search_accepts_any_child_order() -> None:
    """RFC 4918 §17: element ordering is irrelevant in principal-property-search and property-search."""
    xml = (
        b'<d:principal-property-search xmlns:d="DAV:" xmlns:x="urn:ext">'
        b"<d:prop/>"
        b"<d:apply-to-principal-collection-set><x:ext/></d:apply-to-principal-collection-set>"
        b"<d:property-search><d:match>a</d:match><d:prop><d:displayname/></d:prop></d:property-search>"
        b"</d:principal-property-search>"
    )
    req = parse_principal_property_search(xml)
    assert [(c.prop_tag, c.match) for c in req.criteria] == [
        (PropertyTag(DAV, "displayname"), "a")
    ]
    assert req.props == ()
    assert req.apply_to_principal_collection_set is True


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
        parse_expand_property,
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
    with pytest.raises(ValueError, match="non-empty DAV:href"):
        parse_calendar_multiget(empty_within_cap, max_hrefs=2)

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
    "href_xml",
    [
        "",
        "<d:href/>",
        "<d:href>   </d:href>",
        "<d:href>/work/a.ics</d:href><d:href/>",
        "<d:href>/work/a.ics</d:href><d:href>   </d:href>",
        "<d:href>/work/a.ics</d:href><d:href>/work/a.ics</d:href>",
        "<d:href>/work/a.ics</d:href><d:href>/work/b.ics</d:href>",
    ],
    ids=[
        "zero",
        "empty",
        "whitespace",
        "valid-plus-empty",
        "valid-plus-whitespace",
        "duplicate",
        "two-hrefs",
    ],
)
def test_parse_leaf_calendar_multiget_requires_single_non_empty_href(
    href_xml: str,
) -> None:
    """parse_leaf_calendar_multiget rejects zero, empty, duplicate, and multiple href elements."""
    with pytest.raises(ValueError, match="exactly one DAV:href"):
        parse_leaf_calendar_multiget(_multiget_xml_raw(href_xml))


def test_parse_leaf_calendar_multiget_accepts_single_href() -> None:
    """parse_leaf_calendar_multiget returns the single href and requested props."""
    query = parse_leaf_calendar_multiget(
        _multiget_xml_raw("<d:prop><d:getetag/></d:prop><d:href>/work/a.ics</d:href>")
    )
    assert query.hrefs == ["/work/a.ics"]
    assert query.props == [PropertyTag("DAV:", "getetag")]


@pytest.mark.parametrize(
    "bad_limit", [0, -1, True, False, 1.5, float("nan"), float("inf")]
)
def test_parse_calendar_multiget_rejects_invalid_max_hrefs(bad_limit: Any) -> None:
    """parse_calendar_multiget rejects non-positive, boolean, and non-int max_hrefs values."""
    xml_bytes = build_calendar_multiget_xml(hrefs=["/work/a.ics"])
    with pytest.raises(ValueError, match="positive integer"):
        parse_calendar_multiget(xml_bytes, max_hrefs=bad_limit)


def test_parse_expand_property_nested_and_merges_duplicates() -> None:
    """parse_expand_property defaults namespace to DAV:, handles nested trees, and merges duplicates."""
    xml_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:expand-property xmlns:D="DAV:">'
        b'  <D:property name="owner">'
        b'    <D:property name="displayname"/>'
        b"  </D:property>"
        b'  <D:property name="owner">'
        b'    <D:property name="calendar-home-set" namespace="urn:ietf:params:xml:ns:caldav"/>'
        b"  </D:property>"
        b"</D:expand-property>"
    )
    specs = parse_expand_property(xml_bytes)
    assert specs == (
        PropertyExpandSpec(
            tag=PropertyTag(DAV, "owner"),
            children=(
                PropertyExpandSpec(tag=PropertyTag(DAV, "displayname")),
                PropertyExpandSpec(tag=PropertyTag(CALDAV, "calendar-home-set")),
            ),
        ),
    )
    assert parse_expand_property(b'<D:expand-property xmlns:D="DAV:"/>') == ()


@pytest.mark.parametrize(
    "bad_xml",
    [
        b'<X:expand-property xmlns:X="urn:wrong"/>',
        b'<D:expand-property xmlns:D="DAV:">text</D:expand-property>',
        b'<D:expand-property xmlns:D="DAV:"><D:owner/></D:expand-property>',
        b'<D:expand-property xmlns:D="DAV:"><D:property name="owner">text</D:property></D:expand-property>',
        b'<D:expand-property xmlns:D="DAV:"><D:property/></D:expand-property>',
        b'<D:expand-property xmlns:D="DAV:"><D:property name="owner&#10;"/></D:expand-property>',
        b'<D:expand-property xmlns:D="DAV:"><D:property name="{DAV:}owner"/></D:expand-property>',
        b'<D:expand-property xmlns:D="DAV:"><D:property name="owner" namespace=""/></D:expand-property>',
        b'<D:expand-property xmlns:D="DAV:"><D:property name="owner" namespace="urn:a}b"/></D:expand-property>',
        b'<!DOCTYPE D:expand-property><D:expand-property xmlns:D="DAV:"/>',
    ],
    ids=[
        "wrong-root-ns",
        "root-text",
        "non-property-child",
        "leaf-text",
        "missing-name",
        "trailing-newline-name",
        "clark-name",
        "empty-namespace",
        "brace-in-namespace",
        "doctype",
    ],
)
def test_parse_expand_property_rejects_invalid_requests(bad_xml: bytes) -> None:
    """RFC 3253 §3.8: malformed expand-property XML and attributes raise ValueError."""
    with pytest.raises(ValueError):
        parse_expand_property(bad_xml)


def test_parse_expand_property_enforces_depth_and_node_caps() -> None:
    """parse_expand_property enforces MAX_EXPAND_PROPERTY_DEPTH and MAX_EXPAND_PROPERTY_NODES."""
    ok_depth_xml = (
        '<D:expand-property xmlns:D="DAV:">'
        + ('<D:property name="owner">' * MAX_EXPAND_PROPERTY_DEPTH)
        + ("</D:property>" * MAX_EXPAND_PROPERTY_DEPTH)
        + "</D:expand-property>"
    ).encode()
    assert len(parse_expand_property(ok_depth_xml)) == 1

    over_depth_xml = (
        '<D:expand-property xmlns:D="DAV:">'
        + ('<D:property name="owner">' * (MAX_EXPAND_PROPERTY_DEPTH + 1))
        + ("</D:property>" * (MAX_EXPAND_PROPERTY_DEPTH + 1))
        + "</D:expand-property>"
    ).encode()
    with pytest.raises(ValueError, match="nesting depth"):
        parse_expand_property(over_depth_xml)

    ok_nodes_xml = (
        '<D:expand-property xmlns:D="DAV:">'
        + "".join(
            f'<D:property name="p{i}"/>' for i in range(MAX_EXPAND_PROPERTY_NODES)
        )
        + "</D:expand-property>"
    ).encode()
    assert len(parse_expand_property(ok_nodes_xml)) == MAX_EXPAND_PROPERTY_NODES

    over_nodes_xml = (
        '<D:expand-property xmlns:D="DAV:">'
        + "".join(
            f'<D:property name="p{i}"/>' for i in range(MAX_EXPAND_PROPERTY_NODES + 1)
        )
        + "</D:expand-property>"
    ).encode()
    with pytest.raises(ValueError, match="element count"):
        parse_expand_property(over_nodes_xml)


@pytest.mark.parametrize(
    ("parser", "spoofed_xml"),
    [
        (
            parse_calendar_query,
            b'<e:calendar-query xmlns:e="urn:evil"><e:filter/></e:calendar-query>',
        ),
        (
            parse_calendar_multiget,
            b'<e:calendar-multiget xmlns:e="urn:evil"/>',
        ),
        (
            parse_expand_property,
            b'<e:expand-property xmlns:e="urn:evil"/>',
        ),
        (
            parse_free_busy_query,
            b'<e:free-busy-query xmlns:e="urn:evil"/>',
        ),
        (
            parse_principal_property_search,
            b'<e:principal-property-search xmlns:e="urn:evil"/>',
        ),
        (
            parse_sync_collection,
            b'<e:sync-collection xmlns:e="urn:evil"/>',
        ),
    ],
    ids=[
        "calendar-query",
        "calendar-multiget",
        "expand-property",
        "free-busy-query",
        "principal-property-search",
        "sync-collection",
    ],
)
def test_report_parsers_reject_spoofed_root_namespace(
    parser: Any,
    spoofed_xml: bytes,
) -> None:
    """All REPORT request parsers enforce exact Clark-notation root tags."""
    with pytest.raises(ValueError, match="Expected root tag"):
        parser(spoofed_xml)


def test_report_parsers_reject_unqualified_props() -> None:
    """Unqualified property tags are rejected in REPORT requests."""
    with pytest.raises(ValueError, match="namespace-qualified"):
        parse_calendar_query(
            b'<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
            b'<d:prop><calendar-data xmlns=""/></d:prop>'
            b'<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
            b"</c:calendar-query>"
        )


def test_build_and_parse_principal_property_search_preserves_custom_namespace() -> None:
    """principal-property-search request builder and parser preserve custom PropertyTag namespaces."""
    custom_tag = PropertyTag("urn:custom", "alias")
    search_xml = build_principal_property_search_xml("alice", prop_tag=custom_tag)
    assert b"urn:custom" in search_xml
    parsed = parse_principal_property_search(search_xml)
    assert parsed.criteria[0].prop_tag == custom_tag
    assert parsed.criteria[0].match == "alice"


def test_parse_calendar_query_timezone() -> None:
    """parse_calendar_query captures raw <CALDAV:timezone> text and ignores foreign namespaces."""
    vtz = (
        "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VTIMEZONE\nTZID:UTC\n"
        "BEGIN:STANDARD\nDTSTART:19700101T000000\nTZOFFSETFROM:+0000\n"
        "TZOFFSETTO:+0000\nEND:STANDARD\nEND:VTIMEZONE\nEND:VCALENDAR"
    )
    with_tz = (
        '<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        "<d:prop><d:getetag/></d:prop>"
        '<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
        f"<c:timezone>{vtz}</c:timezone>"
        "</c:calendar-query>"
    ).encode()
    assert parse_calendar_query(with_tz).timezone == vtz

    empty_tz = (
        b'<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav">'
        b'<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
        b"<c:timezone/>"
        b"</c:calendar-query>"
    )
    assert parse_calendar_query(empty_tz).timezone == ""

    foreign_tz = (
        b'<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:x="urn:ext">'
        b'<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
        b"<x:timezone>ignored</x:timezone>"
        b"</c:calendar-query>"
    )
    assert parse_calendar_query(foreign_tz).timezone is None


@pytest.mark.parametrize(
    "tz_xml",
    [
        "<c:timezone>a</c:timezone><c:timezone>b</c:timezone>",
        '<c:timezone><x:child xmlns:x="urn:ext"/></c:timezone>',
    ],
    ids=["duplicate-timezone", "child-element"],
)
def test_parse_calendar_query_rejects_invalid_timezone_xml(tz_xml: str) -> None:
    """RFC 4791 §9.5 / §9.8: duplicate or non-PCDATA <CALDAV:timezone> raises ValueError."""
    xml_bytes = (
        '<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav">'
        '<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
        f"{tz_xml}"
        "</c:calendar-query>"
    ).encode()
    with pytest.raises(ValueError):
        parse_calendar_query(xml_bytes)


def test_parse_calendar_data_spec_comp_prop_and_temporal() -> None:
    """Parse nested comp/prop/novalue/expand/limit-freebusy-set on query and multiget."""
    xml_bytes = (
        b'<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        b"<d:prop><c:calendar-data>"
        b'<c:comp name="VCALENDAR">'
        b'<c:prop name="VERSION"/>'
        b'<c:comp name="VEVENT">'
        b'<c:prop name="ATTENDEE" novalue="yes"/>'
        b'<c:prop name="attendee" novalue="no"/>'
        b"</c:comp>"
        b'<c:comp name="VTIMEZONE"/>'
        b'<c:comp name="VEVENT"><c:prop name="SUMMARY"/></c:comp>'
        b"</c:comp>"
        b'<c:expand start="20260101T000000Z" end="20260102T000000Z"/>'
        b'<c:limit-freebusy-set start="20260101T000000Z" end="20260102T000000Z"/>'
        b"</c:calendar-data></d:prop>"
        b'<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
        b"</c:calendar-query>"
    )
    parsed = parse_calendar_query(xml_bytes)
    assert parsed.calendar_data_spec is not None
    spec = parsed.calendar_data_spec
    assert spec.comp is not None
    assert spec.comp.name == "VCALENDAR"
    vevent = next(c for c in spec.comp.comps if c.name == "VEVENT")
    assert [(p.name, p.novalue) for p in vevent.props] == [
        ("ATTENDEE", False),
        ("SUMMARY", False),
    ]
    assert spec.expand is not None and spec.expand.start == "20260101T000000Z"
    assert spec.limit_freebusy_set is not None

    mg_bytes = (
        b'<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        b"<d:prop><c:calendar-data>"
        b'<c:limit-recurrence-set start="20260101T000000Z" end="20260102T000000Z"/>'
        b"</c:calendar-data></d:prop>"
        b"<d:href>/work/a.ics</d:href>"
        b"</c:calendar-multiget>"
    )
    mg = parse_calendar_multiget(mg_bytes)
    assert mg.calendar_data_spec is not None
    assert mg.calendar_data_spec.limit_recurrence_set is not None


def test_parse_calendar_data_spec_empty_comp_wins_over_duplicate() -> None:
    """An empty <C:comp name='VEVENT'/> keeps all props/subcomps when merged with a duplicate."""
    xml_bytes = (
        b'<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        b"<d:prop><c:calendar-data>"
        b'<c:comp name="VCALENDAR">'
        b'<c:comp name="VEVENT"/>'
        b'<c:comp name="vevent"><c:prop name="UID"/></c:comp>'
        b"</c:comp>"
        b"</c:calendar-data></d:prop>"
        b"<d:href>/work/a.ics</d:href>"
        b"</c:calendar-multiget>"
    )
    mg = parse_calendar_multiget(xml_bytes)
    assert mg.calendar_data_spec is not None
    assert mg.calendar_data_spec.comp is not None
    assert mg.calendar_data_spec.comp.comps[0].is_empty


@pytest.mark.parametrize(
    "cal_data_inner",
    [
        '<c:comp name=""/>',
        "<c:comp/>",
        '<c:comp name="VEVENT"><c:allprop/><c:prop name="UID"/></c:comp>',
        '<c:comp name="VEVENT"><c:allcomp/><c:comp name="VALARM"/></c:comp>',
        '<c:comp name="VEVENT"><c:prop name="UID" novalue="maybe"/></c:comp>',
        '<c:comp name="VEVENT"><c:prop name="UID">text</c:prop></c:comp>',
        '<c:comp name="VEVENT"><c:allprop/><c:allprop/></c:comp>',
        '<c:comp name="VEVENT"><c:allcomp/><c:allcomp/></c:comp>',
        '<c:comp name="VEVENT"><c:unknown/></c:comp>',
        '<c:comp name="VEVENT"/><c:comp name="VTODO"/>',
        '<c:expand start="20260101T000000Z" end="20260102T000000Z"/>'
        '<c:limit-recurrence-set start="20260101T000000Z" end="20260102T000000Z"/>',
        '<c:expand start="20260101T000000Z"/>',
        '<c:limit-freebusy-set end="20260102T000000Z"/>',
        '<c:expand start="20260101T000000Z" end="20260102T000000Z">x</c:expand>',
        "<c:unexpected/>",
        "stray text",
    ],
)
def test_parse_calendar_data_spec_rejects_invalid_xml(cal_data_inner: str) -> None:
    """Malformed <CALDAV:calendar-data> child elements/attributes raise ValueError."""
    xml_bytes = (
        '<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        f"<d:prop><c:calendar-data>{cal_data_inner}</c:calendar-data></d:prop>"
        "<d:href>/work/a.ics</d:href>"
        "</c:calendar-multiget>"
    ).encode()
    with pytest.raises(ValueError):
        parse_calendar_multiget(xml_bytes)


def test_parse_calendar_query_rejects_duplicate_prop_and_calendar_data() -> None:
    """Duplicate <D:prop> or duplicate <C:calendar-data> elements raise ValueError."""
    dup_prop = (
        b'<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        b"<d:prop><d:getetag/></d:prop><d:prop><c:calendar-data/></d:prop>"
        b'<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
        b"</c:calendar-query>"
    )
    with pytest.raises(ValueError):
        parse_calendar_query(dup_prop)

    dup_cd = (
        b'<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        b"<d:prop><c:calendar-data/><c:calendar-data/></d:prop>"
        b"<d:href>/work/a.ics</d:href>"
        b"</c:calendar-multiget>"
    )
    with pytest.raises(ValueError):
        parse_calendar_multiget(dup_cd)


def test_parse_calendar_data_spec_enforces_node_cap() -> None:
    """Excessive duplicate <C:comp> nodes raise ValueError promptly (no O(N^2) blowup)."""
    many_comps = "".join(
        f'<c:comp name="VEVENT"><c:prop name="X-P{i}"/></c:comp>' for i in range(150)
    )
    xml_bytes = (
        '<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        f'<d:prop><c:calendar-data><c:comp name="VCALENDAR">{many_comps}</c:comp></c:calendar-data></d:prop>'
        "<d:href>/work/a.ics</d:href>"
        "</c:calendar-multiget>"
    ).encode()
    with pytest.raises(ValueError, match="element count exceeds limit"):
        parse_calendar_multiget(xml_bytes)


def test_parse_acl_principal_prop_set_valid_variants() -> None:
    """parse_acl_principal_prop_set handles DAV:prop, deduplication, and non-DAV extensions."""
    req = (
        b'<D:acl-principal-prop-set xmlns:D="DAV:" xmlns:X="urn:ext">'
        b"<X:custom/>"
        b"<D:prop><D:displayname/><D:displayname/><D:principal-URL/></D:prop>"
        b"</D:acl-principal-prop-set>"
    )
    assert parse_acl_principal_prop_set(req) == (
        PropertyTag(DAV, "displayname"),
        PropertyTag(DAV, "principal-URL"),
    )

    empty_prop = (
        b'<D:acl-principal-prop-set xmlns:D="DAV:"><D:prop/></D:acl-principal-prop-set>'
    )
    assert parse_acl_principal_prop_set(empty_prop) == ()

    ext_only = b'<D:acl-principal-prop-set xmlns:D="DAV:" xmlns:X="urn:ext"><X:custom/></D:acl-principal-prop-set>'
    assert parse_acl_principal_prop_set(ext_only) is None


@pytest.mark.parametrize(
    "bad_xml",
    [
        b"",
        b'<D:wrong xmlns:D="DAV:"><D:prop/></D:wrong>',
        b'<D:acl-principal-prop-set xmlns:D="DAV:"/>',
        b'<D:acl-principal-prop-set xmlns:D="DAV:">text<D:prop/></D:acl-principal-prop-set>',
        b'<D:acl-principal-prop-set xmlns:D="DAV:"><D:prop/><D:prop/></D:acl-principal-prop-set>',
        b'<D:acl-principal-prop-set xmlns:D="DAV:"><D:unknown/></D:acl-principal-prop-set>',
        b'<D:acl-principal-prop-set xmlns:D="DAV:"><D:prop><D:displayname>x</D:displayname></D:prop></D:acl-principal-prop-set>',
    ],
    ids=[
        "empty",
        "wrong-root",
        "no-children",
        "pcdata",
        "duplicate-prop",
        "unexpected-dav-child",
        "non-empty-prop-tag",
    ],
)
def test_parse_acl_principal_prop_set_rejects_invalid(bad_xml: bytes) -> None:
    """RFC 3744 §9.2: invalid acl-principal-prop-set bodies raise ValueError."""
    with pytest.raises(ValueError):
        parse_acl_principal_prop_set(bad_xml)


def test_parse_principal_match_valid_variants() -> None:
    """parse_principal_match handles DAV:self, DAV:principal-property, element order, and DAV:prop."""
    self_no_prop = b'<D:principal-match xmlns:D="DAV:"><D:self/></D:principal-match>'
    assert parse_principal_match(self_no_prop) == PrincipalMatchSpec(
        self_match=True, principal_property=None, props=None
    )

    prop_first = (
        b'<D:principal-match xmlns:D="DAV:" xmlns:X="urn:ext">'
        b"<X:ignored/>"
        b"<D:prop><D:displayname/></D:prop>"
        b"<D:principal-property><D:owner/></D:principal-property>"
        b"</D:principal-match>"
    )
    assert parse_principal_match(prop_first) == PrincipalMatchSpec(
        self_match=False,
        principal_property=PropertyTag(DAV, "owner"),
        props=(PropertyTag(DAV, "displayname"),),
    )

    empty_prop = (
        b'<D:principal-match xmlns:D="DAV:"><D:self/><D:prop/></D:principal-match>'
    )
    assert parse_principal_match(empty_prop).props == ()


@pytest.mark.parametrize(
    "bad_xml",
    [
        b"",
        b'<D:principal-match xmlns:D="DAV:"/>',
        b'<D:principal-match xmlns:D="DAV:"><D:self/><D:principal-property><D:owner/></D:principal-property></D:principal-match>',
        b'<D:principal-match xmlns:D="DAV:"><D:self/><D:self/></D:principal-match>',
        b'<D:principal-match xmlns:D="DAV:"><D:self>bad</D:self></D:principal-match>',
        b'<D:principal-match xmlns:D="DAV:"><D:principal-property/></D:principal-match>',
        b'<D:principal-match xmlns:D="DAV:"><D:principal-property><D:owner/><D:group/></D:principal-property></D:principal-match>',
        b'<D:principal-match xmlns:D="DAV:"><D:self/><D:prop/><D:prop/></D:principal-match>',
        b'<D:principal-match xmlns:D="DAV:"><D:self/><D:other/></D:principal-match>',
    ],
    ids=[
        "empty",
        "no-matcher",
        "both-self-and-prop",
        "duplicate-self",
        "non-empty-self",
        "empty-principal-property",
        "two-principal-properties",
        "duplicate-prop",
        "unexpected-dav-child",
    ],
)
def test_parse_principal_match_rejects_invalid(bad_xml: bytes) -> None:
    """RFC 3744 §9.3: invalid principal-match bodies raise ValueError."""
    with pytest.raises(ValueError):
        parse_principal_match(bad_xml)


def test_principal_search_property_set_parse_and_build() -> None:
    """RFC 3744 §9.5: empty request parses cleanly, non-empty rejects, and response serializes xml:lang."""
    parse_principal_search_property_set(
        b'<D:principal-search-property-set xmlns:D="DAV:"/>'
    )
    for bad in (
        b"",
        b'<D:principal-search-property-set xmlns:D="DAV:"><D:prop/></D:principal-search-property-set>',
        b'<D:principal-search-property-set xmlns:D="DAV:">text</D:principal-search-property-set>',
    ):
        with pytest.raises(ValueError):
            parse_principal_search_property_set(bad)

    xml_bytes = build_principal_search_property_set_xml(
        [
            (PropertyTag(DAV, "displayname"), "Display name"),
            (PropertyTag(CALDAV, "calendar-user-address-set"), "Calendar user address"),
        ]
    )
    assert b"principal-search-property-set" in xml_bytes
    assert b'lang="en"' in xml_bytes
    assert b"Display name" in xml_bytes
    assert b"calendar-user-address-set" in xml_bytes


def test_build_and_parse_sync_collection_props_and_calendar_data() -> None:
    """RFC 6578 §3.2: build/parse DAV:sync-collection honors DAV:prop and CALDAV:calendar-data."""
    xml_bytes = build_sync_collection_xml(
        sync_token="data:,tok:1",
        sync_level="1",
        limit=50,
        props=[
            PropertyTag(DAV, "displayname"),
            PropertyTag(CALDAV, "calendar-data"),
        ],
    )
    parsed = parse_sync_collection(xml_bytes)
    assert parsed.sync_token == "data:,tok:1"
    assert parsed.sync_level == "1"
    assert parsed.limit == 50
    assert parsed.props == [
        PropertyTag(DAV, "displayname"),
        PropertyTag(CALDAV, "calendar-data"),
    ]

    partial = parse_sync_collection(
        b'<D:sync-collection xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:sync-token/><D:sync-level>1</D:sync-level>"
        b'<D:prop><D:getetag/><C:calendar-data><C:comp name="VCALENDAR"><C:prop name="PRODID"/></C:comp></C:calendar-data></D:prop>'
        b"</D:sync-collection>"
    )
    assert partial.props == [
        PropertyTag(DAV, "getetag"),
        PropertyTag(CALDAV, "calendar-data"),
    ]
    assert partial.calendar_data_spec is not None
    assert partial.calendar_data_spec.comp is not None

    empty_props = parse_sync_collection(build_sync_collection_xml(props=()))
    assert empty_props.props == []


@pytest.mark.parametrize(
    "bad_xml",
    [
        b'<D:sync-collection xmlns:D="DAV:">stray<D:sync-token/><D:sync-level>1</D:sync-level><D:prop/></D:sync-collection>',
        b'<D:sync-collection xmlns:D="DAV:"><D:sync-token><D:x/></D:sync-token><D:sync-level>1</D:sync-level><D:prop/></D:sync-collection>',
        b'<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level><D:x/></D:sync-level><D:prop/></D:sync-collection>',
        b'<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:limit>stray<D:nresults>10</D:nresults></D:limit><D:prop/></D:sync-collection>',
        b'<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:limit><D:nresults><D:x/></D:nresults></D:limit><D:prop/></D:sync-collection>',
        b'<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop>stray<D:getetag/></D:prop></D:sync-collection>',
        b'<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag>bad</D:getetag></D:prop></D:sync-collection>',
    ],
    ids=[
        "root-pcdata",
        "child-in-sync-token",
        "child-in-sync-level",
        "limit-pcdata",
        "child-in-nresults",
        "prop-pcdata",
        "non-empty-getetag-in-prop",
    ],
)
def test_parse_sync_collection_rejects_malformed_elements(bad_xml: bytes) -> None:
    """Reject stray character data, nested child tags, and non-empty non-calendar-data props."""
    with pytest.raises(ValueError):
        parse_sync_collection(bad_xml)


def test_build_calendar_query_with_uid_filter() -> None:
    """build_calendar_query_xml emits an RFC 4791 §7.8.6 i;octet UID prop-filter."""
    xml_bytes = build_calendar_query_xml(
        component="VEVENT", uid="event-123@example.com"
    )
    req = parse_calendar_query(xml_bytes)
    comp = req.comp_filter.comp_filters[0]
    assert comp.name == "VEVENT"
    assert len(comp.prop_filters) == 1
    pf = comp.prop_filters[0]
    assert pf.name == "UID"
    assert pf.text_match is not None
    assert pf.text_match.collation == "i;octet"
    assert pf.text_match.text == "event-123@example.com"
    assert pf.text_match.negate_condition is False


@pytest.mark.parametrize(
    "bad_uid",
    [
        "",
        "   ",
        " abc",
        "abc ",
        "a\x00b",
        "a\nb",
        "a\rb",
        "a\x1fb",
        "a\x7fb",
        "a\ud800b",
        "a\ufffeb",
        "a\uffffb",
    ],
)
def test_build_calendar_query_rejects_invalid_uid(bad_uid: str) -> None:
    """build_calendar_query_xml rejects blank, padded, control, surrogate, and non-character UIDs."""
    with pytest.raises(ValueError, match="uid"):
        build_calendar_query_xml(component="VEVENT", uid=bad_uid)


def test_parse_calendar_query_and_multiget_allprop_and_propname() -> None:
    """RFC 4791 §9.5/§9.10: query and multiget accept DAV:allprop and DAV:propname."""
    for tag, expected_mode in (
        ("<d:allprop/>", PropfindMode.ALLPROP),
        ("<d:propname/>", PropfindMode.PROPNAME),
    ):
        cq = parse_calendar_query(
            (
                '<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
                f'{tag}<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
                "</c:calendar-query>"
            ).encode()
        )
        assert cq.prop_mode == expected_mode
        assert cq.props == []

        mg = parse_calendar_multiget(
            _multiget_xml_raw(f"{tag}<d:href>/work/a.ics</d:href>")
        )
        assert mg.prop_mode == expected_mode
        assert mg.props == []
        assert mg.hrefs == ["/work/a.ics"]


@pytest.mark.parametrize(
    "selector_xml",
    [
        "<d:allprop/><d:propname/>",
        "<d:allprop/><d:prop><d:getetag/></d:prop>",
        "<d:propname/><d:prop><d:getetag/></d:prop>",
        "<d:allprop/><d:allprop/>",
        "<d:propname/><d:propname/>",
        "<d:allprop><d:getetag/></d:allprop>",
        "<d:propname>text</d:propname>",
        "<d:allprop/><d:include><d:owner/></d:include>",
    ],
    ids=[
        "allprop-and-propname",
        "allprop-and-prop",
        "propname-and-prop",
        "dup-allprop",
        "dup-propname",
        "nonempty-allprop",
        "nonempty-propname",
        "allprop-with-include",
    ],
)
def test_report_prop_selector_rejects_invalid_combinations(selector_xml: str) -> None:
    """RFC 4791 §9.5/§9.10: reject mixed, duplicate, non-empty selectors, and DAV:include."""
    with pytest.raises(ValueError):
        parse_calendar_query(
            (
                '<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
                f'{selector_xml}<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
                "</c:calendar-query>"
            ).encode()
        )
    with pytest.raises(ValueError):
        parse_calendar_multiget(
            _multiget_xml_raw(f"{selector_xml}<d:href>/work/a.ics</d:href>")
        )


@pytest.mark.parametrize(
    "href_xml",
    [
        "",
        "<d:href/>",
        "<d:href>   </d:href>",
        "<d:href>/work/a.ics</d:href><d:href>   </d:href>",
    ],
    ids=["zero", "empty", "whitespace-only", "valid-plus-whitespace"],
)
def test_parse_calendar_multiget_requires_non_empty_href_list(href_xml: str) -> None:
    """RFC 4791 §9.10: collection calendar-multiget requires DAV:href+."""
    with pytest.raises(ValueError, match="at least one non-empty DAV:href"):
        parse_calendar_multiget(_multiget_xml_raw(href_xml))


def test_parse_calendar_data_captures_content_type_and_version_attrs() -> None:
    """CALDAV:calendar-data retains content-type and version even with no child elements."""
    cq = parse_calendar_query(
        b'<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        b'<d:prop><c:calendar-data content-type="text/plain" version="1.0"/></d:prop>'
        b'<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
        b"</c:calendar-query>"
    )
    assert cq.calendar_data_spec is not None
    assert cq.calendar_data_spec.is_empty
    assert cq.calendar_data_spec.content_type == "text/plain"
    assert cq.calendar_data_spec.version == "1.0"

    default_cq = parse_calendar_query(
        b'<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        b"<d:prop><c:calendar-data/></d:prop>"
        b'<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
        b"</c:calendar-query>"
    )
    assert default_cq.calendar_data_spec is None

    empty_attr_cq = parse_calendar_query(
        b'<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        b'<d:prop><c:calendar-data content-type="" version=""/></d:prop>'
        b'<c:filter><c:comp-filter name="VCALENDAR"/></c:filter>'
        b"</c:calendar-query>"
    )
    assert empty_attr_cq.calendar_data_spec is not None
    assert empty_attr_cq.calendar_data_spec.content_type == ""
    assert empty_attr_cq.calendar_data_spec.version == ""


def test_build_calendar_query_xml_timezone_and_timezone_id() -> None:
    """build_calendar_query_xml serializes <C:timezone> or <C:timezone-id> and rejects both or blank."""
    tz_xml = build_calendar_query_xml(timezone="BEGIN:VCALENDAR\r\nEND:VCALENDAR")
    parsed_tz = parse_calendar_query(tz_xml)
    assert parsed_tz.timezone == "BEGIN:VCALENDAR\nEND:VCALENDAR"
    assert parsed_tz.timezone_id is None

    tzid_xml = build_calendar_query_xml(timezone_id="America/New_York")
    parsed_tzid = parse_calendar_query(tzid_xml)
    assert parsed_tzid.timezone_id == "America/New_York"
    assert parsed_tzid.timezone is None

    with pytest.raises(
        ValueError, match="Cannot specify both timezone and timezone_id"
    ):
        build_calendar_query_xml(timezone="BEGIN:VCALENDAR", timezone_id="UTC")

    for bad in ("", " ", " America/New_York", "America/New_York "):
        with pytest.raises(ValueError, match="timezone_id"):
            build_calendar_query_xml(timezone_id=bad)
