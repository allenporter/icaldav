"""Cross-parser XML grammar compliance matrix (`I-XML-002`, `I-XML-003`).

Covers RFC 4918 §14/§17, RFC 3744 §5.5/§9/§10, RFC 4791 §1.2/§9, RFC 6578 §6,
and RFC 3253 §3.8 across every WebDAV and CalDAV request XML parser.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

import pytest

from icaldav.protocol import CALDAV
from icaldav.webdav.xml.lock import parse_lock_response_xml
from icaldav.webdav.xml.principal_report import parse_principal_property_search
from icaldav.webdav.xml.proppatch import parse_proppatch_request
from icaldav.webdav.xml.sync import parse_sync_collection_request
from icaldav.xml.proppatch import parse_mkcalendar_request
from icaldav.xml.report import parse_calendar_multiget, parse_calendar_query

from ..xml_grammar_cases import (
    _CASE_IDS,
    _NON_XML_WS,
    _PARSER_CASES,
    ParserCase,
    _inject_foreign_ext,
    _mutate_xml,
)


@pytest.mark.spec_invariant("I-XML-002")
@pytest.mark.parametrize("case", _PARSER_CASES, ids=_CASE_IDS)
def test_matrix_ignores_foreign_extensions_at_all_positions(case: ParserCase) -> None:
    """RFC 4918 §17: every parser ignores foreign extensions at root, nested, and EMPTY sites."""
    baseline = case.parser(case.valid_xml)
    for path in case.extensible_paths:
        mutated = _mutate_xml(
            case.valid_xml,
            path,
            lambda el: _inject_foreign_ext(el, "custom-ext", "1", " \t\r\n"),
        )
        assert case.parser(mutated) == baseline


@pytest.mark.spec_invariant("I-XML-002")
@pytest.mark.parametrize("case", _PARSER_CASES, ids=_CASE_IDS)
def test_matrix_rejects_unknown_reserved_namespace_children(case: ParserCase) -> None:
    """RFC 4918 §17 / RFC 4791 §1.2: unexpected reserved-namespace children raise ValueError."""
    for path in case.extensible_paths:
        mutated = _mutate_xml(
            case.valid_xml,
            path,
            lambda el, ns=case.reserved_ns: ET.SubElement(el, f"{{{ns}}}unknown-child"),
        )
        with pytest.raises(ValueError):
            case.parser(mutated)


@pytest.mark.spec_invariant("I-XML-003")
@pytest.mark.parametrize("case", _PARSER_CASES, ids=_CASE_IDS)
def test_matrix_rejects_text_and_non_xml_whitespace(case: ParserCase) -> None:
    """RFC 4918 §14.18 / XML 1.0 §2.3 S: reject text and non-XML whitespace in element-only containers."""
    for path in case.element_only_paths:
        for bad_text in ("stray", *_NON_XML_WS):
            mutated = _mutate_xml(
                case.valid_xml,
                path,
                lambda el, text=bad_text: setattr(el, "text", text),
            )
            with pytest.raises(ValueError):
                case.parser(mutated)


@pytest.mark.spec_invariant("I-XML-003")
@pytest.mark.parametrize(
    ("parser", "bad_xml"),
    [
        (
            parse_sync_collection_request,
            b'<D:sync-collection xmlns:D="DAV:" xmlns:X="urn:ext"><D:sync-token><X:e/></D:sync-token><D:sync-level>1</D:sync-level><D:prop/></D:sync-collection>',
        ),
        (
            parse_sync_collection_request,
            b'<D:sync-collection xmlns:D="DAV:" xmlns:X="urn:ext"><D:sync-token/><D:sync-level>1<X:e/></D:sync-level><D:prop/></D:sync-collection>',
        ),
        (
            parse_sync_collection_request,
            b'<D:sync-collection xmlns:D="DAV:" xmlns:X="urn:ext"><D:sync-token/><D:sync-level>1</D:sync-level><D:limit><D:nresults>5<X:e/></D:nresults></D:limit><D:prop/></D:sync-collection>',
        ),
        (
            parse_sync_collection_request,
            '<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:limit><D:nresults>\u00a05</D:nresults></D:limit><D:prop/></D:sync-collection>'.encode(),
        ),
        (
            parse_calendar_query,
            b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:ext"><C:filter><C:comp-filter name="VCALENDAR"><C:prop-filter name="SUMMARY"><C:text-match>hi<X:e/></C:text-match></C:prop-filter></C:comp-filter></C:filter></C:calendar-query>',
        ),
        (
            parse_calendar_query,
            b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:ext"><C:filter><C:comp-filter name="VCALENDAR"/></C:filter><C:timezone>BEGIN:VTIMEZONE<X:e/></C:timezone></C:calendar-query>',
        ),
        (
            parse_calendar_multiget,
            b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:" xmlns:X="urn:ext"><D:prop/><D:href>/a.ics<X:e/></D:href></C:calendar-multiget>',
        ),
        (
            parse_principal_property_search,
            b'<D:principal-property-search xmlns:D="DAV:" xmlns:X="urn:ext"><D:property-search><D:prop><D:displayname/></D:prop><D:match>a<X:e/></D:match></D:property-search></D:principal-property-search>',
        ),
    ],
    ids=[
        "sync-token-child",
        "sync-level-child",
        "nresults-child",
        "nresults-nbsp",
        "text-match-child",
        "timezone-child",
        "multiget-href-child",
        "principal-match-child",
    ],
)
def test_pcdata_elements_reject_foreign_children_and_nbsp(
    parser: Callable[[bytes], Any], bad_xml: bytes
) -> None:
    """RFC 4918 §17: #PCDATA elements MUST NOT accept extension child elements."""
    with pytest.raises(ValueError):
        parser(bad_xml)


@pytest.mark.spec_invariant("I-XML-002")
@pytest.mark.parametrize(
    ("parser", "bad_xml"),
    [
        (parse_proppatch_request, b'<D:propertyupdate xmlns:D="DAV:"/>'),
        (
            parse_proppatch_request,
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:ext"><X:ext/></D:propertyupdate>',
        ),
        (
            parse_proppatch_request,
            b'<D:propertyupdate xmlns:D="DAV:"><D:set/></D:propertyupdate>',
        ),
        (
            parse_proppatch_request,
            b'<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop/><D:prop/></D:remove></D:propertyupdate>',
        ),
        (
            parse_mkcalendar_request,
            b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav"/>',
        ),
        (
            parse_mkcalendar_request,
            b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:"><D:set/><D:set/></C:mkcalendar>',
        ),
        (
            parse_principal_property_search,
            b'<D:principal-property-search xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>User 01</D:match></D:property-search>"
            b"<D:prop/><C:calendar-home-set/><D:displayname/>"
            b"</D:principal-property-search>",
        ),
        (
            parse_principal_property_search,
            b'<D:principal-property-search xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:prop/><C:calendar-home-set/><D:displayname/>"
            b"</D:principal-property-search>",
        ),
    ],
    ids=[
        "proppatch-empty-root",
        "proppatch-ext-only",
        "proppatch-empty-set",
        "proppatch-dup-prop-in-remove",
        "mkcalendar-empty-root",
        "mkcalendar-two-sets",
        "caldav-server-tester-pps-by-name",
        "caldav-server-tester-pps-list-all",
    ],
)
def test_structural_cardinality_and_real_client_malformed_pps(
    parser: Callable[[bytes], Any], bad_xml: bytes
) -> None:
    """Reject empty propertyupdate/mkcalendar, bad set/remove cardinality, and invalid §9.4 payloads."""
    with pytest.raises(ValueError):
        parser(bad_xml)


_QUERY_CASE = next(c for c in _PARSER_CASES if c.name == "calendar-query")


@pytest.mark.spec_invariant("I-XML-002")
@pytest.mark.parametrize("path", _QUERY_CASE.extensible_paths[1:])
def test_caldav_query_subtrees_reject_unknown_caldav_children(path: str) -> None:
    """RFC 4791 §1.2: CALDAV:-defined containers inside calendar-query reject unknown CALDAV: children."""
    mutated = _mutate_xml(
        _QUERY_CASE.valid_xml,
        path,
        lambda el: ET.SubElement(el, f"{{{CALDAV}}}unknown-child"),
    )
    with pytest.raises(ValueError):
        parse_calendar_query(mutated)


@pytest.mark.spec_invariant("I-XML-002")
def test_mkcalendar_set_reserves_only_dav_namespace() -> None:
    """RFC 4918 §14.26/§17: MKCALENDAR's <DAV:set> ignores CALDAV: extensions and rejects DAV: ones."""
    mk_with_caldav_in_set = (
        b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
        b"<D:set><C:ext/><D:prop><D:displayname>Work</D:displayname></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    mk_base = (
        b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
        b"<D:set><D:prop><D:displayname>Work</D:displayname></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    assert parse_mkcalendar_request(mk_with_caldav_in_set) == parse_mkcalendar_request(
        mk_base
    )

    mk_bad_dav_in_set = (
        b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
        b"<D:set><D:bogus/><D:prop><D:displayname>Work</D:displayname></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    with pytest.raises(ValueError):
        parse_mkcalendar_request(mk_bad_dav_in_set)


@pytest.mark.spec_invariant("I-XML-002")
def test_lock_response_parser_ignores_foreign_extensions_and_rejects_bad_dav() -> None:
    """RFC 4918 §17: lock response parser ignores foreign extensions in lockdiscovery/activelock."""
    valid = (
        b'<D:prop xmlns:D="DAV:" xmlns:X="urn:ext"><D:lockdiscovery>'
        b"<X:ext/><D:activelock><X:a/>"
        b"<D:lockscope><X:s/><D:exclusive><X:e/></D:exclusive></D:lockscope>"
        b"<D:locktype><X:t/><D:write><X:w/></D:write></D:locktype>"
        b"<D:depth>0</D:depth>"
        b"<D:locktoken><X:lt/><D:href>urn:uuid:1111</D:href></D:locktoken>"
        b"<D:lockroot><X:lr/><D:href>/cal/</D:href></D:lockroot>"
        b"</D:activelock></D:lockdiscovery></D:prop>"
    )
    locks = parse_lock_response_xml(valid)
    assert len(locks) == 1
    assert locks[0].scope == "exclusive"
    assert locks[0].token == "urn:uuid:1111"

    bad = (
        b'<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:bogus/></D:lockdiscovery></D:prop>'
    )
    with pytest.raises(ValueError):
        parse_lock_response_xml(bad)
