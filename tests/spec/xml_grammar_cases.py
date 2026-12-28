"""Shared WebDAV/CalDAV XML parser case registry and mutation helpers for grammar spec tests.

Covers RFC 4918 §14/§17, RFC 3744 §5.5/§9/§10, RFC 4791 §1.2/§9, RFC 6578 §6,
and RFC 3253 §3.8 across every WebDAV and CalDAV request XML parser.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from icaldav.protocol import CALDAV
from icaldav.webdav.protocol import DAV
from icaldav.webdav.xml.acl import parse_acl_request
from icaldav.webdav.xml.lock import parse_lock_request
from icaldav.webdav.xml.principal_report import (
    parse_acl_principal_prop_set,
    parse_expand_property,
    parse_principal_match,
    parse_principal_property_search,
    parse_principal_search_property_set,
)
from icaldav.webdav.xml.propfind import parse_propfind_request
from icaldav.webdav.xml.proppatch import parse_proppatch_request
from icaldav.webdav.xml.sync import parse_sync_collection_request
from icaldav.xml.proppatch import parse_mkcalendar_request
from icaldav.xml.report import (
    parse_calendar_multiget,
    parse_calendar_query,
    parse_free_busy_query,
    parse_leaf_calendar_multiget,
    parse_sync_collection,
)

_EXT_NS = "urn:example:ext"
_EXT_TAGS = ("hint", "prop", "set", "remove", "href", "exclusive", "write", "match")
_XML_S_CHUNKS = ("", " ", "\t", "\r\n", "\n  ")
_NON_XML_WS = ("\u00a0", "\u2003", "\u3000", "\ufeff")


@dataclass(frozen=True)
class ParserCase:
    """Declarative request XML parser spec for the cross-parser compliance matrix."""

    name: str
    parser: Callable[[bytes], Any]
    valid_xml: bytes
    element_only_paths: tuple[str, ...]
    extensible_paths: tuple[str, ...]
    reserved_ns: str = DAV


_D = f"{{{DAV}}}"
_C = f"{{{CALDAV}}}"

_PARSER_CASES: tuple[ParserCase, ...] = (
    ParserCase(
        name="propfind-allprop",
        parser=parse_propfind_request,
        valid_xml=b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>',
        element_only_paths=(".", f"{_D}allprop"),
        extensible_paths=(".", f"{_D}allprop"),
    ),
    ParserCase(
        name="propfind-propname",
        parser=parse_propfind_request,
        valid_xml=b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>',
        element_only_paths=(".", f"{_D}propname"),
        extensible_paths=(".", f"{_D}propname"),
    ),
    ParserCase(
        name="propfind-prop",
        parser=parse_propfind_request,
        valid_xml=b'<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>',
        element_only_paths=(".", f"{_D}prop"),
        extensible_paths=(".",),
    ),
    ParserCase(
        name="proppatch",
        parser=parse_proppatch_request,
        valid_xml=(
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:p">'
            b"<D:set><D:prop><X:a>v</X:a></D:prop></D:set>"
            b"<D:remove><D:prop><X:b/></D:prop></D:remove>"
            b"</D:propertyupdate>"
        ),
        element_only_paths=(
            ".",
            f"{_D}set",
            f"{_D}set/{_D}prop",
            f"{_D}remove",
            f"{_D}remove/{_D}prop",
        ),
        extensible_paths=(".", f"{_D}set", f"{_D}remove"),
    ),
    ParserCase(
        name="mkcalendar",
        parser=parse_mkcalendar_request,
        valid_xml=(
            b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
            b"<D:set><D:prop><D:displayname>Work</D:displayname></D:prop></D:set>"
            b"</C:mkcalendar>"
        ),
        element_only_paths=(".", f"{_D}set", f"{_D}set/{_D}prop"),
        extensible_paths=(".",),
        reserved_ns=CALDAV,
    ),
    ParserCase(
        name="lockinfo",
        parser=parse_lock_request,
        valid_xml=(
            b'<D:lockinfo xmlns:D="DAV:">'
            b"<D:lockscope><D:exclusive/></D:lockscope>"
            b"<D:locktype><D:write/></D:locktype>"
            b"</D:lockinfo>"
        ),
        element_only_paths=(
            ".",
            f"{_D}lockscope",
            f"{_D}lockscope/{_D}exclusive",
            f"{_D}locktype",
            f"{_D}locktype/{_D}write",
        ),
        extensible_paths=(
            ".",
            f"{_D}lockscope",
            f"{_D}lockscope/{_D}exclusive",
            f"{_D}locktype",
            f"{_D}locktype/{_D}write",
        ),
    ),
    ParserCase(
        name="acl",
        parser=parse_acl_request,
        valid_xml=(
            b'<D:acl xmlns:D="DAV:"><D:ace>'
            b"<D:principal><D:all/></D:principal>"
            b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
            b"</D:ace></D:acl>"
        ),
        element_only_paths=(
            ".",
            f"{_D}ace",
            f"{_D}ace/{_D}principal",
            f"{_D}ace/{_D}principal/{_D}all",
            f"{_D}ace/{_D}grant",
            f"{_D}ace/{_D}grant/{_D}privilege",
            f"{_D}ace/{_D}grant/{_D}privilege/{_D}read",
        ),
        extensible_paths=(
            ".",
            f"{_D}ace",
            f"{_D}ace/{_D}principal",
            f"{_D}ace/{_D}principal/{_D}all",
            f"{_D}ace/{_D}grant",
            f"{_D}ace/{_D}grant/{_D}privilege/{_D}read",
        ),
    ),
    ParserCase(
        name="acl-principal-prop-set",
        parser=parse_acl_principal_prop_set,
        valid_xml=(
            b'<D:acl-principal-prop-set xmlns:D="DAV:">'
            b"<D:prop><D:displayname/></D:prop>"
            b"</D:acl-principal-prop-set>"
        ),
        element_only_paths=(".", f"{_D}prop"),
        extensible_paths=(".",),
    ),
    ParserCase(
        name="principal-match",
        parser=parse_principal_match,
        valid_xml=(
            b'<D:principal-match xmlns:D="DAV:">'
            b"<D:self/><D:prop><D:displayname/></D:prop>"
            b"</D:principal-match>"
        ),
        element_only_paths=(".", f"{_D}self", f"{_D}prop"),
        extensible_paths=(".", f"{_D}self"),
    ),
    ParserCase(
        name="principal-match-property",
        parser=parse_principal_match,
        valid_xml=(
            b'<D:principal-match xmlns:D="DAV:">'
            b"<D:principal-property><D:owner/></D:principal-property>"
            b"<D:prop><D:displayname/></D:prop>"
            b"</D:principal-match>"
        ),
        element_only_paths=(
            ".",
            f"{_D}principal-property",
            f"{_D}principal-property/{_D}owner",
            f"{_D}prop",
        ),
        extensible_paths=(".", f"{_D}principal-property/{_D}owner"),
    ),
    ParserCase(
        name="principal-property-search",
        parser=parse_principal_property_search,
        valid_xml=(
            b'<D:principal-property-search xmlns:D="DAV:">'
            b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>a</D:match></D:property-search>"
            b"<D:prop><D:displayname/></D:prop>"
            b"<D:apply-to-principal-collection-set/>"
            b"</D:principal-property-search>"
        ),
        element_only_paths=(
            ".",
            f"{_D}property-search",
            f"{_D}property-search/{_D}prop",
            f"{_D}prop",
            f"{_D}apply-to-principal-collection-set",
        ),
        extensible_paths=(
            ".",
            f"{_D}property-search",
            f"{_D}apply-to-principal-collection-set",
        ),
    ),
    ParserCase(
        name="principal-search-property-set",
        parser=parse_principal_search_property_set,
        valid_xml=b'<D:principal-search-property-set xmlns:D="DAV:"/>',
        element_only_paths=(".",),
        extensible_paths=(".",),
    ),
    ParserCase(
        name="webdav-sync-collection",
        parser=parse_sync_collection_request,
        valid_xml=(
            b'<D:sync-collection xmlns:D="DAV:">'
            b"<D:sync-token>data:,1</D:sync-token>"
            b"<D:sync-level>1</D:sync-level>"
            b"<D:limit><D:nresults>10</D:nresults></D:limit>"
            b"<D:prop><D:getetag/></D:prop>"
            b"</D:sync-collection>"
        ),
        element_only_paths=(".", f"{_D}limit", f"{_D}prop"),
        extensible_paths=(".", f"{_D}limit"),
    ),
    ParserCase(
        name="caldav-sync-collection",
        parser=parse_sync_collection,
        valid_xml=(
            b'<D:sync-collection xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:sync-token>data:,1</D:sync-token>"
            b"<D:sync-level>1</D:sync-level>"
            b"<D:limit><D:nresults>10</D:nresults></D:limit>"
            b"<D:prop><D:getetag/><C:calendar-data/></D:prop>"
            b"</D:sync-collection>"
        ),
        element_only_paths=(".", f"{_D}limit", f"{_D}prop"),
        extensible_paths=(".", f"{_D}limit"),
    ),
    ParserCase(
        name="calendar-query",
        parser=parse_calendar_query,
        valid_xml=(
            b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
            b'<D:prop><D:getetag/><C:calendar-data><C:comp name="VCALENDAR">'
            b"<C:allprop/><C:allcomp/></C:comp></C:calendar-data></D:prop>"
            b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
            b'<C:time-range start="20260101T000000Z" end="20270101T000000Z"/>'
            b'<C:prop-filter name="SUMMARY"><C:text-match>hi</C:text-match>'
            b'<C:param-filter name="LANGUAGE"><C:is-not-defined/></C:param-filter>'
            b"</C:prop-filter></C:comp-filter></C:comp-filter></C:filter>"
            b"</C:calendar-query>"
        ),
        element_only_paths=(
            ".",
            f"{_D}prop",
            f"{_D}prop/{_C}calendar-data",
            f"{_D}prop/{_C}calendar-data/{_C}comp",
            f"{_D}prop/{_C}calendar-data/{_C}comp/{_C}allprop",
            f"{_D}prop/{_C}calendar-data/{_C}comp/{_C}allcomp",
            f"{_C}filter",
            f"{_C}filter/{_C}comp-filter",
            f"{_C}filter/{_C}comp-filter/{_C}comp-filter",
            f"{_C}filter/{_C}comp-filter/{_C}comp-filter/{_C}time-range",
            f"{_C}filter/{_C}comp-filter/{_C}comp-filter/{_C}prop-filter",
            f"{_C}filter/{_C}comp-filter/{_C}comp-filter/{_C}prop-filter/{_C}param-filter",
            f"{_C}filter/{_C}comp-filter/{_C}comp-filter/{_C}prop-filter/{_C}param-filter/{_C}is-not-defined",
        ),
        extensible_paths=(
            ".",
            f"{_D}prop/{_C}calendar-data",
            f"{_D}prop/{_C}calendar-data/{_C}comp",
            f"{_D}prop/{_C}calendar-data/{_C}comp/{_C}allprop",
            f"{_D}prop/{_C}calendar-data/{_C}comp/{_C}allcomp",
            f"{_C}filter",
            f"{_C}filter/{_C}comp-filter",
            f"{_C}filter/{_C}comp-filter/{_C}comp-filter",
            f"{_C}filter/{_C}comp-filter/{_C}comp-filter/{_C}time-range",
            f"{_C}filter/{_C}comp-filter/{_C}comp-filter/{_C}prop-filter",
            f"{_C}filter/{_C}comp-filter/{_C}comp-filter/{_C}prop-filter/{_C}param-filter",
            f"{_C}filter/{_C}comp-filter/{_C}comp-filter/{_C}prop-filter/{_C}param-filter/{_C}is-not-defined",
        ),
    ),
    ParserCase(
        name="calendar-multiget",
        parser=parse_calendar_multiget,
        valid_xml=(
            b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
            b"<D:prop><D:getetag/></D:prop><D:href>/work/a.ics</D:href>"
            b"</C:calendar-multiget>"
        ),
        element_only_paths=(".", f"{_D}prop"),
        extensible_paths=(".",),
    ),
    ParserCase(
        name="leaf-calendar-multiget",
        parser=parse_leaf_calendar_multiget,
        valid_xml=(
            b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
            b"<D:prop><D:getetag/></D:prop><D:href>/work/a.ics</D:href>"
            b"</C:calendar-multiget>"
        ),
        element_only_paths=(".", f"{_D}prop"),
        extensible_paths=(".",),
    ),
    ParserCase(
        name="free-busy-query",
        parser=parse_free_busy_query,
        valid_xml=(
            b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<C:time-range start="20260101T000000Z" end="20270101T000000Z"/>'
            b"</C:free-busy-query>"
        ),
        element_only_paths=(".", f"{_C}time-range"),
        extensible_paths=(".", f"{_C}time-range"),
        reserved_ns=CALDAV,
    ),
    ParserCase(
        name="expand-property",
        parser=parse_expand_property,
        valid_xml=(
            b'<D:expand-property xmlns:D="DAV:">'
            b'<D:property name="owner"><D:property name="displayname"/></D:property>'
            b"</D:expand-property>"
        ),
        element_only_paths=(".", f"{_D}property", f"{_D}property/{_D}property"),
        extensible_paths=(".", f"{_D}property", f"{_D}property/{_D}property"),
    ),
)

_CASE_IDS = [c.name for c in _PARSER_CASES]


def _mutate_xml(
    xml_bytes: bytes,
    path: str,
    mutate: Callable[[ET.Element], object],
) -> bytes:
    """Parse `xml_bytes`, mutate the element at `path`, and re-serialize."""
    root = ET.fromstring(xml_bytes)
    target = root if path == "." else root.find(path)
    assert target is not None, f"Missing target path {path!r} in {xml_bytes!r}"
    mutate(target)
    return ET.tostring(root, encoding="utf-8")


def _inject_foreign_ext(elem: ET.Element, tag: str, attr_val: str, ws: str) -> None:
    """Insert a foreign-namespace element subtree and attribute while keeping XML 1.0 `S`."""
    elem.set(f"{{{_EXT_NS}}}attr", attr_val)
    ext = ET.Element(f"{{{_EXT_NS}}}{tag}")
    ext.text = "ignored"
    decoy = ET.SubElement(ext, f"{{{DAV}}}bogus-decoy")
    decoy.text = "decoy"
    ext.tail = ws
    elem.insert(0, ext)
