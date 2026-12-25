"""WebDAV PROPFIND data models, request building/parsing, and response building/parsing.

RFC Reference:
    - RFC 4918 Section 9.1: PROPFIND Method.
    - RFC 4918 Section 13: DAV:multistatus Response Schema.
    - RFC 4918 Section 14: WebDAV XML Element Definitions.
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from icaldav.engine.models import (
    ExpandedPropertyValue,
    PropfindMode,
    PropfindRequest,
    SpecialPropertyValue,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.store.types import PropertyTag, ResourcePath
from icaldav.xml.acl import build_dav_acl_property
from icaldav.xml.codec import (
    append_prop_elements,
    append_propstat,
    assert_element_only,
    assert_empty_element,
    decode_infoset,
    format_etag,
    format_http_status,
    is_infoset_value,
    parse_clark_tag,
    parse_http_status,
    parse_xml,
    qname_tag,
    serialize_xml,
    strip_infoset_prefix,
    unquote_etag,
)
from icaldav.xml.lock import build_dav_lock_property
from icaldav.xml.multistatus import RawPropstat, parse_multistatus
from icaldav.xml.namespaces import (
    CALDAV,
    CALSERVER,
    DAV,
    DAV_HREF,
    DAV_MULTISTATUS,
    DAV_PROP,
    DAV_PROPSTAT,
    DAV_RESPONSE,
    DAV_STATUS,
    CalDavProp,
    CalServerProp,
    DavProp,
    DavTag,
    qname,
)
from icaldav.xml.proppatch import build_supported_calendar_component_set_element

_LOGGER = logging.getLogger(__name__)
_DAV_PREFIX = f"{{{DAV}}}"
_DAV_PROPFIND = qname(DAV, DavTag.PROPFIND)
_DAV_ALLPROP = qname(DAV, DavTag.ALLPROP)
_DAV_INCLUDE = qname(DAV, DavTag.INCLUDE)
_DAV_PROPNAME = qname(DAV, DavTag.PROPNAME)
_DAV_RESOURCETYPE = qname(DAV, DavProp.RESOURCETYPE)
_DAV_RESOURCETYPE_TAG = PropertyTag(DAV, DavProp.RESOURCETYPE)
_DAV_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_DAV_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)
_DAV_COLLECTION_TAG = PropertyTag(DAV, "collection")
_CALDAV_CALENDAR_TAG = PropertyTag(CALDAV, "calendar")
_DAV_CURRENT_USER_PRINCIPAL_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)
_CALDAV_HOME_SET_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET)
_CALDAV_DESCRIPTION_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
_CALDAV_SUPPORTED_COLLATION = qname(CALDAV, "supported-collation")
_SINGLE_HREF_PROPS = frozenset(
    {
        qname(DAV, DavProp.CURRENT_USER_PRINCIPAL),
        qname(DAV, DavProp.PRINCIPAL_URL),
        qname(DAV, DavProp.OWNER),
        qname(DAV, DavProp.GROUP),
    }
)
_HREF_SET_PROPS = frozenset(
    {
        qname(DAV, DavProp.INHERITED_ACL_SET),
        qname(DAV, DavProp.PRINCIPAL_COLLECTION_SET),
        qname(DAV, DavProp.ALTERNATE_URI_SET),
        qname(DAV, DavProp.GROUP_MEMBER_SET),
        qname(DAV, DavProp.GROUP_MEMBERSHIP),
        qname(CALDAV, CalDavProp.CALENDAR_HOME_SET),
        qname(CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET),
    }
)


@dataclass
class Propstat:
    """Represents a <DAV:propstat> element inside a WebDAV Multi-Status response item.

    RFC Reference:
        - RFC 4918 Section 14.22: DAV:propstat Element.
    """

    status_code: int
    properties: dict[PropertyTag, Any] = field(default_factory=dict)


@dataclass
class PropfindItem:
    """Represents a single <DAV:response> element inside a Multi-Status XML response.

    RFC Reference:
        - RFC 4918 Section 14.24: DAV:response Element.
    """

    href: str
    propstats: list[Propstat] = field(default_factory=list)

    @property
    def is_collection(self) -> bool:
        """Return True if any 200 propstat identifies this resource as a collection."""
        return any(
            ps.status_code == 200
            and _DAV_COLLECTION_TAG in ps.properties.get(_DAV_RESOURCETYPE_TAG, ())
            for ps in self.propstats
        )

    @property
    def is_calendar(self) -> bool:
        """Return True if any 200 propstat identifies this resource as a CalDAV calendar."""
        return any(
            ps.status_code == 200
            and _CALDAV_CALENDAR_TAG in ps.properties.get(_DAV_RESOURCETYPE_TAG, ())
            for ps in self.propstats
        )

    @property
    def displayname(self) -> str | None:
        """Return the DAV:displayname property value if present in a 200 OK status."""
        for ps in self.propstats:
            if ps.status_code == 200 and _DAV_DISPLAYNAME_TAG in ps.properties:
                return ps.properties[_DAV_DISPLAYNAME_TAG]
        return None

    @property
    def etag(self) -> str | None:
        """Return the DAV:getetag property value if present in a 200 OK status."""
        for ps in self.propstats:
            if ps.status_code == 200 and _DAV_GETETAG_TAG in ps.properties:
                return ps.properties[_DAV_GETETAG_TAG]
        return None

    @property
    def normalized_etag(self) -> str | None:
        """Return the DAV:getetag property value stripped of surrounding quotes (preserving weak ETags)."""
        raw = self.etag
        return unquote_etag(raw) if raw is not None else None

    @property
    def resource_path(self) -> ResourcePath:
        """Return the strongly-typed ResourcePath object for this item."""
        return ResourcePath.parse(self.href)

    @property
    def normalized_href(self) -> str:
        """Return the canonical normalized URI href string for this item."""
        return self.resource_path.canonical


def build_propfind_xml(props: Sequence[PropertyTag] | None = None) -> bytes:
    """Build a <d:propfind> XML request body bytes (RFC 4918 §9.1, §14.20)."""
    root = ET.Element(_DAV_PROPFIND)
    if not props:
        ET.SubElement(root, _DAV_ALLPROP)
    else:
        append_prop_elements(root, props)
    return serialize_xml(root)


def _parse_prop_tag_list(elem: ET.Element, label: str) -> tuple[PropertyTag, ...]:
    """Parse empty namespace-qualified property names from `<DAV:prop>` or `<DAV:include>`."""
    assert_element_only(elem, label)
    tags: list[PropertyTag] = []
    for child in elem:
        assert_empty_element(child, child.tag)
        tags.append(parse_clark_tag(child.tag))
    # RFC 4918 §9.1: a property may appear only once in a PROPFIND response.
    return tuple(dict.fromkeys(tags))


def _parse_single_propfind_child(child: ET.Element) -> PropfindRequest:
    """Parse a single recognized `<DAV:propfind>` child element."""
    if child.tag == _DAV_PROPNAME:
        assert_empty_element(child, "DAV:propname")
        return PropfindRequest(mode=PropfindMode.PROPNAME)
    if child.tag == _DAV_ALLPROP:
        assert_empty_element(child, "DAV:allprop")
        return PropfindRequest(mode=PropfindMode.ALLPROP)
    if child.tag == DAV_PROP:
        return PropfindRequest(
            mode=PropfindMode.PROP,
            props=_parse_prop_tag_list(child, "DAV:prop"),
        )
    raise ValueError(f"Unexpected element in DAV:propfind: {child.tag!r}")


def parse_propfind_request(xml_bytes: bytes) -> PropfindRequest:
    """Parse and validate a `<DAV:propfind>` XML request body (RFC 4918 §9.1, §14.20).

    Empty or whitespace-only request bodies are treated as `DAV:allprop` requests.
    Unrecognized non-`DAV:` extension children are ignored per RFC 4918 §17 and
    Appendix A.4; if none of the recognized `DAV:` forms remain, raises `ValueError`.

    Raises:
        ValueError: If the body is malformed XML, violates the `propfind` grammar,
            contains unqualified property tags, contains forbidden DTD/entity
            declarations, or exceeds XML depth limits.
    """
    root = parse_xml(xml_bytes, expected_root=_DAV_PROPFIND, allow_empty=True)
    if root is None:
        return PropfindRequest(mode=PropfindMode.ALLPROP)
    assert_element_only(root, "DAV:propfind")

    dav_children = [child for child in root if child.tag.startswith(_DAV_PREFIX)]
    if len(dav_children) == 1:
        return _parse_single_propfind_child(dav_children[0])
    # RFC 4918 §17: element ordering is irrelevant unless otherwise stated.
    if len(dav_children) == 2 and {c.tag for c in dav_children} == {
        _DAV_ALLPROP,
        _DAV_INCLUDE,
    }:
        by_tag = {c.tag: c for c in dav_children}
        assert_empty_element(by_tag[_DAV_ALLPROP], "DAV:allprop")
        return PropfindRequest(
            mode=PropfindMode.ALLPROP,
            props=_parse_prop_tag_list(by_tag[_DAV_INCLUDE], "DAV:include"),
        )
    raise ValueError(
        "DAV:propfind must contain propname, allprop (with optional include), or prop"
    )


def _extract_hrefs(prop: ET.Element) -> list[str]:
    """Extract non-empty direct `<DAV:href>` child URI values from a property element."""
    return [
        text
        for child in prop
        if child.tag == DAV_HREF
        and len(child) == 0
        and child.text
        and (text := child.text.strip())
    ]


def _parse_prop_value(prop: ET.Element) -> str | list[str]:
    """Parse a non-resourcetype property element, preserving nested `<DAV:href>` values."""
    if prop.tag in _SINGLE_HREF_PROPS:
        hrefs = _extract_hrefs(prop)
        return hrefs[0] if hrefs else ""
    if prop.tag in _HREF_SET_PROPS:
        return _extract_hrefs(prop)
    return prop.text.strip() if prop.text else ""


def _parse_resourcetype_children(prop: ET.Element) -> list[PropertyTag]:
    """Parse namespace-qualified child elements inside `<DAV:resourcetype>`."""
    tags: list[PropertyTag] = []
    for rt_child in prop:
        try:
            tags.append(parse_clark_tag(rt_child.tag))
        except ValueError:
            continue
    return tags


def _parse_prop_children(prop_elem: ET.Element) -> dict[PropertyTag, Any]:
    """Parse namespace-qualified property children inside a `<DAV:prop>` element."""
    parsed_props: dict[PropertyTag, Any] = {}
    for prop in prop_elem:
        try:
            tag = parse_clark_tag(prop.tag)
        except ValueError:
            continue
        if prop.tag == _DAV_RESOURCETYPE:
            parsed_props[tag] = _parse_resourcetype_children(prop)
        else:
            parsed_props[tag] = _parse_prop_value(prop)
    return parsed_props


def _adapt_propstat(raw: RawPropstat) -> Propstat:
    """Convert a `RawPropstat` into a PROPFIND `Propstat` dataclass."""
    parsed_props: dict[PropertyTag, Any] = {}
    for prop_elem in raw.props:
        parsed_props.update(_parse_prop_children(prop_elem))
    return Propstat(
        status_code=raw.status_code(default=0),
        properties=parsed_props,
    )


def parse_multistatus_xml(xml_bytes: bytes) -> list[PropfindItem]:
    """Parse a WebDAV <DAV:multistatus> XML response body into PropfindItem dataclasses."""
    multistatus = parse_multistatus(xml_bytes)
    return [
        PropfindItem(
            href=resp.href,
            propstats=[_adapt_propstat(ps) for ps in resp.propstats],
        )
        for resp in multistatus.responses
        if resp.href
    ]


def _build_resourcetype_element(val: Sequence[str]) -> ET.Element:
    """Serialize `<DAV:resourcetype>` from resource type tokens."""
    rt = ET.Element(qname(DAV, DavProp.RESOURCETYPE))
    if "collection" in val:
        ET.SubElement(rt, qname(DAV, "collection"))
    if "principal" in val:
        ET.SubElement(rt, qname(DAV, "principal"))
    if "calendar" in val:
        ET.SubElement(rt, qname(CALDAV, "calendar"))
    return rt


def _build_supported_report_set_element(val: Sequence[PropertyTag]) -> ET.Element:
    """Serialize `<DAV:supported-report-set>` from report PropertyTags."""
    srs = ET.Element(qname(DAV, DavProp.SUPPORTED_REPORT_SET))
    for r_tag in val:
        sr = ET.SubElement(srs, qname(DAV, "supported-report"))
        rep = ET.SubElement(sr, qname(DAV, "report"))
        ET.SubElement(rep, qname_tag(r_tag))
    return srs


def _build_principal_ref_element(
    name: str, val: str | Literal[SpecialPropertyValue.UNAUTHENTICATED]
) -> ET.Element:
    """Build `<DAV:current-user-principal>` (RFC 5397 §3) or `<DAV:principal-URL>`."""
    elem = ET.Element(qname(DAV, name))
    if val is SpecialPropertyValue.UNAUTHENTICATED:
        if name != DavProp.CURRENT_USER_PRINCIPAL:
            raise ValueError(f"{name} cannot use SpecialPropertyValue.UNAUTHENTICATED")
        ET.SubElement(elem, qname(DAV, "unauthenticated"))
        return elem
    if not isinstance(val, str) or not val:
        raise ValueError(f"{name} requires a non-empty href string, got {val!r}")
    ET.SubElement(elem, DAV_HREF).text = val
    return elem


def _build_dav_property(name: str, val: Any) -> ET.Element | None:
    if (acl_elem := build_dav_acl_property(name, val)) is not None:
        return acl_elem

    if (lock_elem := build_dav_lock_property(name, val)) is not None:
        return lock_elem

    if name == DavProp.RESOURCETYPE:
        return _build_resourcetype_element(val)

    if name == DavProp.GETETAG:
        etag_elem = ET.Element(qname(DAV, DavProp.GETETAG))
        etag_elem.text = format_etag(val)
        return etag_elem

    if name in (DavProp.CURRENT_USER_PRINCIPAL, DavProp.PRINCIPAL_URL):
        return _build_principal_ref_element(name, val)

    if name == DavProp.SUPPORTED_REPORT_SET:
        return _build_supported_report_set_element(val)

    if name in (DavProp.SYNC_TOKEN, DavProp.DISPLAYNAME, DavProp.GETLASTMODIFIED):
        elem = ET.Element(qname(DAV, name))
        elem.text = val
        return elem
    return None


def _build_caldav_property(name: str, val: Any) -> ET.Element | None:
    if name in (CalDavProp.CALENDAR_HOME_SET, CalDavProp.CALENDAR_USER_ADDRESS_SET):
        elem = ET.Element(qname(CALDAV, name))
        ET.SubElement(elem, DAV_HREF).text = val
        return elem

    if name == CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET:
        return build_supported_calendar_component_set_element(val)

    if name == CalDavProp.SUPPORTED_CALENDAR_DATA:
        scd = ET.Element(qname(CALDAV, CalDavProp.SUPPORTED_CALENDAR_DATA))
        for content_type, version in val:
            ET.SubElement(
                scd,
                qname(CALDAV, CalDavProp.CALENDAR_DATA),
                attrib={"content-type": content_type, "version": version},
            )
        return scd

    if name == CalDavProp.MAX_RESOURCE_SIZE:
        mrs = ET.Element(qname(CALDAV, CalDavProp.MAX_RESOURCE_SIZE))
        mrs.text = str(val)
        return mrs

    if name == CalDavProp.SUPPORTED_COLLATION_SET:
        scs = ET.Element(qname(CALDAV, CalDavProp.SUPPORTED_COLLATION_SET))
        for collation in val:
            ET.SubElement(scs, _CALDAV_SUPPORTED_COLLATION).text = collation
        return scs
    return None


def _dedup_non_empty(hrefs: Sequence[str | None]) -> list[str]:
    """Return unique stripped non-empty href strings preserving order."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in hrefs:
        if raw and (cleaned := raw.strip()) and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def _collect_descendant_hrefs(
    parent: ET.Element, out: list[str], seen: set[str]
) -> None:
    """Collect unique stripped text of leaf `<DAV:href>` descendants outside `<DAV:response>`."""
    for child in parent:
        if child.tag == DAV_RESPONSE:
            continue
        if child.tag == DAV_HREF and len(child) == 0:
            href = (child.text or "").strip()
            if href and href not in seen:
                seen.add(href)
                out.append(href)
        else:
            _collect_descendant_hrefs(child, out, seen)


def _extract_href_set_values(q: str, val: Any) -> list[str]:
    """Extract hrefs from an href-set property without iterating plain `str`/`bytes`."""
    if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
        return _dedup_non_empty(val)
    if isinstance(val, str) and q in (
        qname(CALDAV, CalDavProp.CALENDAR_HOME_SET),
        qname(CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET),
    ):
        return _dedup_non_empty([val])
    return []


def extract_property_hrefs(tag: PropertyTag, val: Any) -> list[str]:
    """Extract unique non-empty leaf `<DAV:href>` URIs from a resolved property value.

    Skips nested `<DAV:response>` subtrees so embedded multi-status payloads are not
    rewritten into invalid nested responses (RFC 4918 §14.24).
    """
    if is_infoset_value(val):
        try:
            elem = decode_infoset(val)
        except ValueError:
            return []
        hrefs: list[str] = []
        _collect_descendant_hrefs(elem, hrefs, set())
        return hrefs
    q = qname_tag(tag)
    if q == qname(DAV, DavProp.ACL):
        raw_aces: list[str | None] = []
        for ace in val:
            raw_aces.append(ace.principal_href)
            raw_aces.append(ace.inherited_href)
        return _dedup_non_empty(raw_aces)
    if q in _SINGLE_HREF_PROPS:
        return _dedup_non_empty([val]) if isinstance(val, str) else []
    if q in _HREF_SET_PROPS:
        return _extract_href_set_values(q, val)
    return []


def _replace_hrefs_with_responses(
    parent: ET.Element,
    expanded_hrefs: Mapping[str, WebDavResourceStatus],
) -> None:
    """Replace leaf `<DAV:href>` descendants outside `<DAV:response>` in place."""
    for idx, child in enumerate(parent):
        if child.tag == DAV_RESPONSE:
            continue
        if child.tag == DAV_HREF and len(child) == 0:
            href = (child.text or "").strip()
            sub_status = expanded_hrefs.get(href)
            if sub_status is not None:
                resp_elem = _build_response_element(sub_status)
                resp_elem.tail = child.tail
                parent[idx] = resp_elem
                continue
        _replace_hrefs_with_responses(child, expanded_hrefs)


def _build_base_property_element(tag: PropertyTag, val: Any) -> ET.Element:
    """Construct an XML element for a non-expanded PropertyTag value."""
    if is_infoset_value(val):
        try:
            return decode_infoset(val)
        except ValueError:
            _LOGGER.warning("Malformed XML Infoset payload for %s", tag)
            val = strip_infoset_prefix(val)

    if tag.namespace == DAV:
        if (elem := _build_dav_property(tag.name, val)) is not None:
            return elem
    elif tag.namespace == CALDAV:
        if (elem := _build_caldav_property(tag.name, val)) is not None:
            return elem
    elif tag.namespace == CALSERVER and tag.name == CalServerProp.GETCTAG:
        ctag_elem = ET.Element(qname(CALSERVER, CalServerProp.GETCTAG))
        ctag_elem.text = val
        return ctag_elem

    elem = ET.Element(qname_tag(tag))
    elem.text = str(val)
    return elem


def _build_resolved_property_element(tag: PropertyTag, val: Any) -> ET.Element:
    """Construct an XML element for a given PropertyTag and its resolved value."""
    if isinstance(val, ExpandedPropertyValue):
        elem = _build_base_property_element(tag, val.raw_value)
        _replace_hrefs_with_responses(elem, val.expanded_hrefs)
        return elem
    return _build_base_property_element(tag, val)


def _build_response_element(response_ir: WebDavResourceStatus) -> ET.Element:
    """Serialize a WebDavResourceStatus into a `<DAV:response>` element."""
    resp = ET.Element(DAV_RESPONSE)
    ET.SubElement(resp, DAV_HREF).text = response_ir.href
    if response_ir.status_code is not None:
        ET.SubElement(resp, DAV_STATUS).text = format_http_status(
            response_ir.status_code
        )
        return resp

    for block in response_ir.propstats:
        elements = [
            (
                _build_resolved_property_element(tag, val)
                if block.status_code == 200
                and val is not SpecialPropertyValue.NAME_ONLY
                else ET.Element(qname_tag(tag))
            )
            for tag, val in block.properties.items()
        ]
        append_propstat(resp, elements, block.status_code)
    return resp


def build_propfind_response_xml(multistatus: WebDavMultiStatus) -> bytes:
    """Build a WebDAV <DAV:multistatus> XML response body from a WebDavMultiStatus IR object."""
    root = ET.Element(DAV_MULTISTATUS)
    for response_ir in multistatus.responses:
        root.append(_build_response_element(response_ir))
    return serialize_xml(root)


_DAV_COLLECTION = qname(DAV, "collection")
_CALDAV_CALENDAR = qname(CALDAV, "calendar")
_DAV_CURRENT_USER_PRINCIPAL = qname(DAV, DavProp.CURRENT_USER_PRINCIPAL)
_DAV_UNAUTHENTICATED = qname(DAV, "unauthenticated")
_DAV_DISPLAYNAME = qname(DAV, DavProp.DISPLAYNAME)
_CALDAV_HOME_SET = qname(CALDAV, CalDavProp.CALENDAR_HOME_SET)
_CALDAV_DESCRIPTION = qname(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)


def _parse_strict_current_user_principal(prop: ET.Element) -> str:
    """Parse `<DAV:current-user-principal>` per RFC 5397 §3 (`unauthenticated | href`)."""
    if len(prop) != 1:
        raise ValueError(
            "DAV:current-user-principal must contain exactly one child element"
        )
    child = prop[0]
    if child.tag == _DAV_UNAUTHENTICATED and len(child) == 0:
        return ""
    if child.tag == DAV_HREF and len(child) == 0 and child.text:
        href = child.text.strip()
        if href:
            return href
    raise ValueError(f"Invalid DAV:current-user-principal child element: {child.tag!r}")


def _parse_strict_discovery_prop(prop: ET.Element) -> tuple[PropertyTag, Any] | None:
    """Parse one Clark-verified discovery property, or return None for ignored tags."""
    if prop.tag == _DAV_RESOURCETYPE:
        rt_tags: list[PropertyTag] = []
        if any(c.tag == _DAV_COLLECTION for c in prop):
            rt_tags.append(_DAV_COLLECTION_TAG)
        if any(c.tag == _CALDAV_CALENDAR for c in prop):
            rt_tags.append(_CALDAV_CALENDAR_TAG)
        return (_DAV_RESOURCETYPE_TAG, rt_tags)
    if prop.tag == _DAV_CURRENT_USER_PRINCIPAL:
        return (
            _DAV_CURRENT_USER_PRINCIPAL_TAG,
            _parse_strict_current_user_principal(prop),
        )
    if prop.tag == _CALDAV_HOME_SET:
        return (_CALDAV_HOME_SET_TAG, _extract_hrefs(prop))
    if prop.tag == _DAV_DISPLAYNAME:
        return (
            _DAV_DISPLAYNAME_TAG,
            prop.text.strip() if len(prop) == 0 and prop.text else "",
        )
    if prop.tag == _CALDAV_DESCRIPTION:
        return (
            _CALDAV_DESCRIPTION_TAG,
            prop.text.strip() if len(prop) == 0 and prop.text else "",
        )
    return None


def _parse_strict_discovery_props(propstat_elem: ET.Element) -> dict[PropertyTag, Any]:
    """Extract Clark-verified discovery properties from `<DAV:prop>` children."""
    parsed_props: dict[PropertyTag, Any] = {}
    seen_tags: set[str] = set()
    for ps_child in propstat_elem:
        if ps_child.tag != DAV_PROP:
            continue
        for prop in ps_child:
            entry = _parse_strict_discovery_prop(prop)
            if entry is None:
                continue
            if prop.tag in seen_tags:
                raise ValueError(f"Duplicate property {prop.tag} in DAV:prop")
            seen_tags.add(prop.tag)
            key, val = entry
            parsed_props[key] = val
    return parsed_props


def _parse_strict_discovery_propstat(propstat_elem: ET.Element) -> Propstat:
    """Parse a `<DAV:propstat>` strictly, requiring exactly one valid `<DAV:status>`."""
    status_elems = [c for c in propstat_elem if c.tag == DAV_STATUS]
    status_code = (
        parse_http_status(status_elems[0].text, default=0)
        if len(status_elems) == 1
        else 0
    )
    if status_code != 200:
        return Propstat(status_code=status_code, properties={})
    return Propstat(
        status_code=status_code,
        properties=_parse_strict_discovery_props(propstat_elem),
    )


def parse_discovery_multistatus_xml(xml_bytes: bytes) -> list[PropfindItem]:
    """Strictly parse a `<DAV:multistatus>` response using Clark-notation matching.

    Unlike `parse_multistatus_xml`, this rejects empty, malformed, or wrong-root XML,
    ignores non-standard-namespace elements, requires exactly one valid `<DAV:status>`
    per `<DAV:propstat>` (defaulting to 0 rather than 200), and enforces RFC 5397 §3
    cardinality on `<DAV:current-user-principal>`.

    Raises:
        ValueError: If XML is empty, unsafe, malformed, has a non-`DAV:multistatus` root,
            contains duplicate discovery properties in a `<DAV:prop>`, or has an invalid
            `<DAV:current-user-principal>` value.
    """
    root = parse_xml(xml_bytes, expected_root=DAV_MULTISTATUS)
    items: list[PropfindItem] = []
    for resp_elem in root:
        if resp_elem.tag != DAV_RESPONSE:
            continue
        href = ""
        propstats: list[Propstat] = []
        for child in resp_elem:
            if child.tag == DAV_HREF and len(child) == 0 and child.text:
                href = child.text.strip()
            elif child.tag == DAV_PROPSTAT:
                propstats.append(_parse_strict_discovery_propstat(child))
        if href:
            items.append(PropfindItem(href=href, propstats=propstats))
    return items
