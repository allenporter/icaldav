"""WebDAV PROPFIND data models, request building/parsing, and response building/parsing.

RFC Reference:
    - RFC 4918 Section 9.1: PROPFIND Method.
    - RFC 4918 Section 13: DAV:multistatus Response Schema.
    - RFC 4918 Section 14: WebDAV XML Element Definitions.
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from typing import Any, Literal

from icaldav.webdav.engine.models import (
    ExpandedPropertyValue,
    PropfindMode,
    PropfindRequest,
    SpecialPropertyValue,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.paths import prefix_wire_href
from icaldav.webdav.protocol import encode_wire_href
from icaldav.webdav.store.types import PropertyTag, ResourcePath
from icaldav.webdav.xml.acl import build_dav_acl_property
from icaldav.webdav.xml.codec import (
    append_href,
    append_prop_elements,
    append_propstat,
    assert_element_only,
    assert_empty_reserved_element,
    decode_infoset,
    effective_xml_lang,
    format_etag,
    format_http_status,
    is_infoset_value,
    parse_clark_tag,
    parse_prop_tag_list,
    parse_xml,
    qname_tag,
    serialize_xml,
    strip_infoset_prefix,
    unquote_etag,
)
from icaldav.webdav.xml.lock import (
    ActiveLock,
    LockEntry,
    build_dav_lock_property,
    parse_lockdiscovery_element,
    parse_supportedlock_element,
)
from icaldav.webdav.xml.multistatus import RawPropstat, parse_multistatus
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_ERROR,
    DAV_HREF,
    DAV_MULTISTATUS,
    DAV_PROP,
    DAV_RESPONSE,
    DAV_STATUS,
    DAV_SYNC_TOKEN,
    DavProp,
    DavTag,
    qname,
)

type PropertyBuilder = Callable[[PropertyTag, Any], ET.Element | None]

_LOGGER = logging.getLogger(__name__)
_DAV_PREFIX = f"{{{DAV}}}"
_DAV_PROPFIND = qname(DAV, DavTag.PROPFIND)
_DAV_ALLPROP = qname(DAV, DavTag.ALLPROP)
_DAV_INCLUDE = qname(DAV, DavTag.INCLUDE)
_DAV_PROPNAME = qname(DAV, DavTag.PROPNAME)
_DAV_RESOURCETYPE = qname(DAV, DavProp.RESOURCETYPE)
_DAV_LOCKDISCOVERY = qname(DAV, DavProp.LOCKDISCOVERY)
_DAV_SUPPORTEDLOCK = qname(DAV, DavProp.SUPPORTEDLOCK)
_DAV_RESOURCETYPE_TAG = PropertyTag(DAV, DavProp.RESOURCETYPE)
_DAV_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_DAV_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)
_DAV_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)
_DAV_SUPPORTEDLOCK_TAG = PropertyTag(DAV, DavProp.SUPPORTEDLOCK)
_DAV_COLLECTION_TAG = PropertyTag(DAV, DavTag.COLLECTION)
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

    def _first_ok_prop(self, tag: PropertyTag) -> Any:
        for ps in self.propstats:
            if ps.status_code == 200 and tag in ps.properties:
                return ps.properties[tag]
        return None

    @property
    def displayname(self) -> str | None:
        """Return the DAV:displayname property value if present in a 200 OK status."""
        return self._first_ok_prop(_DAV_DISPLAYNAME_TAG)

    @property
    def etag(self) -> str | None:
        """Return the DAV:getetag property value if present in a 200 OK status."""
        return self._first_ok_prop(_DAV_GETETAG_TAG)

    @property
    def normalized_etag(self) -> str | None:
        """Return the DAV:getetag property value stripped of surrounding quotes (preserving weak ETags)."""
        raw = self.etag
        return unquote_etag(raw) if raw is not None else None

    @property
    def lockdiscovery(self) -> list[ActiveLock] | None:
        """Return parsed DAV:lockdiscovery entries if present in a 200 OK status."""
        return self._first_ok_prop(_DAV_LOCKDISCOVERY_TAG)

    @property
    def supportedlock(self) -> list[LockEntry] | None:
        """Return parsed DAV:supportedlock entries if present in a 200 OK status."""
        return self._first_ok_prop(_DAV_SUPPORTEDLOCK_TAG)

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


def _parse_single_propfind_child(child: ET.Element) -> PropfindRequest:
    """Parse a single recognized `<DAV:propfind>` child element."""
    if child.tag == _DAV_PROPNAME:
        assert_empty_reserved_element(child, "DAV:propname", (DAV,))
        return PropfindRequest(mode=PropfindMode.PROPNAME)
    if child.tag == _DAV_ALLPROP:
        assert_empty_reserved_element(child, "DAV:allprop", (DAV,))
        return PropfindRequest(mode=PropfindMode.ALLPROP)
    if child.tag == DAV_PROP:
        return PropfindRequest(
            mode=PropfindMode.PROP,
            props=parse_prop_tag_list(child, "DAV:prop", allow_null_namespace=True),
        )
    raise ValueError(f"Unexpected element in DAV:propfind: {child.tag!r}")


def parse_propfind_request(xml_bytes: bytes) -> PropfindRequest:
    """Parse and validate a `<DAV:propfind>` XML request body (RFC 4918 §9.1, §14.20).

    Empty or whitespace-only request bodies are treated as `DAV:allprop` requests.
    Unrecognized non-`DAV:` extension children are ignored per RFC 4918 §17 and
    Appendix A.4; if none of the recognized `DAV:` forms remain, raises `ValueError`.

    Raises:
        ValueError: If the body is malformed XML, violates the `propfind` grammar,
            contains malformed property tags, contains forbidden DTD/entity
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
        assert_empty_reserved_element(by_tag[_DAV_ALLPROP], "DAV:allprop", (DAV,))
        return PropfindRequest(
            mode=PropfindMode.ALLPROP,
            props=parse_prop_tag_list(
                by_tag[_DAV_INCLUDE], "DAV:include", allow_null_namespace=True
            ),
        )
    raise ValueError(
        "DAV:propfind must contain propname, allprop (with optional include), or prop"
    )


def extract_hrefs(prop: ET.Element) -> list[str]:
    """Extract non-empty direct `<DAV:href>` child URI values from a property element."""
    return [
        text
        for child in prop
        if child.tag == DAV_HREF
        and len(child) == 0
        and child.text
        and (text := child.text.strip())
    ]


def _parse_prop_value(
    prop: ET.Element,
    href_set_props: AbstractSet[str],
    *,
    status_code: int,
    root_lang: str | None,
) -> str | list[str] | list[ActiveLock] | list[LockEntry]:
    """Parse a non-resourcetype property element, preserving structured href and lock values."""
    if prop.tag == _DAV_LOCKDISCOVERY:
        return (
            parse_lockdiscovery_element(prop, root_lang=root_lang)
            if status_code == 200
            else []
        )
    if prop.tag == _DAV_SUPPORTEDLOCK:
        return parse_supportedlock_element(prop) if status_code == 200 else []
    if prop.tag in _SINGLE_HREF_PROPS:
        hrefs = extract_hrefs(prop)
        return hrefs[0] if hrefs else ""
    if prop.tag in href_set_props:
        return extract_hrefs(prop)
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


def _parse_prop_children(
    prop_elem: ET.Element,
    href_set_props: AbstractSet[str],
    *,
    status_code: int,
    inherited_lang: str | None,
) -> dict[PropertyTag, Any]:
    """Parse namespace-qualified property children inside a `<DAV:prop>` element."""
    prop_lang = effective_xml_lang(prop_elem, inherited_lang)
    parsed_props: dict[PropertyTag, Any] = {}
    for prop in prop_elem:
        try:
            tag = parse_clark_tag(prop.tag)
        except ValueError:
            continue
        if prop.tag == _DAV_RESOURCETYPE:
            parsed_props[tag] = _parse_resourcetype_children(prop)
        else:
            parsed_props[tag] = _parse_prop_value(
                prop,
                href_set_props,
                status_code=status_code,
                root_lang=prop_lang,
            )
    return parsed_props


def _adapt_propstat(raw: RawPropstat, href_set_props: AbstractSet[str]) -> Propstat:
    """Convert a `RawPropstat` into a PROPFIND `Propstat` dataclass."""
    status_code = raw.status_code(default=0)
    parsed_props: dict[PropertyTag, Any] = {}
    for prop_elem in raw.props:
        parsed_props.update(
            _parse_prop_children(
                prop_elem,
                href_set_props,
                status_code=status_code,
                inherited_lang=raw.xml_lang,
            )
        )
    return Propstat(
        status_code=status_code,
        properties=parsed_props,
    )


def parse_multistatus_xml(
    xml_bytes: bytes,
    *,
    extra_href_set_props: AbstractSet[str] = frozenset(),
) -> list[PropfindItem]:
    """Parse a WebDAV <DAV:multistatus> XML response body into PropfindItem dataclasses.

    Returns an empty list for empty, malformed, unsafe, or non-`DAV:multistatus`
    envelopes. Within a 200 OK propstat, `DAV:lockdiscovery` and `DAV:supportedlock`
    are parsed strictly so malformed lock state is not silently reported as empty.

    Raises:
        ValueError: If a 200 OK propstat contains malformed `DAV:lockdiscovery` or
            `DAV:supportedlock` XML.
    """
    href_set_props = (
        _HREF_SET_PROPS | extra_href_set_props
        if extra_href_set_props
        else _HREF_SET_PROPS
    )
    multistatus = parse_multistatus(xml_bytes)
    return [
        PropfindItem(
            href=resp.href,
            propstats=[_adapt_propstat(ps, href_set_props) for ps in resp.propstats],
        )
        for resp in multistatus.responses
        if resp.href
    ]


def build_resourcetype_element(
    val: Sequence[str],
    *,
    extra_types: Mapping[str, str] | None = None,
) -> ET.Element:
    """Serialize `<DAV:resourcetype>` from resource type tokens and optional extension mappings."""
    rt = ET.Element(qname(DAV, DavProp.RESOURCETYPE))
    if DavTag.COLLECTION in val:
        ET.SubElement(rt, qname(DAV, DavTag.COLLECTION))
    if DavProp.PRINCIPAL in val:
        ET.SubElement(rt, qname(DAV, DavProp.PRINCIPAL))
    if extra_types:
        for token, qualified_tag in extra_types.items():
            if token in val:
                ET.SubElement(rt, qualified_tag)
    return rt


def _build_supported_report_set_element(val: Sequence[PropertyTag]) -> ET.Element:
    """Serialize `<DAV:supported-report-set>` from report PropertyTags."""
    srs = ET.Element(qname(DAV, DavProp.SUPPORTED_REPORT_SET))
    for r_tag in val:
        sr = ET.SubElement(srs, qname(DAV, DavTag.SUPPORTED_REPORT))
        rep = ET.SubElement(sr, qname(DAV, DavTag.REPORT))
        ET.SubElement(rep, qname_tag(r_tag))
    return srs


def _build_principal_ref_element(
    name: str,
    val: str | Literal[SpecialPropertyValue.UNAUTHENTICATED],
    *,
    base_path: str = "",
) -> ET.Element:
    """Build `<DAV:current-user-principal>` (RFC 5397 §3) or `<DAV:principal-URL>`."""
    elem = ET.Element(qname(DAV, name))
    if val is SpecialPropertyValue.UNAUTHENTICATED:
        if name != DavProp.CURRENT_USER_PRINCIPAL:
            raise ValueError(f"{name} cannot use SpecialPropertyValue.UNAUTHENTICATED")
        ET.SubElement(elem, qname(DAV, DavTag.UNAUTHENTICATED))
        return elem
    if not isinstance(val, str) or not val:
        raise ValueError(f"{name} requires a non-empty href string, got {val!r}")
    append_href(elem, val, base_path=base_path)
    return elem


def _build_dav_property(
    name: str,
    val: Any,
    *,
    extra_resource_types: Mapping[str, str] | None = None,
    base_path: str = "",
) -> ET.Element | None:
    if (acl_elem := build_dav_acl_property(name, val, base_path=base_path)) is not None:
        return acl_elem

    if (
        lock_elem := build_dav_lock_property(name, val, base_path=base_path)
    ) is not None:
        return lock_elem

    if name == DavProp.RESOURCETYPE:
        return build_resourcetype_element(val, extra_types=extra_resource_types)

    if name == DavProp.GETETAG:
        etag_elem = ET.Element(qname(DAV, DavProp.GETETAG))
        etag_elem.text = format_etag(val)
        return etag_elem

    if name in (DavProp.CURRENT_USER_PRINCIPAL, DavProp.PRINCIPAL_URL):
        return _build_principal_ref_element(name, val, base_path=base_path)

    if name == DavProp.SUPPORTED_REPORT_SET:
        return _build_supported_report_set_element(val)

    if name in (
        DavProp.SYNC_TOKEN,
        DavProp.DISPLAYNAME,
        DavProp.CREATIONDATE,
        DavProp.GETCONTENTLENGTH,
        DavProp.GETCONTENTTYPE,
        DavProp.GETLASTMODIFIED,
    ):
        elem = ET.Element(qname(DAV, name))
        elem.text = val
        return elem
    return None


def _replace_hrefs_with_responses(
    parent: ET.Element,
    expanded_hrefs: Mapping[str, WebDavResourceStatus],
    encoded_lookup: Mapping[str, WebDavResourceStatus] | None = None,
    *,
    extra_property_builder: PropertyBuilder | None = None,
    extra_resource_types: Mapping[str, str] | None = None,
    base_path: str = "",
    is_dead_xml: bool = False,
) -> None:
    """Replace leaf `<DAV:href>` descendants outside `<DAV:response>` in place."""
    if encoded_lookup is None:
        # Dead XML hrefs already carry wire prefixes; live property hrefs are canonical and get prefixed here.
        encoded_lookup = (
            {encode_wire_href(k): v for k, v in expanded_hrefs.items()}
            if is_dead_xml
            else {
                encode_wire_href(prefix_wire_href(k, base_path)): v
                for k, v in expanded_hrefs.items()
            }
        )
    for idx, child in enumerate(parent):
        if child.tag == DAV_RESPONSE:
            continue
        if child.tag == DAV_HREF and len(child) == 0:
            href = (child.text or "").strip()
            sub_status = (
                (expanded_hrefs.get(href) or encoded_lookup.get(href))
                if is_dead_xml
                else encoded_lookup.get(href)
            )
            if sub_status is not None:
                resp_elem = _build_response_element(
                    sub_status,
                    extra_property_builder=extra_property_builder,
                    extra_resource_types=extra_resource_types,
                    base_path=base_path,
                )
                resp_elem.tail = child.tail
                parent[idx] = resp_elem
                continue
        _replace_hrefs_with_responses(
            child,
            expanded_hrefs,
            encoded_lookup,
            extra_property_builder=extra_property_builder,
            extra_resource_types=extra_resource_types,
            base_path=base_path,
            is_dead_xml=is_dead_xml,
        )


def _build_base_property_element(
    tag: PropertyTag,
    val: Any,
    *,
    extra_property_builder: PropertyBuilder | None = None,
    extra_resource_types: Mapping[str, str] | None = None,
    base_path: str = "",
) -> ET.Element:
    """Construct an XML element for a non-expanded PropertyTag value."""
    if is_infoset_value(val):
        try:
            decoded = decode_infoset(val)
            if decoded.tag == qname_tag(tag):
                return decoded
            _LOGGER.warning(
                "XML Infoset root tag %r does not match property %s", decoded.tag, tag
            )
            val = strip_infoset_prefix(val)
        except ValueError:
            _LOGGER.warning("Malformed XML Infoset payload for %s", tag)
            val = strip_infoset_prefix(val)

    if extra_property_builder is not None:
        if (ext_elem := extra_property_builder(tag, val)) is not None:
            return ext_elem

    if tag.namespace == DAV:
        if (
            elem := _build_dav_property(
                tag.name,
                val,
                extra_resource_types=extra_resource_types,
                base_path=base_path,
            )
        ) is not None:
            return elem

    elem = ET.Element(qname_tag(tag))
    elem.text = str(val)
    return elem


def build_resolved_property_element(
    tag: PropertyTag,
    val: Any,
    *,
    extra_property_builder: PropertyBuilder | None = None,
    extra_resource_types: Mapping[str, str] | None = None,
    base_path: str = "",
) -> ET.Element:
    """Construct an XML element for a given PropertyTag and its resolved value."""
    if isinstance(val, ExpandedPropertyValue):
        elem = _build_base_property_element(
            tag,
            val.raw_value,
            extra_property_builder=extra_property_builder,
            extra_resource_types=extra_resource_types,
            base_path=base_path,
        )
        _replace_hrefs_with_responses(
            elem,
            val.expanded_hrefs,
            extra_property_builder=extra_property_builder,
            extra_resource_types=extra_resource_types,
            base_path=base_path,
            is_dead_xml=is_infoset_value(val.raw_value),
        )
        return elem
    return _build_base_property_element(
        tag,
        val,
        extra_property_builder=extra_property_builder,
        extra_resource_types=extra_resource_types,
        base_path=base_path,
    )


def _build_response_element(
    response_ir: WebDavResourceStatus,
    *,
    extra_property_builder: PropertyBuilder | None = None,
    extra_resource_types: Mapping[str, str] | None = None,
    base_path: str = "",
) -> ET.Element:
    """Serialize a WebDavResourceStatus into a `<DAV:response>` element."""
    resp = ET.Element(DAV_RESPONSE)
    append_href(resp, response_ir.href, base_path=base_path)
    if response_ir.status_code is not None:
        ET.SubElement(resp, DAV_STATUS).text = format_http_status(
            response_ir.status_code
        )
        if response_ir.error_condition is not None:
            err_elem = ET.SubElement(resp, DAV_ERROR)
            ET.SubElement(err_elem, qname(*response_ir.error_condition))
        return resp

    for block in response_ir.propstats:
        elements = [
            (
                build_resolved_property_element(
                    tag,
                    val,
                    extra_property_builder=extra_property_builder,
                    extra_resource_types=extra_resource_types,
                    base_path=base_path,
                )
                if block.status_code == 200
                and val is not SpecialPropertyValue.NAME_ONLY
                else ET.Element(qname_tag(tag))
            )
            for tag, val in block.properties.items()
        ]
        append_propstat(resp, elements, block.status_code)
    return resp


def build_propfind_response_xml(
    multistatus: WebDavMultiStatus,
    *,
    extra_property_builder: PropertyBuilder | None = None,
    extra_resource_types: Mapping[str, str] | None = None,
    base_path: str = "",
) -> bytes:
    """Build a WebDAV <DAV:multistatus> XML response body from a WebDavMultiStatus IR object."""
    root = ET.Element(DAV_MULTISTATUS)
    for response_ir in multistatus.responses:
        root.append(
            _build_response_element(
                response_ir,
                extra_property_builder=extra_property_builder,
                extra_resource_types=extra_resource_types,
                base_path=base_path,
            )
        )
    if multistatus.sync_token is not None:
        ET.SubElement(root, DAV_SYNC_TOKEN).text = multistatus.sync_token
    return serialize_xml(root)
