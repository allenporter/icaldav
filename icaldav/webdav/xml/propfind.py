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
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    DavTag,
    encode_wire_href,
    format_etag,
    qname,
    unquote_etag,
)
from icaldav.webdav.protocol.infoset import (
    is_infoset_value,
    strip_infoset_prefix,
)
from icaldav.webdav.store.types import PropertyTag, ResourcePath
from icaldav.webdav.xml.acl import build_dav_acl_property
from icaldav.webdav.xml.codec import (
    append_prop_elements,
    append_propstat,
    assert_empty_reserved_element,
    decode_infoset,
    effective_xml_lang,
    parse_clark_tag,
    parse_prop_tag_list,
    parse_property_tag,
    parse_xml,
    qname_tag,
    serialize_xml,
)
from icaldav.webdav.xml.dom import Ns, XmlReader, el, href_el
from icaldav.webdav.xml.lock import (
    ActiveLock,
    LockEntry,
    build_dav_lock_property,
    parse_lockdiscovery_element,
    parse_supportedlock_element,
)
from icaldav.webdav.xml.multistatus import (
    RawPropstat,
    build_multistatus_xml,
    build_response_element,
    parse_multistatus,
)
from icaldav.webdav.xml.namespaces import DAV_HREF, DAV_PROP, DAV_RESPONSE

type PropertyBuilder = Callable[[PropertyTag, Any], ET.Element | None]

_LOGGER = logging.getLogger(__name__)
_D = Ns(DAV)
_DAV_PROPFIND = _D(DavTag.PROPFIND)
_DAV_ALLPROP = _D(DavTag.ALLPROP)
_DAV_INCLUDE = _D(DavTag.INCLUDE)
_DAV_PROPNAME = _D(DavTag.PROPNAME)
_DAV_RESOURCETYPE = _D(DavProp.RESOURCETYPE)
_DAV_LOCKDISCOVERY = _D(DavProp.LOCKDISCOVERY)
_DAV_SUPPORTEDLOCK = _D(DavProp.SUPPORTEDLOCK)

_DAV_RESOURCETYPE_TAG = PropertyTag(DAV, DavProp.RESOURCETYPE)
_DAV_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_DAV_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)
_DAV_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)
_DAV_SUPPORTEDLOCK_TAG = PropertyTag(DAV, DavProp.SUPPORTEDLOCK)
_DAV_ADD_MEMBER_TAG = PropertyTag(DAV, DavProp.ADD_MEMBER)
_DAV_QUOTA_AVAILABLE_TAG = PropertyTag(DAV, DavProp.QUOTA_AVAILABLE_BYTES)
_DAV_QUOTA_USED_TAG = PropertyTag(DAV, DavProp.QUOTA_USED_BYTES)
_DAV_COLLECTION_TAG = PropertyTag(DAV, DavTag.COLLECTION)

_SINGLE_HREF_PROPS = frozenset(
    {
        _D(DavProp.CURRENT_USER_PRINCIPAL),
        _D(DavProp.PRINCIPAL_URL),
        _D(DavProp.OWNER),
        _D(DavProp.GROUP),
        _D(DavProp.ADD_MEMBER),
    }
)
_HREF_SET_PROPS = frozenset(
    {
        _D(DavProp.INHERITED_ACL_SET),
        _D(DavProp.PRINCIPAL_COLLECTION_SET),
        _D(DavProp.ALTERNATE_URI_SET),
        _D(DavProp.GROUP_MEMBER_SET),
        _D(DavProp.GROUP_MEMBERSHIP),
    }
)
_TEXT_DAV_PROPS = frozenset(
    {
        DavProp.SYNC_TOKEN,
        DavProp.DISPLAYNAME,
        DavProp.CREATIONDATE,
        DavProp.GETCONTENTLENGTH,
        DavProp.GETCONTENTTYPE,
        DavProp.GETLASTMODIFIED,
        DavProp.QUOTA_AVAILABLE_BYTES,
        DavProp.QUOTA_USED_BYTES,
    }
)
_ALLOWED_PROPFIND_CHILDREN = frozenset(
    {_DAV_PROPNAME, _DAV_ALLPROP, _DAV_INCLUDE, DAV_PROP}
)


@dataclass
class Propstat:
    """Represents a <DAV:propstat> element inside a WebDAV Multi-Status response item."""

    status_code: int
    properties: dict[PropertyTag, Any] = field(default_factory=dict)


@dataclass
class PropfindItem:
    """Represents a single <DAV:response> element inside a Multi-Status XML response."""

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
    def add_member(self) -> str | None:
        """Return the DAV:add-member URI if present in a 200 OK status (RFC 5995 §3.2.1)."""
        return self._first_ok_prop(_DAV_ADD_MEMBER_TAG)

    @property
    def quota_available_bytes(self) -> int | None:
        """Return parsed DAV:quota-available-bytes if present in a 200 OK status (RFC 4331 §3)."""
        raw = self._first_ok_prop(_DAV_QUOTA_AVAILABLE_TAG)
        return (
            int(raw)
            if isinstance(raw, str) and raw.isascii() and raw.isdigit()
            else None
        )

    @property
    def quota_used_bytes(self) -> int | None:
        """Return parsed DAV:quota-used-bytes if present in a 200 OK status (RFC 4331 §4)."""
        raw = self._first_ok_prop(_DAV_QUOTA_USED_TAG)
        return (
            int(raw)
            if isinstance(raw, str) and raw.isascii() and raw.isdigit()
            else None
        )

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
    if not props:
        return serialize_xml(el(_DAV_PROPFIND, el(_DAV_ALLPROP)))
    root = el(_DAV_PROPFIND)
    append_prop_elements(root, props)
    return serialize_xml(root)


def parse_propfind_request(xml_bytes: bytes) -> PropfindRequest:
    """Parse and validate a `<DAV:propfind>` XML request body (RFC 4918 §9.1, §14.20)."""
    root = parse_xml(xml_bytes, expected_root=_DAV_PROPFIND, allow_empty=True)
    if root is None:
        return PropfindRequest(mode=PropfindMode.ALLPROP)
    r = XmlReader(root, "DAV:propfind", allowed=_ALLOWED_PROPFIND_CHILDREN)
    tag, child = r.one_of(
        _DAV_PROPNAME, _DAV_ALLPROP, DAV_PROP, label="propname, allprop, or prop"
    )
    inc = r.opt(_DAV_INCLUDE, "DAV:include")
    if inc is not None and tag != _DAV_ALLPROP:
        raise ValueError(
            "DAV:propfind must contain propname, allprop (with optional include), or prop"
        )
    if tag == _DAV_PROPNAME:
        assert_empty_reserved_element(child, "DAV:propname", (DAV,))
        return PropfindRequest(mode=PropfindMode.PROPNAME)
    if tag == _DAV_ALLPROP:
        assert_empty_reserved_element(child, "DAV:allprop", (DAV,))
        props = (
            parse_prop_tag_list(inc, "DAV:include", allow_null_namespace=True)
            if inc is not None
            else ()
        )
        return PropfindRequest(mode=PropfindMode.ALLPROP, props=props)
    return PropfindRequest(
        mode=PropfindMode.PROP,
        props=parse_prop_tag_list(child, "DAV:prop", allow_null_namespace=True),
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


def _parse_prop_children(
    prop_elem: ET.Element,
    href_set_props: AbstractSet[str],
    *,
    status_code: int,
    inherited_lang: str | None,
) -> dict[PropertyTag, Any]:
    """Parse property children (including null-namespace tags) inside `<DAV:prop>`."""
    prop_lang = effective_xml_lang(prop_elem, inherited_lang)
    parsed_props: dict[PropertyTag, Any] = {}
    for prop in prop_elem:
        try:
            tag = parse_property_tag(prop.tag)
        except ValueError:
            continue
        if prop.tag == _DAV_RESOURCETYPE:
            rt_tags: list[PropertyTag] = []
            for rt_child in prop:
                try:
                    rt_tags.append(parse_clark_tag(rt_child.tag))
                except ValueError:
                    continue
            parsed_props[tag] = rt_tags
        else:
            parsed_props[tag] = _parse_prop_value(
                prop, href_set_props, status_code=status_code, root_lang=prop_lang
            )
    return parsed_props


def _adapt_propstat(raw: RawPropstat, href_set_props: AbstractSet[str]) -> Propstat:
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
    return Propstat(status_code=status_code, properties=parsed_props)


def parse_multistatus_xml(
    xml_bytes: bytes,
    *,
    extra_href_set_props: AbstractSet[str] = frozenset(),
) -> list[PropfindItem]:
    """Parse a `<DAV:multistatus>` response body into PropfindItem dataclasses.

    Raises:
        ValueError: If the envelope is empty, malformed, unsafe, or non-`DAV:multistatus`,
            or if a 200 OK propstat contains malformed `DAV:lockdiscovery` or `DAV:supportedlock`.
    """
    href_set_props = (
        _HREF_SET_PROPS | extra_href_set_props
        if extra_href_set_props
        else _HREF_SET_PROPS
    )
    return [
        PropfindItem(
            href=resp.href,
            propstats=[_adapt_propstat(ps, href_set_props) for ps in resp.propstats],
        )
        for resp in parse_multistatus(xml_bytes).responses
        if resp.href
    ]


def build_resourcetype_element(
    val: Sequence[str], *, extra_types: Mapping[str, str] | None = None
) -> ET.Element:
    """Serialize `<DAV:resourcetype>` from resource type tokens and optional extension mappings."""
    children: list[ET.Element] = []
    if DavTag.COLLECTION in val:
        children.append(el(_D(DavTag.COLLECTION)))
    if DavProp.PRINCIPAL in val:
        children.append(el(_D(DavProp.PRINCIPAL)))
    if extra_types:
        children.extend(
            el(qualified_tag)
            for token, qualified_tag in extra_types.items()
            if token in val
        )
    return el(_DAV_RESOURCETYPE, *children)


def _build_single_href_element(
    name: str,
    val: str | Literal[SpecialPropertyValue.UNAUTHENTICATED],
    *,
    base_path: str = "",
) -> ET.Element:
    if val is SpecialPropertyValue.UNAUTHENTICATED:
        if name != DavProp.CURRENT_USER_PRINCIPAL:
            raise ValueError(f"{name} cannot use SpecialPropertyValue.UNAUTHENTICATED")
        return el(_D(name), el(_D(DavTag.UNAUTHENTICATED)))
    if not isinstance(val, str) or not val:
        raise ValueError(f"{name} requires a non-empty href string, got {val!r}")
    return el(_D(name), href_el(val, base_path=base_path))


_SUPPORTED_SET_SHAPES: dict[str, tuple[DavTag, DavTag]] = {
    DavProp.SUPPORTED_REPORT_SET: (DavTag.SUPPORTED_REPORT, DavTag.REPORT),
    DavProp.SUPPORTED_LIVE_PROPERTY_SET: (
        DavTag.SUPPORTED_LIVE_PROPERTY,
        DavTag.PROP,
    ),
}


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
        return el(_D(DavProp.GETETAG), text=format_etag(val))
    if name in (
        DavProp.CURRENT_USER_PRINCIPAL,
        DavProp.PRINCIPAL_URL,
        DavProp.ADD_MEMBER,
    ):
        return _build_single_href_element(name, val, base_path=base_path)
    if (set_shape := _SUPPORTED_SET_SHAPES.get(name)) is not None:
        item_tag, wrapper_tag = set_shape
        return el(
            _D(name),
            *(el(_D(item_tag), el(_D(wrapper_tag), el(qname_tag(t)))) for t in val),
        )
    if name in _TEXT_DAV_PROPS:
        return el(_D(name), text=val)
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

    return el(qname_tag(tag), text=str(val))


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
    if response_ir.status_code is not None:
        error_child = (
            el(qname(*response_ir.error_condition))
            if response_ir.error_condition is not None
            else None
        )
        return build_response_element(
            response_ir.href,
            status_code=response_ir.status_code,
            error_child=error_child,
            base_path=base_path,
        )

    resp = build_response_element(response_ir.href, base_path=base_path)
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
                else el(qname_tag(tag))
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
    responses = [
        _build_response_element(
            response_ir,
            extra_property_builder=extra_property_builder,
            extra_resource_types=extra_resource_types,
            base_path=base_path,
        )
        for response_ir in multistatus.responses
    ]
    return build_multistatus_xml(responses, sync_token=multistatus.sync_token)
