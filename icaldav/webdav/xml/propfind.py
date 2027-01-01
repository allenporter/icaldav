"""WebDAV PROPFIND data models, request building/parsing, and response building/parsing.

RFC Reference:
    - RFC 4918 Section 9.1: PROPFIND Method.
    - RFC 4918 Section 13: DAV:multistatus Response Schema.
    - RFC 4918 Section 14: WebDAV XML Element Definitions.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from typing import Any

from icaldav.webdav.engine.acl import AccessControlEntry, SupportedPrivilege
from icaldav.webdav.engine.models import PropfindMode, PropfindRequest
from icaldav.webdav.protocol import DAV, DavProp, DavTag, unquote_etag
from icaldav.webdav.store.types import PropertyTag, ResourcePath
from icaldav.webdav.xml.acl import parse_dav_acl_property
from icaldav.webdav.xml.codec import (
    append_prop_elements,
    assert_empty_reserved_element,
    effective_xml_lang,
    parse_clark_tag,
    parse_prop_tag_list,
    parse_property_tag,
    parse_xml,
    serialize_xml,
)
from icaldav.webdav.xml.dom import Ns, XmlReader, el
from icaldav.webdav.xml.lock import (
    ActiveLock,
    LockEntry,
    parse_lockdiscovery_element,
    parse_supportedlock_element,
)
from icaldav.webdav.xml.multistatus import RawPropstat, parse_multistatus
from icaldav.webdav.xml.namespaces import DAV_HREF, DAV_PROP
from icaldav.webdav.xml.propfind_build import (
    PropertyBuilder,
    build_propfind_response_xml,
    build_resolved_property_element,
    build_resourcetype_element,
)

__all__ = [
    "PropfindItem",
    "PropertyBuilder",
    "Propstat",
    "build_propfind_response_xml",
    "build_propfind_xml",
    "build_resolved_property_element",
    "build_resourcetype_element",
    "extract_hrefs",
    "parse_multistatus_xml",
    "parse_propfind_request",
]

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
_DAV_OWNER_TAG = PropertyTag(DAV, DavProp.OWNER)
_DAV_CUPS_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET)
_DAV_SPS_TAG = PropertyTag(DAV, DavProp.SUPPORTED_PRIVILEGE_SET)
_DAV_ACL_TAG = PropertyTag(DAV, DavProp.ACL)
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
    def owner(self) -> str | None:
        """Return the non-empty DAV:owner href if present in a 200 OK status (RFC 3744 §5.1).

        Returns `None` for an empty `<DAV:owner/>` element as well as absent or
        non-200 properties (unlike `add_member`, which preserves `""`).
        """
        raw = self._first_ok_prop(_DAV_OWNER_TAG)
        return raw if isinstance(raw, str) and raw else None

    @property
    def current_user_privilege_set(self) -> list[PropertyTag] | None:
        """Return parsed DAV:current-user-privilege-set tags from a 200 OK status (RFC 3744 §5.4)."""
        return self._first_ok_prop(_DAV_CUPS_TAG)

    @property
    def supported_privilege_set(self) -> list[SupportedPrivilege] | None:
        """Return parsed DAV:supported-privilege-set tree from a 200 OK status (RFC 3744 §5.3)."""
        return self._first_ok_prop(_DAV_SPS_TAG)

    @property
    def acl(self) -> list[AccessControlEntry] | None:
        """Return parsed DAV:acl ACE entries from a 200 OK status (RFC 3744 §5.5)."""
        return self._first_ok_prop(_DAV_ACL_TAG)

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
) -> (
    str
    | list[str]
    | list[ActiveLock]
    | list[LockEntry]
    | list[AccessControlEntry]
    | list[SupportedPrivilege]
    | list[PropertyTag]
):
    if prop.tag == _DAV_LOCKDISCOVERY:
        return (
            parse_lockdiscovery_element(prop, root_lang=root_lang)
            if status_code == 200
            else []
        )
    if prop.tag == _DAV_SUPPORTEDLOCK:
        return parse_supportedlock_element(prop) if status_code == 200 else []
    if (acl_val := parse_dav_acl_property(prop, status_code=status_code)) is not None:
        return acl_val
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
            or if a 200 OK propstat contains malformed `DAV:lockdiscovery`,
            `DAV:supportedlock`, `DAV:acl`, `DAV:current-user-privilege-set`, or
            `DAV:supported-privilege-set`.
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
