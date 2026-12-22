"""WebDAV PROPFIND XML response building and parsing.

RFC Reference:
    - RFC 4918 Section 9.1: PROPFIND Method.
    - RFC 4918 Section 13: DAV:multistatus Response Schema.
    - RFC 4918 Section 14: WebDAV XML Element Definitions.
"""

import logging
import xml.etree.ElementTree as ET
from collections.abc import Callable, Sequence
from typing import Any

from icaldav.engine.acl import (
    ALL_NON_ABSTRACT_PRIVILEGES,
    AccessControlEntry,
    PrincipalMatchKind,
    SupportedPrivilege,
)
from icaldav.engine.models import PropertyTag, WebDavMultiStatus
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import ResourceKind, ResourceTarget
from icaldav.xml.namespaces import (
    CALDAV,
    CALSERVER,
    DAV,
    DEFAULT_SUPPORTED_COMPONENTS,
    XML_INFOSET_PREFIX,
    XML_NS,
    CalDavProp,
    CalDavReport,
    CalServerProp,
    DavProp,
    qname,
    strip_ns,
)
from icaldav.xml.propfind.models import (
    PropfindItem,
    Propstat,
)

_LOGGER = logging.getLogger(__name__)
_DEFAULT_PRINCIPAL = InMemoryPrincipalStore()._principals["user"]


def _build_href_property(ns: str, tag: str, href_val: str) -> ET.Element:
    """Helper to construct an XML element wrapping a <DAV:href> child element."""
    elem = ET.Element(qname(ns, tag))
    ET.SubElement(elem, qname(DAV, "href")).text = href_val
    return elem


def _build_resourcetype_property(kind: ResourceKind) -> ET.Element:
    """Helper to construct a <DAV:resourcetype> XML element based on ResourceKind."""
    rt = ET.Element(qname(DAV, DavProp.RESOURCETYPE))
    if kind == ResourceKind.PRINCIPAL:
        ET.SubElement(rt, qname(DAV, "collection"))
        ET.SubElement(rt, qname(DAV, DavProp.PRINCIPAL))
    elif kind == ResourceKind.ROOT:
        ET.SubElement(rt, qname(DAV, "collection"))
    elif kind == ResourceKind.CALENDAR:
        ET.SubElement(rt, qname(DAV, "collection"))
        ET.SubElement(rt, qname(CALDAV, "calendar"))
    return rt


def _build_current_user_privilege_set_property() -> ET.Element:
    """Helper constructing <DAV:current-user-privilege-set> for full access. RFC 3744 §5.4."""
    return _build_current_user_privilege_set_element(ALL_NON_ABSTRACT_PRIVILEGES)


def _build_supported_report_set_property(kind: ResourceKind) -> ET.Element | None:
    """Helper constructing <DAV:supported-report-set> element. RFC 3253 §3.1.5, RFC 4791 §5.3.1."""
    if kind != ResourceKind.CALENDAR:
        return None
    srs = ET.Element(qname(DAV, DavProp.SUPPORTED_REPORT_SET))
    for r_ns, r_tag in (
        (CALDAV, CalDavReport.CALENDAR_QUERY),
        (CALDAV, CalDavReport.CALENDAR_MULTIGET),
        (CALDAV, CalDavReport.FREE_BUSY_QUERY),
    ):
        sr = ET.SubElement(srs, qname(DAV, "supported-report"))
        rep = ET.SubElement(sr, qname(DAV, "report"))
        ET.SubElement(rep, qname(r_ns, r_tag))
    return srs


def create_property_element(
    ns: str,
    tag: str,
    target: ResourceTarget,
) -> ET.Element | None:
    """Construct an XML property Element if supported, or return None if unsupported.

    RFC References:
        - RFC 4918 Section 14.24: DAV:resourcetype and DAV:displayname.
        - RFC 4918 Section 14.19: DAV:getetag.
        - RFC 5397 Section 3: DAV:current-user-principal.
        - RFC 4791 Section 6.2.1: CALDAV:calendar-home-set.
        - RFC 3744 Section 4.2: DAV:principal-URL.
        - RFC 3744 Section 5.1: DAV:owner.
        - RFC 3744 Section 5.4: DAV:current-user-privilege-set.
        - RFC 3253 Section 3.1.5: DAV:supported-report-set.
        - RFC 4791 Section 6.2.2: CALDAV:calendar-user-address-set.
        - RFC 4791 Section 5.2.3: CALDAV:supported-calendar-component-set.
        - RFC 4791 Section 5.2.5: CALDAV:max-resource-size.
    """
    p_info = target.principal or _DEFAULT_PRINCIPAL

    if ns == DAV:
        if tag == DavProp.RESOURCETYPE:
            return _build_resourcetype_property(target.kind)

        if tag == DavProp.GETETAG:
            if target.etag:
                etag_elem = ET.Element(qname(DAV, DavProp.GETETAG))
                etag_elem.text = f'"{target.etag.strip('"')}"'
                return etag_elem
            return None

        if tag == DavProp.CURRENT_USER_PRINCIPAL:
            return _build_href_property(
                DAV, DavProp.CURRENT_USER_PRINCIPAL, p_info.principal_path
            )

        if tag == DavProp.PRINCIPAL_URL:
            return _build_href_property(
                DAV, DavProp.PRINCIPAL_URL, p_info.principal_path
            )

        if tag == DavProp.OWNER:
            return _build_href_property(DAV, DavProp.OWNER, p_info.principal_path)

        if tag == DavProp.CURRENT_USER_PRIVILEGE_SET:
            return _build_current_user_privilege_set_property()

        if tag == DavProp.SUPPORTED_REPORT_SET:
            return _build_supported_report_set_property(target.kind)

        if tag == DavProp.SYNC_TOKEN:
            if target.kind == ResourceKind.CALENDAR:
                token_val = (
                    target.sync_token
                    or f"http://icaldav.org/ns/sync-tokens/{abs(hash(target.href))}"
                )
                st = ET.Element(qname(DAV, DavProp.SYNC_TOKEN))
                st.text = token_val
                return st
            return None

        if tag == DavProp.DISPLAYNAME:
            dn = ET.Element(qname(DAV, DavProp.DISPLAYNAME))
            display_text = (
                target.displayname
                or target.href.strip("/").split("/")[-1]
                or "Calendar"
            )
            dn.text = display_text
            return dn

    elif ns == CALDAV:
        if tag == CalDavProp.CALENDAR_HOME_SET:
            return _build_href_property(
                CALDAV, CalDavProp.CALENDAR_HOME_SET, p_info.calendar_home_path
            )

        if tag == CalDavProp.CALENDAR_USER_ADDRESS_SET:
            return _build_href_property(
                CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET, p_info.email
            )

        if tag == CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET:
            if target.kind == ResourceKind.CALENDAR:
                sccs = ET.Element(
                    qname(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET)
                )
                for comp in DEFAULT_SUPPORTED_COMPONENTS:
                    ET.SubElement(sccs, qname(CALDAV, "comp"), attrib={"name": comp})
                return sccs
            return None

        if tag == CalDavProp.MAX_RESOURCE_SIZE:
            if (
                target.kind == ResourceKind.CALENDAR
                and target.max_resource_size is not None
            ):
                mrs = ET.Element(qname(CALDAV, CalDavProp.MAX_RESOURCE_SIZE))
                mrs.text = str(target.max_resource_size)
                return mrs
            return None

    elif ns == CALSERVER:
        if tag == CalServerProp.GETCTAG:
            if target.kind == ResourceKind.CALENDAR:
                ctag_val = target.ctag or f'"ctag-{abs(hash(target.href))}"'
                ctag_elem = ET.Element(qname(CALSERVER, CalServerProp.GETCTAG))
                ctag_elem.text = ctag_val
                return ctag_elem
            return None

    return None


def _append_propstat(
    resp: ET.Element,
    elements: list[ET.Element],
    status_text: str,
) -> None:
    """Helper to append a <DAV:propstat> XML block to a <DAV:response> element."""
    if not elements:
        return
    propstat = ET.SubElement(resp, qname(DAV, "propstat"))
    prop = ET.SubElement(propstat, qname(DAV, "prop"))
    for elem in elements:
        prop.append(elem)
    status = ET.SubElement(propstat, qname(DAV, "status"))
    status.text = status_text


def append_propfind_response(
    root: ET.Element,
    target: ResourceTarget,
    requested_props: list[tuple[str, str]] | None = None,
) -> None:
    """Append a single <DAV:response> element to a <DAV:multistatus> root XML element.

    RFC References:
        - RFC 4918 Section 9.1 & 14.22: 200 OK and 404 Not Found propstat status groups.
        - RFC 5397 Section 3: DAV:current-user-principal.
        - RFC 4791 Section 5.2.3: CALDAV:supported-calendar-component-set.
        - RFC 4791 Section 6.2.1: CALDAV:calendar-home-set.
    """
    resp = ET.SubElement(root, qname(DAV, "response"))
    ET.SubElement(resp, qname(DAV, "href")).text = target.href

    if requested_props is None:
        default_props = [
            (DAV, DavProp.RESOURCETYPE),
            (DAV, DavProp.DISPLAYNAME),
            (DAV, DavProp.CURRENT_USER_PRINCIPAL),
            (CALDAV, CalDavProp.CALENDAR_HOME_SET),
        ]
        if target.kind == ResourceKind.CALENDAR:
            default_props.append((CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET))
            default_props.append((DAV, DavProp.SUPPORTED_REPORT_SET))
            default_props.append((DAV, DavProp.SYNC_TOKEN))
            default_props.append((CALSERVER, CalServerProp.GETCTAG))
        if target.etag:
            default_props.append((DAV, DavProp.GETETAG))

        supported_elems = [
            elem
            for ns, tag in default_props
            if (elem := create_property_element(ns, tag, target)) is not None
        ]
        _append_propstat(resp, supported_elems, "HTTP/1.1 200 OK")
    else:
        supported_elems: list[ET.Element] = []
        unsupported_elems: list[ET.Element] = []

        for ns, tag in requested_props:
            elem = create_property_element(ns, tag, target)
            if elem is not None:
                supported_elems.append(elem)
            else:
                unsupported_elems.append(ET.Element(qname(ns, tag)))

        _append_propstat(resp, supported_elems, "HTTP/1.1 200 OK")
        _append_propstat(resp, unsupported_elems, "HTTP/1.1 404 Not Found")


def parse_multistatus_xml(xml_bytes: bytes) -> list[PropfindItem]:
    """Parse a WebDAV <DAV:multistatus> XML response body into Python dataclasses.

    RFC Reference:
        - RFC 4918 Section 13: Multi-Status Response.
        - RFC 4918 Section 14.16: DAV:getetag.

    Args:
        xml_bytes: Raw XML response byte payload.

    Returns:
        List of PropfindItem objects representing parsed resources and property status blocks.
    """
    if not xml_bytes or not xml_bytes.strip():
        return []

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        _LOGGER.debug("Failed to parse XML response", exc_info=True)
        return []
    items: list[PropfindItem] = []

    for resp_elem in root:
        if strip_ns(resp_elem.tag) != "response":
            continue

        href = ""
        propstats: list[Propstat] = []

        for child in resp_elem:
            tag_name = strip_ns(child.tag)
            if tag_name == "href" and child.text:
                href = child.text.strip()
            elif tag_name == "propstat":
                status_code = 200
                parsed_props: dict[str, Any] = {}

                for ps_child in child:
                    ps_tag = strip_ns(ps_child.tag)
                    if ps_tag == "status" and ps_child.text:
                        status_parts = ps_child.text.strip().split()
                        if len(status_parts) >= 2 and status_parts[1].isdigit():
                            status_code = int(status_parts[1])
                    elif ps_tag == "prop":
                        for prop in ps_child:
                            prop_name = strip_ns(prop.tag)
                            if prop_name == "resourcetype":
                                for rt_child in prop:
                                    rt_tag = strip_ns(rt_child.tag)
                                    if rt_tag == "collection":
                                        parsed_props["is_collection"] = True
                                    elif rt_tag == "calendar" or (
                                        rt_child.tag.startswith(f"{{{CALDAV}}}")
                                        and rt_tag == "calendar"
                                    ):
                                        parsed_props["is_calendar"] = True
                            elif prop_name == "getetag" and prop.text:
                                parsed_props["getetag"] = prop.text.strip()
                            elif prop_name == "displayname" and prop.text:
                                parsed_props["displayname"] = prop.text.strip()
                            else:
                                parsed_props[prop_name] = (
                                    prop.text.strip() if prop.text else ""
                                )

                propstats.append(
                    Propstat(status_code=status_code, properties=parsed_props)
                )

        if href:
            items.append(PropfindItem(href=href, propstats=propstats))

    return items


def _append_supported_privilege(parent: ET.Element, node: SupportedPrivilege) -> None:
    """Recursively serialize a SupportedPrivilege node (RFC 3744 §5.3)."""
    sp = ET.SubElement(parent, qname(DAV, "supported-privilege"))
    priv = ET.SubElement(sp, qname(DAV, "privilege"))
    ET.SubElement(priv, qname(node.tag.namespace, node.tag.name))
    if node.abstract:
        ET.SubElement(sp, qname(DAV, "abstract"))
    desc = ET.SubElement(
        sp, qname(DAV, "description"), attrib={qname(XML_NS, "lang"): "en"}
    )
    desc.text = node.description
    for child in node.children:
        _append_supported_privilege(sp, child)


def _build_optional_href_element(name: str, href: str) -> ET.Element:
    """Serialize an optional-href DAV element such as DAV:owner or DAV:group (RFC 3744 §5.1/§5.2)."""
    elem = ET.Element(qname(DAV, name))
    if href:
        ET.SubElement(elem, qname(DAV, "href")).text = href
    return elem


def _build_supported_privilege_set_element(
    nodes: Sequence[SupportedPrivilege],
) -> ET.Element:
    """Serialize `<DAV:supported-privilege-set>` (RFC 3744 §5.3)."""
    sps = ET.Element(qname(DAV, DavProp.SUPPORTED_PRIVILEGE_SET))
    for node in nodes:
        _append_supported_privilege(sps, node)
    return sps


def _build_current_user_privilege_set_element(
    priv_tags: Sequence[PropertyTag],
) -> ET.Element:
    """Serialize `<DAV:current-user-privilege-set>` with separate `<DAV:privilege>` elements (RFC 3744 §5.4)."""
    cups = ET.Element(qname(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET))
    for p_tag in priv_tags:
        priv = ET.SubElement(cups, qname(DAV, "privilege"))
        ET.SubElement(priv, qname(p_tag.namespace, p_tag.name))
    return cups


def _append_ace_principal(ace_elem: ET.Element, ace: AccessControlEntry) -> None:
    """Append `<DAV:principal>` (optionally wrapped in `<DAV:invert>`) to `ace_elem`."""
    container = (
        ET.SubElement(ace_elem, qname(DAV, "invert")) if ace.invert else ace_elem
    )
    principal = ET.SubElement(container, qname(DAV, "principal"))
    if ace.principal_kind == PrincipalMatchKind.HREF and ace.principal_href:
        ET.SubElement(principal, qname(DAV, "href")).text = ace.principal_href
    elif ace.principal_kind == PrincipalMatchKind.PROPERTY and ace.principal_property:
        prop_elem = ET.SubElement(principal, qname(DAV, "property"))
        ET.SubElement(
            prop_elem,
            qname(ace.principal_property.namespace, ace.principal_property.name),
        )
    else:
        ET.SubElement(principal, qname(DAV, ace.principal_kind.value))


def _build_acl_element(aces: Sequence[AccessControlEntry]) -> ET.Element:
    """Serialize `<DAV:acl>` from AccessControlEntry items (RFC 3744 §5.5)."""
    acl = ET.Element(qname(DAV, DavProp.ACL))
    for ace in aces:
        ace_elem = ET.SubElement(acl, qname(DAV, "ace"))
        _append_ace_principal(ace_elem, ace)
        action_tag = "grant" if ace.grant else "deny"
        action_elem = ET.SubElement(ace_elem, qname(DAV, action_tag))
        for p_tag in ace.grant or ace.deny:
            priv = ET.SubElement(action_elem, qname(DAV, "privilege"))
            ET.SubElement(priv, qname(p_tag.namespace, p_tag.name))
        if ace.protected:
            ET.SubElement(ace_elem, qname(DAV, "protected"))
        if ace.inherited_href:
            inherited_elem = ET.SubElement(ace_elem, qname(DAV, "inherited"))
            ET.SubElement(inherited_elem, qname(DAV, "href")).text = ace.inherited_href
    return acl


def _build_acl_restrictions_element(restrictions: Sequence[str]) -> ET.Element:
    """Serialize `<DAV:acl-restrictions>` (RFC 3744 §5.6)."""
    restr = ET.Element(qname(DAV, DavProp.ACL_RESTRICTIONS))
    for r_name in restrictions:
        ET.SubElement(restr, qname(DAV, r_name))
    return restr


def _build_href_list_element(name: str, hrefs: Sequence[str]) -> ET.Element:
    """Serialize a DAV property containing zero or more `<DAV:href>` children."""
    container = ET.Element(qname(DAV, name))
    for href in hrefs:
        ET.SubElement(container, qname(DAV, "href")).text = href
    return container


_DAV_ACL_BUILDERS: dict[str, Callable[[Any], ET.Element]] = {
    DavProp.OWNER: lambda v: _build_optional_href_element(DavProp.OWNER, v),
    DavProp.GROUP: lambda v: _build_optional_href_element(DavProp.GROUP, v),
    DavProp.SUPPORTED_PRIVILEGE_SET: _build_supported_privilege_set_element,
    DavProp.CURRENT_USER_PRIVILEGE_SET: _build_current_user_privilege_set_element,
    DavProp.ACL: _build_acl_element,
    DavProp.ACL_RESTRICTIONS: _build_acl_restrictions_element,
    DavProp.INHERITED_ACL_SET: lambda v: _build_href_list_element(
        DavProp.INHERITED_ACL_SET, v
    ),
    DavProp.PRINCIPAL_COLLECTION_SET: lambda v: _build_href_list_element(
        DavProp.PRINCIPAL_COLLECTION_SET, v
    ),
}


def _build_dav_acl_property(name: str, val: Any) -> ET.Element | None:
    """Build RFC 3744 Section 5 ACL property XML elements."""
    builder = _DAV_ACL_BUILDERS.get(name)
    return builder(val) if builder is not None else None


def _build_dav_property(name: str, val: Any) -> ET.Element | None:
    if (acl_elem := _build_dav_acl_property(name, val)) is not None:
        return acl_elem

    if name == DavProp.RESOURCETYPE:
        rt = ET.Element(qname(DAV, DavProp.RESOURCETYPE))
        if "collection" in val:
            ET.SubElement(rt, qname(DAV, "collection"))
        if "principal" in val:
            ET.SubElement(rt, qname(DAV, "principal"))
        if "calendar" in val:
            ET.SubElement(rt, qname(CALDAV, "calendar"))
        return rt

    if name == DavProp.GETETAG:
        etag_elem = ET.Element(qname(DAV, DavProp.GETETAG))
        clean_val = val.strip('"')
        etag_elem.text = f'"{clean_val}"'
        return etag_elem

    if name in (DavProp.CURRENT_USER_PRINCIPAL, DavProp.PRINCIPAL_URL):
        elem = ET.Element(qname(DAV, name))
        ET.SubElement(elem, qname(DAV, "href")).text = val
        return elem

    if name == DavProp.SUPPORTED_REPORT_SET:
        srs = ET.Element(qname(DAV, DavProp.SUPPORTED_REPORT_SET))
        for r_tag in val:
            sr = ET.SubElement(srs, qname(DAV, "supported-report"))
            rep = ET.SubElement(sr, qname(DAV, "report"))
            ET.SubElement(rep, qname(r_tag.namespace, r_tag.name))
        return srs

    if name == DavProp.SYNC_TOKEN:
        st = ET.Element(qname(DAV, DavProp.SYNC_TOKEN))
        st.text = val
        return st

    if name == DavProp.DISPLAYNAME:
        dn = ET.Element(qname(DAV, DavProp.DISPLAYNAME))
        dn.text = val
        return dn
    return None


def _build_caldav_property(name: str, val: Any) -> ET.Element | None:
    if name in (CalDavProp.CALENDAR_HOME_SET, CalDavProp.CALENDAR_USER_ADDRESS_SET):
        elem = ET.Element(qname(CALDAV, name))
        ET.SubElement(elem, qname(DAV, "href")).text = val
        return elem

    if name == CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET:
        sccs = ET.Element(qname(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET))
        for comp in val:
            ET.SubElement(sccs, qname(CALDAV, "comp"), attrib={"name": comp})
        return sccs

    if name == CalDavProp.MAX_RESOURCE_SIZE:
        mrs = ET.Element(qname(CALDAV, CalDavProp.MAX_RESOURCE_SIZE))
        mrs.text = str(val)
        return mrs
    return None


def _build_resolved_property_element(tag: PropertyTag, val: Any) -> ET.Element | None:
    """Helper to construct an XML element for a given PropertyTag and its resolved value."""
    if isinstance(val, str) and val.startswith(XML_INFOSET_PREFIX):
        raw_xml = val[len(XML_INFOSET_PREFIX) :]
        try:
            return ET.fromstring(raw_xml)
        except ET.ParseError:
            _LOGGER.warning("Malformed XML Infoset payload for %s", tag)
            val = raw_xml

    ns = tag.namespace
    name = tag.name

    if ns == DAV:
        elem = _build_dav_property(name, val)
        if elem is not None:
            return elem
    elif ns == CALDAV:
        elem = _build_caldav_property(name, val)
        if elem is not None:
            return elem
    elif ns == CALSERVER:
        if name == CalServerProp.GETCTAG:
            ctag_elem = ET.Element(qname(CALSERVER, CalServerProp.GETCTAG))
            ctag_elem.text = val
            return ctag_elem

    # Fallback to a simple text element
    elem = ET.Element(qname(ns, name))
    elem.text = str(val)
    return elem


def build_propfind_response_xml(multistatus: WebDavMultiStatus) -> bytes:
    """Build a WebDAV <DAV:multistatus> XML response body from a WebDavMultiStatus IR object.

    Args:
        multistatus: The WebDavMultiStatus domain model containing resource statuses.

    Returns:
        Encoded UTF-8 XML byte string representation of the Multi-Status response.
    """
    root = ET.Element(qname(DAV, "multistatus"))
    for response_ir in multistatus.responses:
        resp = ET.SubElement(root, qname(DAV, "response"))
        ET.SubElement(resp, qname(DAV, "href")).text = response_ir.href

        for block in response_ir.propstats:
            status_text = f"HTTP/1.1 {block.status_code} "
            if block.status_code == 200:
                status_text += "OK"
            else:
                status_text += "Not Found"

            propstat = ET.SubElement(resp, qname(DAV, "propstat"))
            prop_elem = ET.SubElement(propstat, qname(DAV, "prop"))

            for tag, val in block.properties.items():
                if block.status_code == 200:
                    elem = _build_resolved_property_element(tag, val)
                else:
                    elem = ET.Element(qname(tag.namespace, tag.name))

                if elem is not None:
                    prop_elem.append(elem)

            status = ET.SubElement(propstat, qname(DAV, "status"))
            status.text = status_text

    return ET.tostring(root, encoding="utf-8", xml_declaration=True)
