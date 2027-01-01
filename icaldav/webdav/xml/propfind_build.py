"""WebDAV PROPFIND `<DAV:multistatus>` XML response serialization helpers."""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal

from icaldav.webdav.engine.models import (
    ExpandedPropertyValue,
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
)
from icaldav.webdav.protocol.infoset import is_infoset_value, strip_infoset_prefix
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.acl import build_dav_acl_property
from icaldav.webdav.xml.codec import append_propstat, decode_infoset, qname_tag
from icaldav.webdav.xml.dom import Ns, el, href_el
from icaldav.webdav.xml.lock import build_dav_lock_property
from icaldav.webdav.xml.multistatus import build_multistatus_xml, build_response_element
from icaldav.webdav.xml.namespaces import DAV_HREF, DAV_RESPONSE

type PropertyBuilder = Callable[[PropertyTag, Any], ET.Element | None]

_LOGGER = logging.getLogger(__name__)
_D = Ns(DAV)
_DAV_RESOURCETYPE = _D(DavProp.RESOURCETYPE)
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
_SUPPORTED_SET_SHAPES: dict[str, tuple[DavTag, DavTag]] = {
    DavProp.SUPPORTED_REPORT_SET: (DavTag.SUPPORTED_REPORT, DavTag.REPORT),
    DavProp.SUPPORTED_LIVE_PROPERTY_SET: (
        DavTag.SUPPORTED_LIVE_PROPERTY,
        DavTag.PROP,
    ),
}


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
    """Build a WebDAV `<DAV:multistatus>` XML response body from a `WebDavMultiStatus` IR object."""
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
