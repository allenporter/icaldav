"""XML serializer for RFC 4918 §16 `<DAV:error>` precondition/postcondition bodies."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence

from icaldav.store.types import PropertyTag
from icaldav.xml.codec import qname_tag, serialize_xml
from icaldav.xml.namespaces import DAV, DAV_ERROR, DAV_HREF, qname

_DAV_NEED_PRIVILEGES = qname(DAV, "need-privileges")
_DAV_LOCK_TOKEN_SUBMITTED = qname(DAV, "lock-token-submitted")
_DAV_RESOURCE = qname(DAV, "resource")
_DAV_PRIVILEGE = qname(DAV, "privilege")


def build_dav_error_xml(
    namespace: str,
    local_name: str,
    *,
    href: str | None = None,
) -> bytes:
    """Build an RFC 4918 §16 `<D:error>` XML response body.

    Example:
        `<d:error xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">`
        `<c:no-uid-conflict><d:href>/work/e1.ics</d:href></c:no-uid-conflict>`
        `</d:error>`
    """
    root = ET.Element(DAV_ERROR)
    cond = ET.SubElement(root, qname(namespace, local_name))
    if href is not None:
        ET.SubElement(cond, DAV_HREF).text = href
    return serialize_xml(root)


def build_need_privileges_xml(
    requirements: Sequence[tuple[str, PropertyTag]],
) -> bytes:
    """Build an RFC 3744 §7.1.1 `<DAV:error><DAV:need-privileges>` response body."""
    root = ET.Element(DAV_ERROR)
    need_privs = ET.SubElement(root, _DAV_NEED_PRIVILEGES)
    for href, priv in requirements:
        res_el = ET.SubElement(need_privs, _DAV_RESOURCE)
        ET.SubElement(res_el, DAV_HREF).text = href
        priv_el = ET.SubElement(res_el, _DAV_PRIVILEGE)
        ET.SubElement(priv_el, qname_tag(priv))
    return serialize_xml(root)


def build_lock_token_submitted_xml(hrefs: Sequence[str]) -> bytes:
    """Build an RFC 4918 §16 `<DAV:error><DAV:lock-token-submitted>` response body."""
    if not hrefs:
        raise ValueError("DAV:lock-token-submitted requires at least one href")
    root = ET.Element(DAV_ERROR)
    lts = ET.SubElement(root, _DAV_LOCK_TOKEN_SUBMITTED)
    for href in hrefs:
        ET.SubElement(lts, DAV_HREF).text = href
    return serialize_xml(root)
