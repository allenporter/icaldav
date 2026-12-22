"""XML serializer for RFC 4918 §16 `<DAV:error>` precondition/postcondition bodies."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence

from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import DAV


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
    root = ET.Element(f"{{{DAV}}}error")
    cond = ET.SubElement(root, f"{{{namespace}}}{local_name}")
    if href is not None:
        href_el = ET.SubElement(cond, f"{{{DAV}}}href")
        href_el.text = href
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def build_need_privileges_xml(
    requirements: Sequence[tuple[str, PropertyTag]],
) -> bytes:
    """Build an RFC 3744 §7.1.1 `<DAV:error><DAV:need-privileges>` response body."""
    root = ET.Element(f"{{{DAV}}}error")
    need_privs = ET.SubElement(root, f"{{{DAV}}}need-privileges")
    for href, priv in requirements:
        res_el = ET.SubElement(need_privs, f"{{{DAV}}}resource")
        href_el = ET.SubElement(res_el, f"{{{DAV}}}href")
        href_el.text = href
        priv_el = ET.SubElement(res_el, f"{{{DAV}}}privilege")
        ET.SubElement(priv_el, f"{{{priv.namespace}}}{priv.name}")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)
