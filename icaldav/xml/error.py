"""XML serializer for RFC 4918 §16 `<DAV:error>` precondition/postcondition bodies."""

from __future__ import annotations

import xml.etree.ElementTree as ET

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
