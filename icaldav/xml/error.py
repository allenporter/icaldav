"""XML serializer and parser for RFC 4918 §16 `<DAV:error>` precondition/postcondition bodies."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.store.types import PropertyTag
from icaldav.xml.codec import (
    format_http_status,
    parse_clark_tag,
    parse_xml_tolerant,
    qname_tag,
    serialize_xml,
)
from icaldav.xml.namespaces import (
    DAV,
    DAV_ERROR,
    DAV_HREF,
    DAV_MULTISTATUS,
    DAV_RESPONSE,
    DAV_STATUS,
    qname,
)

DAV_VALID_SYNC_TOKEN = PropertyTag(DAV, "valid-sync-token")
"""RFC 6578 §3.2 precondition tag indicating an invalid or expired sync token."""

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


def _build_need_privileges_element(
    requirements: Sequence[tuple[str, PropertyTag]],
) -> ET.Element:
    need_privs = ET.Element(_DAV_NEED_PRIVILEGES)
    for href, priv in requirements:
        res_el = ET.SubElement(need_privs, _DAV_RESOURCE)
        ET.SubElement(res_el, DAV_HREF).text = href
        priv_el = ET.SubElement(res_el, _DAV_PRIVILEGE)
        ET.SubElement(priv_el, qname_tag(priv))
    return need_privs


def _build_lock_token_submitted_element(hrefs: Sequence[str]) -> ET.Element:
    if not hrefs:
        raise ValueError("DAV:lock-token-submitted requires at least one href")
    lts = ET.Element(_DAV_LOCK_TOKEN_SUBMITTED)
    for href in hrefs:
        ET.SubElement(lts, DAV_HREF).text = href
    return lts


def build_need_privileges_xml(
    requirements: Sequence[tuple[str, PropertyTag]],
) -> bytes:
    """Build an RFC 3744 §7.1.1 `<DAV:error><DAV:need-privileges>` response body."""
    root = ET.Element(DAV_ERROR)
    root.append(_build_need_privileges_element(requirements))
    return serialize_xml(root)


def build_lock_token_submitted_xml(hrefs: Sequence[str]) -> bytes:
    """Build an RFC 4918 §16 `<DAV:error><DAV:lock-token-submitted>` response body."""
    root = ET.Element(DAV_ERROR)
    root.append(_build_lock_token_submitted_element(hrefs))
    return serialize_xml(root)


@dataclass(frozen=True)
class MultiStatusErrorEntry:
    """Single `<DAV:response>` error entry for a 207 Multi-Status failure."""

    href: str
    status_code: int
    lock_token_hrefs: tuple[str, ...] = ()
    need_privileges: tuple[tuple[str, PropertyTag], ...] = ()


def build_error_multistatus_xml(entries: Sequence[MultiStatusErrorEntry]) -> bytes:
    """Build a `<DAV:multistatus>` XML body reporting per-href failures (RFC 4918 §14.24)."""
    if not entries:
        raise ValueError("Multi-Status error response requires at least one entry")
    seen: set[str] = set()
    root = ET.Element(DAV_MULTISTATUS)
    for entry in entries:
        if entry.href in seen:
            raise ValueError(
                f"Duplicate <DAV:href> in Multi-Status response: {entry.href!r}"
            )
        seen.add(entry.href)
        if entry.lock_token_hrefs and entry.need_privileges:
            raise ValueError(
                "MultiStatusErrorEntry cannot specify both lock_token_hrefs and need_privileges"
            )
        resp_el = ET.SubElement(root, DAV_RESPONSE)
        ET.SubElement(resp_el, DAV_HREF).text = entry.href
        ET.SubElement(resp_el, DAV_STATUS).text = format_http_status(entry.status_code)
        if entry.lock_token_hrefs:
            err_el = ET.SubElement(resp_el, DAV_ERROR)
            err_el.append(_build_lock_token_submitted_element(entry.lock_token_hrefs))
        elif entry.need_privileges:
            err_el = ET.SubElement(resp_el, DAV_ERROR)
            err_el.append(_build_need_privileges_element(entry.need_privileges))
    return serialize_xml(root)


def parse_dav_error_conditions(xml_bytes: bytes) -> tuple[PropertyTag, ...]:
    """Extract direct child Clark-notation condition tags from a `<DAV:error>` body.

    Returns an empty tuple if the payload is empty, non-XML, malformed, unsafe,
    or does not have a `{DAV:}error` root element. Unqualified child tags are skipped.
    """
    # Avoid expat parse errors and DEBUG tracebacks on routine plain-text error bodies.
    stripped = xml_bytes.lstrip()
    if not stripped or not stripped.startswith(
        (b"<", b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")
    ):
        return ()
    root = parse_xml_tolerant(xml_bytes, expected_root=DAV_ERROR)
    if root is None:
        return ()
    conditions: list[PropertyTag] = []
    for child in root:
        try:
            conditions.append(parse_clark_tag(child.tag))
        except ValueError:
            continue
    return tuple(conditions)
