"""XML serializer and parser for RFC 4918 §16 `<DAV:error>` precondition/postcondition bodies."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.webdav.protocol import DavError, DavTag
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    append_href,
    format_http_status,
    parse_clark_tag,
    parse_http_status,
    parse_xml_tolerant,
    qname_tag,
    serialize_xml,
)
from icaldav.webdav.xml.multistatus import parse_multistatus
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_ERROR,
    DAV_HREF,
    DAV_MULTISTATUS,
    DAV_RESPONSE,
    DAV_STATUS,
    qname,
)

DAV_VALID_SYNC_TOKEN = PropertyTag(DAV, DavError.VALID_SYNC_TOKEN)
"""RFC 6578 §3.2 precondition tag indicating an invalid or expired sync token."""

DAV_SUPPORTED_REPORT = PropertyTag(DAV, DavError.SUPPORTED_REPORT)
"""RFC 3253 / RFC 6578 precondition tag indicating an unsupported REPORT type."""

DAV_NEED_PRIVILEGES = PropertyTag(DAV, DavError.NEED_PRIVILEGES)
"""RFC 3744 §7.1.1 precondition tag indicating insufficient ACL privileges."""

_DAV_NEED_PRIVILEGES = qname(DAV, DavError.NEED_PRIVILEGES)
_DAV_LOCK_TOKEN_SUBMITTED = qname(DAV, DavError.LOCK_TOKEN_SUBMITTED)
_DAV_RESOURCE = qname(DAV, DavTag.RESOURCE)
_DAV_PRIVILEGE = qname(DAV, DavTag.PRIVILEGE)


@dataclass(frozen=True)
class DavErrorCondition:
    """Parsed direct child element of an RFC 4918 §16 `<DAV:error>` body."""

    tag: PropertyTag
    hrefs: tuple[str, ...] = ()


def build_dav_error_xml(
    namespace: str,
    local_name: str,
    *,
    href: str | None = None,
    base_path: str = "",
) -> bytes:
    """Build an RFC 4918 §16 `<D:error>` XML response body."""
    root = ET.Element(DAV_ERROR)
    cond = ET.SubElement(root, qname(namespace, local_name))
    if href is not None:
        append_href(cond, href, base_path=base_path)
    return serialize_xml(root)


def _build_need_privileges_element(
    requirements: Sequence[tuple[str, PropertyTag]],
    *,
    base_path: str = "",
) -> ET.Element:
    need_privs = ET.Element(_DAV_NEED_PRIVILEGES)
    for href, priv in requirements:
        res_el = ET.SubElement(need_privs, _DAV_RESOURCE)
        append_href(res_el, href, base_path=base_path)
        priv_el = ET.SubElement(res_el, _DAV_PRIVILEGE)
        ET.SubElement(priv_el, qname_tag(priv))
    return need_privs


def _build_lock_token_submitted_element(
    hrefs: Sequence[str], *, base_path: str = ""
) -> ET.Element:
    if not hrefs:
        raise ValueError("DAV:lock-token-submitted requires at least one href")
    lts = ET.Element(_DAV_LOCK_TOKEN_SUBMITTED)
    for href in hrefs:
        append_href(lts, href, base_path=base_path)
    return lts


def build_need_privileges_xml(
    requirements: Sequence[tuple[str, PropertyTag]],
    *,
    base_path: str = "",
) -> bytes:
    """Build an RFC 3744 §7.1.1 `<DAV:error><DAV:need-privileges>` response body."""
    root = ET.Element(DAV_ERROR)
    root.append(_build_need_privileges_element(requirements, base_path=base_path))
    return serialize_xml(root)


def build_lock_token_submitted_xml(
    hrefs: Sequence[str], *, base_path: str = ""
) -> bytes:
    """Build an RFC 4918 §16 `<DAV:error><DAV:lock-token-submitted>` response body."""
    root = ET.Element(DAV_ERROR)
    root.append(_build_lock_token_submitted_element(hrefs, base_path=base_path))
    return serialize_xml(root)


@dataclass(frozen=True)
class MultiStatusErrorEntry:
    """Single `<DAV:response>` error entry for a 207 Multi-Status failure."""

    href: str
    status_code: int
    lock_token_hrefs: tuple[str, ...] = ()
    need_privileges: tuple[tuple[str, PropertyTag], ...] = ()


def build_error_multistatus_xml(
    entries: Sequence[MultiStatusErrorEntry],
    *,
    base_path: str = "",
) -> bytes:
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
        append_href(resp_el, entry.href, base_path=base_path)
        ET.SubElement(resp_el, DAV_STATUS).text = format_http_status(entry.status_code)
        if entry.lock_token_hrefs:
            err_el = ET.SubElement(resp_el, DAV_ERROR)
            err_el.append(
                _build_lock_token_submitted_element(
                    entry.lock_token_hrefs, base_path=base_path
                )
            )
        elif entry.need_privileges:
            err_el = ET.SubElement(resp_el, DAV_ERROR)
            err_el.append(
                _build_need_privileges_element(
                    entry.need_privileges, base_path=base_path
                )
            )
    return serialize_xml(root)


def _extract_condition_hrefs(elem: ET.Element, tag: PropertyTag) -> tuple[str, ...]:
    """Extract non-empty `<DAV:href>` values directly inside `elem` or `<DAV:resource>`."""
    candidates = [
        nested
        for child in elem
        for nested in (
            child
            if tag == DAV_NEED_PRIVILEGES and child.tag == _DAV_RESOURCE
            else (child,)
        )
        if nested.tag == DAV_HREF
    ]
    return tuple(text for el in candidates if (text := (el.text or "").strip()))


@dataclass(frozen=True)
class MultiStatusErrorItem:
    """Parsed `<DAV:response>` entry from a 207 Multi-Status error body (RFC 4918 §14.24)."""

    href: str
    status: int
    conditions: tuple[DavErrorCondition, ...] = ()


def _parse_error_element(error_elem: ET.Element) -> tuple[DavErrorCondition, ...]:
    """Parse direct Clark-notation child conditions from a `<DAV:error>` element."""
    conditions: list[DavErrorCondition] = []
    for child in error_elem:
        try:
            tag = parse_clark_tag(child.tag)
        except ValueError:
            continue
        conditions.append(
            DavErrorCondition(tag=tag, hrefs=_extract_condition_hrefs(child, tag))
        )
    return tuple(conditions)


def _looks_like_xml(xml_bytes: bytes) -> bool:
    """Return True if `xml_bytes` begins with `<` or a UTF-8/UTF-16 BOM."""
    stripped = xml_bytes.lstrip()
    return bool(stripped) and stripped.startswith(
        (b"<", b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")
    )


def parse_dav_error(xml_bytes: bytes) -> tuple[DavErrorCondition, ...]:
    """Parse direct child condition elements and associated `<DAV:href>` values from `<DAV:error>`.

    Returns an empty tuple if the payload is empty, non-XML, malformed, unsafe,
    or does not have a `{DAV:}error` root element. Unqualified child tags are skipped.
    """
    # Avoid expat parse errors and DEBUG tracebacks on routine plain-text error bodies.
    if not _looks_like_xml(xml_bytes):
        return ()
    root = parse_xml_tolerant(xml_bytes, expected_root=DAV_ERROR)
    if root is None:
        return ()
    return _parse_error_element(root)


def parse_error_multistatus(xml_bytes: bytes) -> tuple[MultiStatusErrorItem, ...]:
    """Parse per-href error entries from a 207 Multi-Status `<DAV:multistatus>` body.

    Returns an empty tuple if the payload is empty, non-XML, malformed, unsafe, or
    does not have a `{DAV:}multistatus` root element. Grouped RFC 4918 §14.24
    responses carrying multiple `<DAV:href>` elements emit one entry per href,
    keeping the direct `<DAV:status>` code (or `0` when absent, malformed, or
    duplicated) and any conditions inside `<DAV:error>`.
    """
    if not _looks_like_xml(xml_bytes):
        return ()
    multistatus = parse_multistatus(xml_bytes)
    items: list[MultiStatusErrorItem] = []
    for resp in multistatus.responses:
        status = (
            parse_http_status(resp.status_texts[0], default=0)
            if len(resp.status_texts) == 1
            else 0
        )
        conditions = tuple(
            condition
            for err_elem in resp.errors
            for condition in _parse_error_element(err_elem)
        )
        hrefs = resp.hrefs if resp.hrefs else (("",) if status or conditions else ())
        for href in hrefs:
            items.append(
                MultiStatusErrorItem(
                    href=href,
                    status=status,
                    conditions=conditions,
                )
            )
    return tuple(items)


def parse_dav_error_conditions(xml_bytes: bytes) -> tuple[PropertyTag, ...]:
    """Extract direct child Clark-notation condition tags from a `<DAV:error>` body.

    Returns an empty tuple if the payload is empty, non-XML, malformed, unsafe,
    or does not have a `{DAV:}error` root element. Unqualified child tags are skipped.
    """
    return tuple(condition.tag for condition in parse_dav_error(xml_bytes))
