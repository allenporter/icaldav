"""XML serializer and parser for RFC 4918 §16 `<DAV:error>` precondition/postcondition bodies."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.webdav.protocol import DAV, DavError, DavTag, qname
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    parse_clark_tag,
    parse_http_status,
    parse_xml_tolerant,
    qname_tag,
    serialize_xml,
)
from icaldav.webdav.xml.dom import Ns, el, href_el
from icaldav.webdav.xml.multistatus import (
    build_multistatus_xml,
    build_response_element,
    parse_multistatus,
)
from icaldav.webdav.xml.namespaces import DAV_ERROR, DAV_HREF

_D = Ns(DAV)

DAV_VALID_SYNC_TOKEN = PropertyTag(DAV, DavError.VALID_SYNC_TOKEN)
"""RFC 6578 §3.2 precondition tag indicating an invalid or expired sync token."""

DAV_SUPPORTED_REPORT = PropertyTag(DAV, DavError.SUPPORTED_REPORT)
"""RFC 3253 / RFC 6578 precondition tag indicating an unsupported REPORT type."""

DAV_NEED_PRIVILEGES = PropertyTag(DAV, DavError.NEED_PRIVILEGES)
"""RFC 3744 §7.1.1 precondition tag indicating insufficient ACL privileges."""


@dataclass(frozen=True)
class DavErrorCondition:
    """Parsed direct child element of an RFC 4918 §16 `<DAV:error>` body."""

    tag: PropertyTag
    hrefs: tuple[str, ...] = ()


@dataclass(frozen=True)
class MultiStatusErrorEntry:
    """Single `<DAV:response>` error entry for a 207 Multi-Status failure."""

    href: str
    status_code: int
    lock_token_hrefs: tuple[str, ...] = ()
    need_privileges: tuple[tuple[str, PropertyTag], ...] = ()


@dataclass(frozen=True)
class MultiStatusErrorItem:
    """Parsed `<DAV:response>` entry from a 207 Multi-Status error body (RFC 4918 §14.24)."""

    href: str
    status: int
    conditions: tuple[DavErrorCondition, ...] = ()


def build_dav_error_xml(
    namespace: str,
    local_name: str,
    *,
    href: str | None = None,
    base_path: str = "",
) -> bytes:
    """Build an RFC 4918 §16 `<D:error>` XML response body."""
    cond = el(
        qname(namespace, local_name),
        href_el(href, base_path=base_path) if href is not None else None,
    )
    return serialize_xml(el(DAV_ERROR, cond))


def _build_need_privileges_element(
    requirements: Sequence[tuple[str, PropertyTag]], *, base_path: str = ""
) -> ET.Element:
    return el(
        _D(DavError.NEED_PRIVILEGES),
        *(
            el(
                _D(DavTag.RESOURCE),
                href_el(href, base_path=base_path),
                el(_D(DavTag.PRIVILEGE), el(qname_tag(priv))),
            )
            for href, priv in requirements
        ),
    )


def _build_lock_token_submitted_element(
    hrefs: Sequence[str], *, base_path: str = ""
) -> ET.Element:
    if not hrefs:
        raise ValueError("DAV:lock-token-submitted requires at least one href")
    return el(
        _D(DavError.LOCK_TOKEN_SUBMITTED),
        *(href_el(h, base_path=base_path) for h in hrefs),
    )


def build_need_privileges_xml(
    requirements: Sequence[tuple[str, PropertyTag]], *, base_path: str = ""
) -> bytes:
    """Build an RFC 3744 §7.1.1 `<DAV:error><DAV:need-privileges>` response body."""
    return serialize_xml(
        el(DAV_ERROR, _build_need_privileges_element(requirements, base_path=base_path))
    )


def build_lock_token_submitted_xml(
    hrefs: Sequence[str], *, base_path: str = ""
) -> bytes:
    """Build an RFC 4918 §16 `<DAV:error><DAV:lock-token-submitted>` response body."""
    return serialize_xml(
        el(DAV_ERROR, _build_lock_token_submitted_element(hrefs, base_path=base_path))
    )


def build_error_multistatus_xml(
    entries: Sequence[MultiStatusErrorEntry], *, base_path: str = ""
) -> bytes:
    """Build a `<DAV:multistatus>` XML body reporting per-href failures (RFC 4918 §14.24)."""
    if not entries:
        raise ValueError("Multi-Status error response requires at least one entry")
    seen: set[str] = set()
    responses: list[ET.Element] = []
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
        error_child = (
            _build_lock_token_submitted_element(
                entry.lock_token_hrefs, base_path=base_path
            )
            if entry.lock_token_hrefs
            else _build_need_privileges_element(
                entry.need_privileges, base_path=base_path
            )
            if entry.need_privileges
            else None
        )
        responses.append(
            build_response_element(
                entry.href,
                status_code=entry.status_code,
                error_child=error_child,
                base_path=base_path,
            )
        )
    return build_multistatus_xml(responses)


def _extract_condition_hrefs(elem: ET.Element, tag: PropertyTag) -> tuple[str, ...]:
    """Extract non-empty `<DAV:href>` values directly inside `elem` or `<DAV:resource>`."""
    res_tag = _D(DavTag.RESOURCE)
    candidates = [
        nested
        for child in elem
        for nested in (
            child if tag == DAV_NEED_PRIVILEGES and child.tag == res_tag else (child,)
        )
        if nested.tag == DAV_HREF
    ]
    return tuple(text for node in candidates if (text := (node.text or "").strip()))


def parse_error_element(error_elem: ET.Element) -> tuple[DavErrorCondition, ...]:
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


def looks_like_xml(xml_bytes: bytes) -> bool:
    """Return True if `xml_bytes` starts with `<` or a UTF-8/UTF-16 BOM after whitespace."""
    stripped = xml_bytes.lstrip()
    return bool(stripped) and stripped.startswith(
        (b"<", b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")
    )


def parse_dav_error(xml_bytes: bytes) -> tuple[DavErrorCondition, ...]:
    """Parse direct child condition elements and `<DAV:href>` values from `<DAV:error>`."""
    if not looks_like_xml(xml_bytes):
        return ()
    root = parse_xml_tolerant(xml_bytes, expected_root=DAV_ERROR)
    return parse_error_element(root) if root is not None else ()


def parse_error_multistatus(xml_bytes: bytes) -> tuple[MultiStatusErrorItem, ...]:
    """Parse per-href error entries from a 207 Multi-Status `<DAV:multistatus>` body."""
    if not looks_like_xml(xml_bytes):
        return ()
    # HTTP 207 on COPY/MOVE already signals failure, so preserve WebDavMultiStatusError
    # even when the error body itself cannot be parsed as `<DAV:multistatus>`.
    try:
        multistatus = parse_multistatus(xml_bytes)
    except ValueError:
        return ()
    items: list[MultiStatusErrorItem] = []
    for resp in multistatus.responses:
        status = (
            parse_http_status(resp.status_texts[0], default=0)
            if len(resp.status_texts) == 1
            else 0
        )
        conditions = tuple(
            cond for err_el in resp.errors for cond in parse_error_element(err_el)
        )
        hrefs = resp.hrefs or (("",) if status or conditions else ())
        items.extend(
            MultiStatusErrorItem(href=h, status=status, conditions=conditions)
            for h in hrefs
        )
    return tuple(items)


def parse_dav_error_conditions(xml_bytes: bytes) -> tuple[PropertyTag, ...]:
    """Extract direct child Clark-notation condition tags from a `<DAV:error>` body."""
    return tuple(condition.tag for condition in parse_dav_error(xml_bytes))
