"""Shared low-level `<DAV:multistatus>` XML parser (RFC 4918 §14.16, §14.22, §14.24)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.webdav.xml.codec import (
    append_href,
    effective_xml_lang,
    format_http_status,
    parse_http_status,
    parse_xml,
    parse_xml_tolerant,
    serialize_xml,
)
from icaldav.webdav.xml.namespaces import (
    DAV_ERROR,
    DAV_HREF,
    DAV_MULTISTATUS,
    DAV_PROP,
    DAV_PROPSTAT,
    DAV_RESPONSE,
    DAV_STATUS,
    DAV_SYNC_TOKEN,
)


@dataclass(frozen=True)
class RawPropstat:
    """Parsed `<DAV:propstat>` block retaining raw `<DAV:status>` texts and `<DAV:prop>` elements."""

    status_texts: tuple[str | None, ...]
    props: tuple[ET.Element, ...]
    xml_lang: str | None = None

    def status_code(self, *, default: int) -> int:
        """Return the HTTP status code for this propstat, or 0 if duplicate `<DAV:status>` elements exist."""
        if len(self.status_texts) > 1:
            return 0
        if not self.status_texts:
            return default
        return parse_http_status(self.status_texts[0], default=default)


@dataclass(frozen=True)
class RawMultiStatusResponse:
    """Parsed `<DAV:response>` entry preserving hrefs, propstats, and direct statuses."""

    hrefs: tuple[str, ...]
    propstats: tuple[RawPropstat, ...]
    status_texts: tuple[str | None, ...]
    xml_lang: str | None = None
    errors: tuple[ET.Element, ...] = ()

    @property
    def href(self) -> str:
        """Return the last non-empty stripped `<DAV:href>`, or empty string if absent."""
        return self.hrefs[-1] if self.hrefs else ""


@dataclass(frozen=True)
class RawMultiStatus:
    """Parsed `<DAV:multistatus>` document preserving responses and optional `<DAV:sync-token>`."""

    responses: tuple[RawMultiStatusResponse, ...]
    sync_token: str | None = None
    xml_lang: str | None = None


def _parse_raw_propstat(
    propstat_elem: ET.Element, inherited_lang: str | None
) -> RawPropstat:
    """Collect `<DAV:status>` texts and `<DAV:prop>` elements without dropping empty statuses."""
    status_texts: list[str | None] = []
    props: list[ET.Element] = []
    for child in propstat_elem:
        if child.tag == DAV_STATUS:
            status_texts.append(child.text if len(child) == 0 else None)
        elif child.tag == DAV_PROP:
            props.append(child)
    return RawPropstat(
        status_texts=tuple(status_texts),
        props=tuple(props),
        xml_lang=effective_xml_lang(propstat_elem, inherited_lang),
    )


def _parse_raw_response(
    resp_elem: ET.Element, inherited_lang: str | None
) -> RawMultiStatusResponse:
    """Parse a single `<DAV:response>` element strictly using Clark-notation tags."""
    resp_lang = effective_xml_lang(resp_elem, inherited_lang)
    hrefs: list[str] = []
    propstats: list[RawPropstat] = []
    status_texts: list[str | None] = []
    errors: list[ET.Element] = []
    for child in resp_elem:
        if child.tag == DAV_HREF:
            if len(child) == 0 and child.text and (href := child.text.strip()):
                hrefs.append(href)
        elif child.tag == DAV_PROPSTAT:
            propstats.append(_parse_raw_propstat(child, resp_lang))
        elif child.tag == DAV_STATUS:
            status_texts.append(child.text if len(child) == 0 else None)
        elif child.tag == DAV_ERROR:
            errors.append(child)
    return RawMultiStatusResponse(
        hrefs=tuple(hrefs),
        propstats=tuple(propstats),
        status_texts=tuple(status_texts),
        xml_lang=resp_lang,
        errors=tuple(errors),
    )


def parse_multistatus(xml_bytes: bytes, *, strict: bool = False) -> RawMultiStatus:
    """Parse a `<DAV:multistatus>` XML response body strictly by Clark-notation tags.

    When `strict` is `False` (default), returns an empty `RawMultiStatus` for
    empty, malformed, unsafe, or wrong-root input; when `strict` is `True`,
    raises `ValueError` via `parse_xml`.
    """
    root = (
        parse_xml(xml_bytes, expected_root=DAV_MULTISTATUS)
        if strict
        else parse_xml_tolerant(xml_bytes, expected_root=DAV_MULTISTATUS)
    )
    if root is None:
        return RawMultiStatus(responses=())

    root_lang = effective_xml_lang(root, None)
    responses: list[RawMultiStatusResponse] = []
    sync_token: str | None = None
    for child in root:
        if child.tag == DAV_RESPONSE:
            responses.append(_parse_raw_response(child, root_lang))
        elif (
            child.tag == DAV_SYNC_TOKEN
            and sync_token is None
            and len(child) == 0
            and child.text
        ):
            if token := child.text.strip():
                sync_token = token
    return RawMultiStatus(
        responses=tuple(responses), sync_token=sync_token, xml_lang=root_lang
    )


def build_response_element(
    href: str,
    *,
    status_code: int | None = None,
    error_child: ET.Element | None = None,
    base_path: str = "",
) -> ET.Element:
    """Build a `<DAV:response>` with `<DAV:href>`, optional `<DAV:status>`, and optional `<DAV:error>`."""
    resp_el = ET.Element(DAV_RESPONSE)
    append_href(resp_el, href, base_path=base_path)
    if status_code is not None:
        ET.SubElement(resp_el, DAV_STATUS).text = format_http_status(status_code)
    if error_child is not None:
        err_el = ET.SubElement(resp_el, DAV_ERROR)
        err_el.append(error_child)
    return resp_el


def build_multistatus_xml(
    responses: Sequence[ET.Element],
    *,
    sync_token: str | None = None,
) -> bytes:
    """Serialize `<DAV:multistatus>` containing `responses` and optional `<DAV:sync-token>`."""
    root = ET.Element(DAV_MULTISTATUS)
    root.extend(responses)
    if sync_token is not None:
        ET.SubElement(root, DAV_SYNC_TOKEN).text = sync_token
    return serialize_xml(root)
