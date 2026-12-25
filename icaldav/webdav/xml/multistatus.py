"""Shared low-level `<DAV:multistatus>` XML parser (RFC 4918 §14.16, §14.22, §14.24)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass

from icaldav.webdav.xml.codec import parse_http_status, parse_xml_tolerant
from icaldav.webdav.xml.namespaces import (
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

    @property
    def href(self) -> str:
        """Return the last non-empty stripped `<DAV:href>`, or empty string if absent."""
        return self.hrefs[-1] if self.hrefs else ""


@dataclass(frozen=True)
class RawMultiStatus:
    """Parsed `<DAV:multistatus>` document preserving responses and optional `<DAV:sync-token>`."""

    responses: tuple[RawMultiStatusResponse, ...]
    sync_token: str | None = None


def _parse_raw_propstat(propstat_elem: ET.Element) -> RawPropstat:
    """Collect `<DAV:status>` texts and `<DAV:prop>` elements without dropping empty statuses."""
    status_texts: list[str | None] = []
    props: list[ET.Element] = []
    for child in propstat_elem:
        if child.tag == DAV_STATUS:
            status_texts.append(child.text if len(child) == 0 else None)
        elif child.tag == DAV_PROP:
            props.append(child)
    return RawPropstat(status_texts=tuple(status_texts), props=tuple(props))


def _parse_raw_response(resp_elem: ET.Element) -> RawMultiStatusResponse:
    """Parse a single `<DAV:response>` element strictly using Clark-notation tags."""
    hrefs: list[str] = []
    propstats: list[RawPropstat] = []
    status_texts: list[str | None] = []
    for child in resp_elem:
        if child.tag == DAV_HREF:
            if len(child) == 0 and child.text and (href := child.text.strip()):
                hrefs.append(href)
        elif child.tag == DAV_PROPSTAT:
            propstats.append(_parse_raw_propstat(child))
        elif child.tag == DAV_STATUS:
            status_texts.append(child.text if len(child) == 0 else None)
    return RawMultiStatusResponse(
        hrefs=tuple(hrefs),
        propstats=tuple(propstats),
        status_texts=tuple(status_texts),
    )


def parse_multistatus(xml_bytes: bytes) -> RawMultiStatus:
    """Parse a `<DAV:multistatus>` XML response body strictly by Clark-notation tags.

    Returns an empty `RawMultiStatus` when input is empty, malformed, unsafe, or
    has a root element other than `<DAV:multistatus>`.
    """
    root = parse_xml_tolerant(xml_bytes, expected_root=DAV_MULTISTATUS)
    if root is None:
        return RawMultiStatus(responses=())

    responses: list[RawMultiStatusResponse] = []
    sync_token: str | None = None
    for child in root:
        if child.tag == DAV_RESPONSE:
            responses.append(_parse_raw_response(child))
        elif (
            child.tag == DAV_SYNC_TOKEN
            and sync_token is None
            and len(child) == 0
            and child.text
        ):
            if token := child.text.strip():
                sync_token = token
    return RawMultiStatus(responses=tuple(responses), sync_token=sync_token)
