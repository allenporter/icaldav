"""Generic RFC 6578 `<DAV:sync-collection>` XML codecs and validation helpers."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass, field

from icaldav.webdav.engine.models import WebDavSyncQuery
from icaldav.webdav.engine.paths import (
    HrefTarget,
    is_deleted_href_allowed,
    matches_target_hrefs,
    parse_href_target,
)
from icaldav.webdav.protocol import SyncLevel
from icaldav.webdav.store.types import PropertyTag, ResourcePath
from icaldav.webdav.xml.codec import (
    append_prop_elements,
    parse_http_status,
    parse_prop_tag_list,
    parse_property_tag,
    parse_xml,
    serialize_xml,
    unquote_etag,
)
from icaldav.webdav.xml.dom import Ns, XmlReader, el
from icaldav.webdav.xml.multistatus import RawMultiStatusResponse, parse_multistatus
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_PROP,
    DAV_SYNC_COLLECTION,
    DAV_SYNC_TOKEN,
    DavProp,
    DavTag,
)

_D = Ns(DAV)
_DAV_SYNC_LEVEL = _D(DavTag.SYNC_LEVEL)
_DAV_LIMIT = _D(DavTag.LIMIT)
_DAV_NRESULTS = _D(DavTag.NRESULTS)
_DAV_GETETAG = _D(DavProp.GETETAG)
_DAV_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)
_ALLOWED_SYNC_CHILDREN = frozenset(
    {DAV_SYNC_TOKEN, _DAV_SYNC_LEVEL, _DAV_LIMIT, DAV_PROP}
)


@dataclass(frozen=True)
class WebDavSyncItem:
    """A changed resource entry returned by an RFC 6578 sync-collection REPORT.

    `etag` holds the unquoted `DAV:getetag` value (preserving weak `W/"..."` form).
    `properties` excludes `DAV:getetag` and maps other property tags (including
    null-namespace dead properties) to their direct character data without stripping
    whitespace.
    """

    href: str
    etag: str
    properties: dict[PropertyTag, str] = field(default_factory=dict)

    @property
    def normalized_etag(self) -> str:
        """Return the entity tag stripped of surrounding quotes (preserving weak ETags)."""
        return unquote_etag(self.etag)

    @property
    def resource_path(self) -> ResourcePath:
        """Return the strongly-typed ResourcePath object for this item."""
        return ResourcePath.parse(self.href)

    @property
    def normalized_href(self) -> str:
        """Return the canonical normalized URI href string for this item."""
        return self.resource_path.canonical


@dataclass(frozen=True)
class WebDavSyncPage:
    """Parsed page of an RFC 6578 sync-collection 207 Multi-Status response."""

    resources: list[WebDavSyncItem]
    sync_token: str | None
    has_more: bool
    deleted_hrefs: list[str] = field(default_factory=list)


def build_sync_collection_xml(
    sync_token: str = "",
    limit: int | None = None,
    sync_level: str = SyncLevel.ONE,
    props: Sequence[PropertyTag] | None = None,
) -> bytes:
    """Build a <DAV:sync-collection> REPORT request XML body (RFC 6578 §3)."""
    limit_el = (
        el(_DAV_LIMIT, el(_DAV_NRESULTS, text=str(limit)))
        if limit is not None
        else None
    )
    root = el(
        DAV_SYNC_COLLECTION,
        el(DAV_SYNC_TOKEN, text=sync_token),
        el(_DAV_SYNC_LEVEL, text=sync_level),
        limit_el,
    )
    append_prop_elements(root, (_DAV_GETETAG_TAG,) if props is None else props)
    return serialize_xml(root)


def _parse_sync_limit(limit_elem: ET.Element) -> int:
    """Parse `<DAV:limit><DAV:nresults>` into a positive ASCII integer (RFC 5323 §5.17)."""
    r = XmlReader(limit_elem, "DAV:limit", allowed=(_DAV_NRESULTS,))
    raw = r.text(_DAV_NRESULTS, label="DAV:nresults")
    if not raw or not raw.isascii() or not raw.isdigit():
        raise ValueError(f"Invalid DAV:nresults value: {raw!r}")
    value = int(raw)
    if value <= 0:
        raise ValueError(f"DAV:nresults must be positive, got {value}")
    return value


def parse_sync_collection_elements(
    xml_bytes: bytes,
) -> tuple[str, str, int | None, ET.Element]:
    """Validate `<DAV:sync-collection>` and return `(sync_token, sync_level, limit, prop_elem)`."""
    root = parse_xml(xml_bytes, expected_root=DAV_SYNC_COLLECTION)
    r = XmlReader(root, "DAV:sync-collection", allowed=_ALLOWED_SYNC_CHILDREN)
    sync_token = r.text(DAV_SYNC_TOKEN, label="DAV:sync-token")
    sync_level = r.text(_DAV_SYNC_LEVEL, label="DAV:sync-level")
    prop_elem = r.one(DAV_PROP, "DAV:prop")
    limit_elem = r.opt(_DAV_LIMIT, "DAV:limit")
    limit = _parse_sync_limit(limit_elem) if limit_elem is not None else None
    return sync_token, sync_level, limit, prop_elem


def parse_sync_collection_request(xml_bytes: bytes) -> WebDavSyncQuery:
    """Parse a generic RFC 6578 `<DAV:sync-collection>` REPORT request body."""
    sync_token, sync_level, limit, prop_elem = parse_sync_collection_elements(xml_bytes)
    return WebDavSyncQuery(
        sync_token=sync_token,
        sync_level=sync_level,
        props=parse_prop_tag_list(prop_elem, "DAV:prop"),
        limit=limit,
    )


def _direct_status(resp: RawMultiStatusResponse) -> int | None:
    if resp.propstats or len(resp.status_texts) != 1:
        return None
    return parse_http_status(resp.status_texts[0], default=0)


def parse_deleted_hrefs(
    resp: RawMultiStatusResponse, expected_target: HrefTarget | None
) -> list[str]:
    """Return valid scoped hrefs if `resp` is a direct 404 tombstone entry (RFC 6578 §3.2)."""
    if _direct_status(resp) != 404:
        return []
    return [h for h in resp.hrefs if is_deleted_href_allowed(h, expected_target)]


def is_truncated_response(
    resp: RawMultiStatusResponse, expected_target: HrefTarget | None
) -> bool:
    """Return True if `resp` is a direct 507 truncation entry matching `expected_target`."""
    return _direct_status(resp) == 507 and matches_target_hrefs(
        resp.hrefs, expected_target
    )


def _extract_sync_props(
    prop_elem: ET.Element, etag: str, properties: dict[PropertyTag, str]
) -> str:
    """Extract `DAV:getetag` and raw text values for other properties (including null-namespace)."""
    for child in prop_elem:
        if child.tag == _DAV_GETETAG:
            if child.text:
                etag = unquote_etag(child.text)
            continue
        try:
            tag = parse_property_tag(child.tag)
        except ValueError:
            continue
        properties[tag] = child.text or ""
    return etag


def _parse_sync_item(resp: RawMultiStatusResponse) -> WebDavSyncItem | None:
    if not resp.href:
        return None
    etag = ""
    properties: dict[PropertyTag, str] = {}
    is_ok = False
    for ps in resp.propstats:
        if ps.status_code(default=0) == 200:
            is_ok = True
            for prop_elem in ps.props:
                etag = _extract_sync_props(prop_elem, etag, properties)
    return (
        WebDavSyncItem(href=resp.href, etag=etag, properties=properties)
        if is_ok
        else None
    )


def parse_sync_collection_page(
    xml_bytes: bytes, *, collection_url: str | None = None
) -> WebDavSyncPage:
    """Parse a 207 Multi-Status XML page from an RFC 6578 sync-collection REPORT.

    Direct 404 `<DAV:response>` entries without `<DAV:propstat>` are collected
    in `deleted_hrefs`; `<DAV:propstat>` 404s indicate missing properties and
    are never treated as deletions (RFC 6578 §3.2). Property text values other
    than `DAV:getetag` are preserved verbatim without stripping whitespace.

    Raises:
        ValueError: If the XML is empty, malformed, unsafe, or non-`DAV:multistatus`.
    """
    multistatus = parse_multistatus(xml_bytes)
    expected_target = (
        parse_href_target(collection_url) if collection_url is not None else None
    )
    can_match = collection_url is None or expected_target is not None
    resources: list[WebDavSyncItem] = []
    deleted_hrefs: list[str] = []
    has_more = False

    for resp in multistatus.responses:
        if (item := _parse_sync_item(resp)) is not None:
            resources.append(item)
        elif can_match and (tombstones := parse_deleted_hrefs(resp, expected_target)):
            deleted_hrefs.extend(tombstones)
        elif (
            can_match and not has_more and is_truncated_response(resp, expected_target)
        ):
            has_more = True

    return WebDavSyncPage(
        resources=resources,
        sync_token=multistatus.sync_token,
        has_more=has_more,
        deleted_hrefs=deleted_hrefs,
    )
