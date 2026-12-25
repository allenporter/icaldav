"""CalDAV / WebDAV RFC 6578 `<DAV:sync-collection>` REPORT XML codecs."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from icaldav.engine.models import ReportResource, SyncCollectionQuery
from icaldav.webdav.xml.codec import (
    assert_element_only,
    optional_single_child,
    parse_xml,
    require_single_child,
    unquote_etag,
)
from icaldav.webdav.xml.multistatus import RawMultiStatusResponse, parse_multistatus
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_PROP,
    DAV_SYNC_COLLECTION,
    DAV_SYNC_TOKEN,
    DavProp,
    DavTag,
    qname,
)
from icaldav.webdav.xml.sync import (
    build_sync_collection_xml as build_sync_collection_xml,
)
from icaldav.webdav.xml.sync import (
    is_truncated_response,
    parse_deleted_hrefs,
    parse_href_target,
)
from icaldav.xml.calendar_data import parse_report_props
from icaldav.xml.namespaces import CALDAV, CalDavProp

_DAV_SYNC_LEVEL = qname(DAV, DavTag.SYNC_LEVEL)
_DAV_LIMIT = qname(DAV, DavTag.LIMIT)
_DAV_NRESULTS = qname(DAV, DavTag.NRESULTS)
_DAV_GETETAG = qname(DAV, DavProp.GETETAG)
_CALDAV_CALENDAR_DATA = qname(CALDAV, CalDavProp.CALENDAR_DATA)


@dataclass(frozen=True)
class SyncCollectionPage:
    """Parsed page of an RFC 6578 sync-collection 207 Multi-Status response.

    Attributes:
        resources: Changed resources returned with a 200 propstat status.
        sync_token: Server-returned DAV:sync-token URI, or None if absent/empty.
        has_more: True when the response includes a 507 Insufficient Storage
            truncation entry for the collection request-URI (RFC 6578 §3.6).
        deleted_hrefs: Removed member hrefs returned with a direct 404 status
            and no propstat element (RFC 6578 §3.2).
    """

    resources: list[ReportResource]
    sync_token: str | None
    has_more: bool
    deleted_hrefs: list[str] = field(default_factory=list)


def _parse_sync_limit(limit_elem: ET.Element) -> int:
    """Parse <DAV:limit><DAV:nresults> into a positive ASCII integer (RFC 5323 §5.17)."""
    assert_element_only(limit_elem, "DAV:limit")
    nresults_elem = require_single_child(
        limit_elem, _DAV_NRESULTS, "DAV:nresults", parent_label="DAV:limit"
    )
    if len(nresults_elem) != 0:
        raise ValueError("DAV:nresults must contain only character data")
    raw = (nresults_elem.text or "").strip()
    if not raw or not raw.isascii() or not raw.isdigit():
        raise ValueError(f"Invalid DAV:nresults value: {raw!r}")
    value = int(raw)
    if value <= 0:
        raise ValueError(f"DAV:nresults must be positive, got {value}")
    return value


def parse_sync_collection(xml_bytes: bytes) -> SyncCollectionQuery:
    """Parse a <DAV:sync-collection> REPORT request XML body into a SyncCollectionQuery IR object."""
    root = parse_xml(xml_bytes, expected_root=DAV_SYNC_COLLECTION)
    assert_element_only(root, "DAV:sync-collection")
    token_elem = require_single_child(
        root, DAV_SYNC_TOKEN, "DAV:sync-token", parent_label="DAV:sync-collection"
    )
    if len(token_elem) != 0:
        raise ValueError("DAV:sync-token must contain only character data")
    level_elem = require_single_child(
        root, _DAV_SYNC_LEVEL, "DAV:sync-level", parent_label="DAV:sync-collection"
    )
    if len(level_elem) != 0:
        raise ValueError("DAV:sync-level must contain only character data")
    prop_elem = require_single_child(
        root, DAV_PROP, "DAV:prop", parent_label="DAV:sync-collection"
    )
    props, cal_data_spec = parse_report_props(prop_elem)
    limit_elem = optional_single_child(root, _DAV_LIMIT, "DAV:limit")
    limit = _parse_sync_limit(limit_elem) if limit_elem is not None else None

    return SyncCollectionQuery(
        sync_token=(token_elem.text or "").strip(),
        sync_level=(level_elem.text or "").strip(),
        limit=limit,
        props=props,
        calendar_data_spec=cal_data_spec,
    )


def _extract_report_props(
    ps_prop: ET.Element,
    etag: str,
    ics_data: str | None,
) -> tuple[str, str | None]:
    """Extract `DAV:getetag` and `CALDAV:calendar-data` values from a 200 `<DAV:prop>` element."""
    for prop_child in ps_prop:
        if prop_child.tag == _DAV_GETETAG and prop_child.text:
            etag = unquote_etag(prop_child.text)
        elif prop_child.tag == _CALDAV_CALENDAR_DATA:
            ics_data = prop_child.text or ""
    return etag, ics_data


def parse_report_resource(resp: RawMultiStatusResponse) -> ReportResource | None:
    """Adapt a `RawMultiStatusResponse` into a `ReportResource` if it has a 200 propstat."""
    href = resp.href
    if not href:
        return None
    etag = ""
    ics_data: str | None = None
    is_ok = False
    for ps in resp.propstats:
        if ps.status_code(default=0) == 200:
            is_ok = True
            for prop_elem in ps.props:
                etag, ics_data = _extract_report_props(prop_elem, etag, ics_data)
    return ReportResource(href=href, etag=etag, ics_data=ics_data) if is_ok else None


def parse_sync_collection_page(
    xml_bytes: bytes,
    *,
    collection_url: str | None = None,
) -> SyncCollectionPage:
    """Parse a 207 Multi-Status XML page from an RFC 6578 sync-collection REPORT.

    Direct 404 `<DAV:response>` entries without `<DAV:propstat>` are collected
    in `deleted_hrefs`; `<DAV:propstat>` 404s indicate missing properties and
    are never treated as deletions (RFC 6578 §3.2).

    When `collection_url` is provided, direct 507 entries must match its path
    and compatible origin, and direct 404 tombstones must be rooted,
    traversal-free paths strictly beneath `collection_url` with a compatible
    origin. When omitted, any rooted, traversal-free direct 404 (excluding
    scheme-relative authority URLs) or parseable direct 507 entry is accepted.
    """
    multistatus = parse_multistatus(xml_bytes)
    expected_target = (
        parse_href_target(collection_url) if collection_url is not None else None
    )
    can_match_collection = collection_url is None or expected_target is not None
    resources: list[ReportResource] = []
    deleted_hrefs: list[str] = []
    has_more = False

    for resp in multistatus.responses:
        if (resource := parse_report_resource(resp)) is not None:
            resources.append(resource)
        elif can_match_collection and (
            tombstones := parse_deleted_hrefs(resp, expected_target)
        ):
            deleted_hrefs.extend(tombstones)
        elif (
            can_match_collection
            and not has_more
            and is_truncated_response(resp, expected_target)
        ):
            has_more = True

    return SyncCollectionPage(
        resources=resources,
        sync_token=multistatus.sync_token,
        has_more=has_more,
        deleted_hrefs=deleted_hrefs,
    )
