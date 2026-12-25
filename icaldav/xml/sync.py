"""RFC 6578 `<DAV:sync-collection>` REPORT XML request/response codecs."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

from yarl import URL

from icaldav.engine.models import ReportResource, SyncCollectionQuery
from icaldav.store.types import PropertyTag
from icaldav.xml.calendar_data import parse_report_props
from icaldav.xml.codec import (
    append_prop_elements,
    assert_element_only,
    optional_single_child,
    parse_http_status,
    parse_xml,
    require_single_child,
    serialize_xml,
    unquote_etag,
)
from icaldav.xml.multistatus import RawMultiStatusResponse, parse_multistatus
from icaldav.xml.namespaces import (
    CALDAV,
    DAV,
    DAV_PROP,
    DAV_SYNC_COLLECTION,
    DAV_SYNC_TOKEN,
    CalDavProp,
    DavProp,
    DavTag,
    qname,
)

_DAV_SYNC_LEVEL = qname(DAV, DavTag.SYNC_LEVEL)
_DAV_LIMIT = qname(DAV, DavTag.LIMIT)
_DAV_NRESULTS = qname(DAV, DavTag.NRESULTS)
_DAV_GETETAG = qname(DAV, DavProp.GETETAG)
_CALDAV_CALENDAR_DATA = qname(CALDAV, CalDavProp.CALENDAR_DATA)
_DAV_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)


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


def build_sync_collection_xml(
    sync_token: str = "",
    limit: int | None = None,
    sync_level: str = "1",
    props: Sequence[PropertyTag] | None = None,
) -> bytes:
    """Build a <DAV:sync-collection> REPORT request XML body (RFC 6578 §3)."""
    root = ET.Element(DAV_SYNC_COLLECTION)
    ET.SubElement(root, DAV_SYNC_TOKEN).text = sync_token
    ET.SubElement(root, _DAV_SYNC_LEVEL).text = sync_level
    if limit is not None:
        limit_elem = ET.SubElement(root, _DAV_LIMIT)
        ET.SubElement(limit_elem, _DAV_NRESULTS).text = str(limit)
    append_prop_elements(root, (_DAV_GETETAG_TAG,) if props is None else props)
    return serialize_xml(root)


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


class _HrefTarget(NamedTuple):
    scheme: str | None
    host: str | None
    port: int | None
    path: str


def _parse_href_target(raw: str) -> _HrefTarget | None:
    """Parse an href or URL into a canonical `_HrefTarget`, or None if empty/invalid."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        parsed = URL(cleaned)
    except ValueError:
        return None
    has_origin = bool(parsed.scheme or parsed.host)
    path = parsed.raw_path
    if not path.startswith("/"):
        path = f"/{path}"
    return _HrefTarget(
        scheme=parsed.scheme if has_origin else None,
        host=(parsed.host or "") if has_origin else None,
        port=parsed.port if has_origin else None,
        path=path.rstrip("/") or "/",
    )


def _origin_matches(href: _HrefTarget, expected: _HrefTarget) -> bool:
    """Return True when `href` has an origin compatible with `expected`."""
    href_has_origin = href.scheme is not None or href.host is not None
    exp_has_origin = expected.scheme is not None or expected.host is not None
    if href_has_origin and exp_has_origin:
        return (href.scheme, href.host, href.port) == (
            expected.scheme,
            expected.host,
            expected.port,
        )
    # Reject scheme-relative authority hrefs like `//work/` against a path-only target.
    return not (href_has_origin and href.scheme == "")


def _href_matches_target(href: _HrefTarget, expected: _HrefTarget) -> bool:
    """Return True when `href` matches `expected` path and compatible origin."""
    return href.path == expected.path and _origin_matches(href, expected)


def _matches_truncation_hrefs(
    hrefs: Sequence[str], expected_target: _HrefTarget | None
) -> bool:
    """Return True if any non-empty href in a 507 response matches `expected_target`."""
    parsed = [t for h in hrefs if (t := _parse_href_target(h)) is not None]
    if not parsed:
        return False
    if expected_target is None:
        return True
    return any(_href_matches_target(t, expected_target) for t in parsed)


def _is_valid_tombstone_path(cleaned: str) -> bool:
    """Return True if `cleaned` has a rooted, traversal-free, query/fragment-free path."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c in "\\?#" for c in cleaned):
        return False
    try:
        raw_path = urlsplit(cleaned).path
    except ValueError:
        return False
    if not raw_path.startswith("/"):
        return False
    trimmed = raw_path.rstrip("/")
    if not trimmed:
        return True
    for raw_seg in trimmed.split("/")[1:]:
        seg = unquote(raw_seg)
        if seg in ("", ".", "..") or "/" in seg or "\\" in seg:
            return False
    return True


def _is_deleted_href_allowed(href: str, expected_target: _HrefTarget | None) -> bool:
    """Return True if a direct 404 tombstone `href` is safe and scoped to `expected_target`."""
    cleaned = href.strip()
    if not _is_valid_tombstone_path(cleaned):
        return False
    target = _parse_href_target(cleaned)
    if target is None or target.scheme == "":
        return False
    if expected_target is None:
        return True
    exp_has_origin = (
        expected_target.scheme is not None or expected_target.host is not None
    )
    target_has_origin = target.scheme is not None or target.host is not None
    if not exp_has_origin and target_has_origin:
        return False
    if not _origin_matches(target, expected_target):
        return False
    prefix = "/" if expected_target.path == "/" else f"{expected_target.path}/"
    return target.path.startswith(prefix) and target.path != expected_target.path


def _parse_deleted_hrefs(
    resp: RawMultiStatusResponse,
    expected_target: _HrefTarget | None,
) -> list[str]:
    """Return valid scoped hrefs if `resp` is a direct 404 tombstone entry (RFC 6578 §3.2)."""
    if resp.propstats or [
        parse_http_status(t, default=0) for t in resp.status_texts
    ] != [404]:
        return []
    return [
        href for href in resp.hrefs if _is_deleted_href_allowed(href, expected_target)
    ]


def _is_truncated_response(
    resp: RawMultiStatusResponse,
    expected_target: _HrefTarget | None,
) -> bool:
    """Return True if `resp` is a direct 507 truncation entry matching `expected_target`."""
    return (
        not resp.propstats
        and [parse_http_status(t, default=0) for t in resp.status_texts] == [507]
        and _matches_truncation_hrefs(resp.hrefs, expected_target)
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
        _parse_href_target(collection_url) if collection_url is not None else None
    )
    can_match_collection = collection_url is None or expected_target is not None
    resources: list[ReportResource] = []
    deleted_hrefs: list[str] = []
    has_more = False

    for resp in multistatus.responses:
        if (resource := parse_report_resource(resp)) is not None:
            resources.append(resource)
        elif can_match_collection and (
            tombstones := _parse_deleted_hrefs(resp, expected_target)
        ):
            deleted_hrefs.extend(tombstones)
        elif (
            can_match_collection
            and not has_more
            and _is_truncated_response(resp, expected_target)
        ):
            has_more = True

    return SyncCollectionPage(
        resources=resources,
        sync_token=multistatus.sync_token,
        has_more=has_more,
        deleted_hrefs=deleted_hrefs,
    )
