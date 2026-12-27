"""Generic RFC 6578 `<DAV:sync-collection>` XML codecs and validation helpers."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

from yarl import URL

from icaldav.webdav.engine.models import WebDavSyncQuery
from icaldav.webdav.protocol import SyncLevel
from icaldav.webdav.store.types import PropertyTag, ResourcePath
from icaldav.webdav.xml.codec import (
    XML_WHITESPACE,
    append_prop_elements,
    assert_allowed_children,
    optional_single_child,
    parse_clark_tag,
    parse_http_status,
    parse_prop_tag_list,
    parse_xml,
    require_single_child,
    serialize_xml,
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

_DAV_SYNC_LEVEL = qname(DAV, DavTag.SYNC_LEVEL)
_DAV_LIMIT = qname(DAV, DavTag.LIMIT)
_DAV_NRESULTS = qname(DAV, DavTag.NRESULTS)
_DAV_GETETAG = qname(DAV, DavProp.GETETAG)
_DAV_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)


@dataclass(frozen=True)
class WebDavSyncItem:
    """A changed resource entry returned by an RFC 6578 sync-collection REPORT.

    `etag` holds the unquoted `DAV:getetag` value (preserving weak `W/"..."` form).
    `properties` excludes `DAV:getetag` and maps other namespace-qualified property
    tags to their direct character data without stripping whitespace.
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
    root = ET.Element(DAV_SYNC_COLLECTION)
    ET.SubElement(root, DAV_SYNC_TOKEN).text = sync_token
    ET.SubElement(root, _DAV_SYNC_LEVEL).text = sync_level
    if limit is not None:
        limit_elem = ET.SubElement(root, _DAV_LIMIT)
        ET.SubElement(limit_elem, _DAV_NRESULTS).text = str(limit)
    append_prop_elements(root, (_DAV_GETETAG_TAG,) if props is None else props)
    return serialize_xml(root)


_ALLOWED_SYNC_COLLECTION_CHILDREN = frozenset(
    {DAV_SYNC_TOKEN, _DAV_SYNC_LEVEL, _DAV_LIMIT, DAV_PROP}
)
_ALLOWED_SYNC_LIMIT_CHILDREN = frozenset({_DAV_NRESULTS})


def _parse_sync_limit(limit_elem: ET.Element) -> int:
    """Parse `<DAV:limit><DAV:nresults>` into a positive ASCII integer (RFC 5323 §5.17)."""
    assert_allowed_children(
        limit_elem, "DAV:limit", (DAV,), _ALLOWED_SYNC_LIMIT_CHILDREN
    )
    nresults_elem = require_single_child(
        limit_elem, _DAV_NRESULTS, "DAV:nresults", parent_label="DAV:limit"
    )
    if len(nresults_elem) != 0:
        raise ValueError("DAV:nresults must contain only character data")
    raw = (nresults_elem.text or "").strip(XML_WHITESPACE)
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
    assert_allowed_children(
        root, "DAV:sync-collection", (DAV,), _ALLOWED_SYNC_COLLECTION_CHILDREN
    )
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
    limit_elem = optional_single_child(root, _DAV_LIMIT, "DAV:limit")
    limit = _parse_sync_limit(limit_elem) if limit_elem is not None else None
    return (
        (token_elem.text or "").strip(XML_WHITESPACE),
        (level_elem.text or "").strip(XML_WHITESPACE),
        limit,
        prop_elem,
    )


def parse_sync_collection_request(xml_bytes: bytes) -> WebDavSyncQuery:
    """Parse a generic RFC 6578 `<DAV:sync-collection>` REPORT request body."""
    sync_token, sync_level, limit, prop_elem = parse_sync_collection_elements(xml_bytes)
    props = parse_prop_tag_list(prop_elem, "DAV:prop")
    return WebDavSyncQuery(
        sync_token=sync_token,
        sync_level=sync_level,
        props=props,
        limit=limit,
    )


class HrefTarget(NamedTuple):
    """Canonicalized origin and path extracted from an href or URL."""

    scheme: str | None
    host: str | None
    port: int | None
    path: str


def parse_href_target(raw: str) -> HrefTarget | None:
    """Parse an href or URL into a canonical `HrefTarget`, or None if empty/invalid."""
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
    return HrefTarget(
        scheme=parsed.scheme if has_origin else None,
        host=(parsed.host or "") if has_origin else None,
        port=parsed.port if has_origin else None,
        path=path.rstrip("/") or "/",
    )


def _origin_matches(href: HrefTarget, expected: HrefTarget) -> bool:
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


def _href_matches_target(href: HrefTarget, expected: HrefTarget) -> bool:
    """Return True when `href` matches `expected` path and compatible origin."""
    return href.path == expected.path and _origin_matches(href, expected)


def _matches_truncation_hrefs(
    hrefs: Sequence[str], expected_target: HrefTarget | None
) -> bool:
    """Return True if any non-empty href in a 507 response matches `expected_target`."""
    parsed = [t for h in hrefs if (t := parse_href_target(h)) is not None]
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


def is_deleted_href_allowed(href: str, expected_target: HrefTarget | None) -> bool:
    """Return True if a direct 404 tombstone `href` is safe and scoped to `expected_target`."""
    cleaned = href.strip()
    if not _is_valid_tombstone_path(cleaned):
        return False
    target = parse_href_target(cleaned)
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


def parse_deleted_hrefs(
    resp: RawMultiStatusResponse,
    expected_target: HrefTarget | None,
) -> list[str]:
    """Return valid scoped hrefs if `resp` is a direct 404 tombstone entry (RFC 6578 §3.2)."""
    if resp.propstats or [
        parse_http_status(t, default=0) for t in resp.status_texts
    ] != [404]:
        return []
    return [
        href for href in resp.hrefs if is_deleted_href_allowed(href, expected_target)
    ]


def is_truncated_response(
    resp: RawMultiStatusResponse,
    expected_target: HrefTarget | None,
) -> bool:
    """Return True if `resp` is a direct 507 truncation entry matching `expected_target`."""
    return (
        not resp.propstats
        and [parse_http_status(t, default=0) for t in resp.status_texts] == [507]
        and _matches_truncation_hrefs(resp.hrefs, expected_target)
    )


def _extract_sync_props(
    ps_prop: ET.Element,
    etag: str,
    properties: dict[PropertyTag, str],
) -> str:
    """Extract `DAV:getetag` and raw text values for other namespace-qualified properties."""
    for prop_child in ps_prop:
        if prop_child.tag == _DAV_GETETAG:
            if prop_child.text:
                etag = unquote_etag(prop_child.text)
            continue
        try:
            tag = parse_clark_tag(prop_child.tag)
        except ValueError:
            continue
        properties[tag] = prop_child.text or ""
    return etag


def _parse_sync_item(resp: RawMultiStatusResponse) -> WebDavSyncItem | None:
    """Adapt a `RawMultiStatusResponse` into a `WebDavSyncItem` if it has a 200 propstat."""
    href = resp.href
    if not href:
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
        WebDavSyncItem(href=href, etag=etag, properties=properties) if is_ok else None
    )


def parse_sync_collection_page(
    xml_bytes: bytes,
    *,
    collection_url: str | None = None,
) -> WebDavSyncPage:
    """Parse a 207 Multi-Status XML page from an RFC 6578 sync-collection REPORT.

    Direct 404 `<DAV:response>` entries without `<DAV:propstat>` are collected
    in `deleted_hrefs`; `<DAV:propstat>` 404s indicate missing properties and
    are never treated as deletions (RFC 6578 §3.2). Property text values other
    than `DAV:getetag` are preserved verbatim without stripping whitespace.
    """
    multistatus = parse_multistatus(xml_bytes)
    expected_target = (
        parse_href_target(collection_url) if collection_url is not None else None
    )
    can_match_collection = collection_url is None or expected_target is not None
    resources: list[WebDavSyncItem] = []
    deleted_hrefs: list[str] = []
    has_more = False

    for resp in multistatus.responses:
        if (item := _parse_sync_item(resp)) is not None:
            resources.append(item)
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

    return WebDavSyncPage(
        resources=resources,
        sync_token=multistatus.sync_token,
        has_more=has_more,
        deleted_hrefs=deleted_hrefs,
    )
