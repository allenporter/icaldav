"""RFC 3744 WebDAV ACL client operations (owner, privileges, acl, and ACL method)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from urllib.parse import urljoin

from icaldav.webdav.client.exceptions import WebDavAuthError, WebDavError
from icaldav.webdav.client.transport import WebDavTransport, apply_precondition_headers
from icaldav.webdav.engine.acl import AccessControlEntry, SupportedPrivilege
from icaldav.webdav.engine.paths import (
    HrefTarget,
    matches_target_hrefs,
    parse_href_target,
)
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    Depth,
    HttpHeader,
    HttpMethod,
    MediaType,
)
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.acl import build_acl_request_xml
from icaldav.webdav.xml.codec import parse_http_status
from icaldav.webdav.xml.multistatus import parse_multistatus
from icaldav.webdav.xml.propfind import build_propfind_xml, parse_multistatus_xml

__all__ = [
    "get_acl",
    "get_current_user_privilege_set",
    "get_owner",
    "get_supported_privilege_set",
    "set_acl",
]

_OWNER_TAG = PropertyTag(DAV, DavProp.OWNER)
_CUPS_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET)
_SPS_TAG = PropertyTag(DAV, DavProp.SUPPORTED_PRIVILEGE_SET)
_ACL_TAG = PropertyTag(DAV, DavProp.ACL)
_ACL_OK_STATUSES = frozenset({200, 204})


def _raise_for_response_status(
    content: bytes,
    final_url: str,
    expected_target: HrefTarget,
    tag: PropertyTag,
) -> None:
    """Raise `WebDavAuthError` or `WebDavError` if a response-level `<DAV:status>` is present."""
    for raw_resp in parse_multistatus(content).responses:
        if not raw_resp.href or not matches_target_hrefs(
            [urljoin(final_url, raw_resp.href)], expected_target
        ):
            continue
        if len(raw_resp.status_texts) != 1:
            break
        status_code = parse_http_status(raw_resp.status_texts[0], default=0)
        if status_code == 403:
            raise WebDavAuthError(
                url=final_url,
                status=403,
                message=(
                    f"Forbidden reading {{{tag.namespace}}}{tag.name} on {final_url}"
                ),
            )
        if status_code:
            raise WebDavError(
                f"Failed reading {{{tag.namespace}}}{tag.name} on {final_url} "
                f"(HTTP {status_code})"
            )


async def _fetch_acl_prop(
    transport: WebDavTransport, url: str, tag: PropertyTag
) -> Any:
    """Issue a `Depth: 0` PROPFIND for one ACL property and return its 200 OK value."""
    body = build_propfind_xml([tag])
    content, final_url = await transport.xml_request(
        HttpMethod.PROPFIND,
        url,
        body,
        headers={HttpHeader.DEPTH: Depth.ZERO},
    )
    try:
        items = parse_multistatus_xml(content)
    except ValueError as err:
        raise WebDavError(f"Invalid Multi-Status response XML: {err}") from err

    expected_target = parse_href_target(final_url)
    if expected_target is None:
        raise WebDavError(f"Invalid target URL in PROPFIND response: {final_url!r}")
    target_items = [
        item
        for item in items
        if matches_target_hrefs([urljoin(final_url, item.href)], expected_target)
    ]
    if len(target_items) != 1:
        raise WebDavError(
            f"PROPFIND for {{{tag.namespace}}}{tag.name} on {final_url} "
            f"matched {len(target_items)} responses (expected 1)"
        )

    matches = [
        (ps.status_code, ps.properties[tag])
        for ps in target_items[0].propstats
        if tag in ps.properties
    ]
    if not matches and not target_items[0].propstats:
        _raise_for_response_status(content, final_url, expected_target, tag)
    if len(matches) != 1:
        raise WebDavError(
            f"PROPFIND for {{{tag.namespace}}}{tag.name} on {final_url} "
            f"returned {len(matches)} propstats (expected 1)"
        )

    status_code, value = matches[0]
    if status_code == 200:
        return value
    if status_code == 403:
        raise WebDavAuthError(
            url=final_url,
            status=403,
            message=(f"Forbidden reading {{{tag.namespace}}}{tag.name} on {final_url}"),
        )
    raise WebDavError(
        f"Failed reading {{{tag.namespace}}}{tag.name} on {final_url} "
        f"(HTTP {status_code})"
    )


async def get_owner(transport: WebDavTransport, url: str) -> str | None:
    """Fetch `DAV:owner` principal href on `url`, returning `None` if `<DAV:owner/>` is empty."""
    value = await _fetch_acl_prop(transport, url, _OWNER_TAG)
    return value if isinstance(value, str) and value else None


async def get_current_user_privilege_set(
    transport: WebDavTransport, url: str
) -> list[PropertyTag]:
    """Fetch `DAV:current-user-privilege-set` granted to the caller on `url` (RFC 3744 §5.4)."""
    return await _fetch_acl_prop(transport, url, _CUPS_TAG)


async def get_supported_privilege_set(
    transport: WebDavTransport, url: str
) -> list[SupportedPrivilege]:
    """Fetch the `DAV:supported-privilege-set` hierarchy advertised on `url` (RFC 3744 §5.3)."""
    return await _fetch_acl_prop(transport, url, _SPS_TAG)


async def get_acl(transport: WebDavTransport, url: str) -> list[AccessControlEntry]:
    """Fetch the ordered `DAV:acl` entries on `url` (RFC 3744 §5.5)."""
    return await _fetch_acl_prop(transport, url, _ACL_TAG)


async def set_acl(
    transport: WebDavTransport,
    url: str,
    aces: Sequence[AccessControlEntry],
    *,
    if_header: str | None = None,
) -> int:
    """Replace mutable ACEs on `url` via RFC 3744 §8.1 `ACL`, returning HTTP 200 or 204."""
    body = build_acl_request_xml(aces)
    headers: dict[str, str] = {HttpHeader.CONTENT_TYPE: MediaType.XML_UTF8}
    apply_precondition_headers(headers, if_header=if_header)
    async with transport.request(
        HttpMethod.ACL,
        url,
        data=body,
        headers=headers,
        expected_status=_ACL_OK_STATUSES,
    ) as resp:
        return resp.status
