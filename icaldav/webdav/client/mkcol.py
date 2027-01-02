"""RFC 5689 Extended MKCOL client request helper."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from icaldav.webdav.client.transport import apply_precondition_headers
from icaldav.webdav.protocol import HttpHeader, HttpMethod, MediaType
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.proppatch import build_mkcol_xml

if TYPE_CHECKING:
    from icaldav.webdav.client.transport import WebDavTransport


async def mkcol_resource(
    transport: WebDavTransport,
    url: str,
    *,
    resourcetypes: Sequence[PropertyTag] | None = None,
    set_props: Mapping[PropertyTag, str] | None = None,
    body: bytes | None = None,
    content_type: str | None = None,
    if_header: str | None = None,
) -> int:
    """Create a collection via plain or RFC 5689 Extended `MKCOL`, returning HTTP 201."""
    if body is not None and (resourcetypes is not None or set_props is not None):
        raise ValueError("Cannot combine raw body with resourcetypes or set_props")
    if resourcetypes is not None or set_props is not None:
        body = build_mkcol_xml(resourcetypes=resourcetypes, set_props=set_props)
        if content_type is None:
            content_type = MediaType.XML_UTF8
    headers: dict[str, str] = {}
    if content_type is not None:
        headers[HttpHeader.CONTENT_TYPE] = content_type
    apply_precondition_headers(headers, if_header=if_header)
    async with transport.request(
        HttpMethod.MKCOL,
        url,
        data=body,
        headers=headers,
        expected_status=201,
    ) as resp:
        return resp.status
