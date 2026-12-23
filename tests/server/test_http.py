"""Unit tests for shared server HTTP utilities."""

import asyncio
import ssl
from urllib.parse import urlsplit

import pytest
from aiohttp import web
from aiohttp.base_protocol import BaseProtocol
from aiohttp.streams import StreamReader
from aiohttp.test_utils import make_mocked_request

from icaldav.server.http import (
    collection_path,
    parse_depth_header,
    read_request_body,
    resource_path,
    same_origin,
)


@pytest.mark.parametrize(
    ("req_url", "target_url", "expected"),
    [
        ("http://example.com/cal/", "http://example.com:80/principals/a/", True),
        ("http://example.com:80/cal/", "http://example.com/principals/a/", True),
        ("https://example.com/cal/", "https://example.com:443/principals/a/", True),
        ("http://example.com:8080/cal/", "http://example.com:8080/other", True),
        ("http://example.com:8080/cal/", "http://example.com:9090/other", False),
        ("http://example.com/cal/", "https://example.com/other", False),
        ("http://example.com/cal/", "http://evil.example/other", False),
        ("http://example.com/cal/", "http://example.com:0/other", False),
        ("https://example.com/cal/", "https://example.com:0/other", False),
        ("http://example.com/cal/", "http://example.com:notaport/other", False),
    ],
)
def test_same_origin(req_url: str, target_url: str, expected: bool) -> None:
    """same_origin normalizes default HTTP/HTTPS ports and rejects mismatches."""
    parsed_req = urlsplit(req_url)
    host_header = parsed_req.netloc
    request = make_mocked_request(
        "COPY",
        parsed_req.path,
        headers={"Host": host_header},
        sslcontext=ssl.create_default_context()
        if parsed_req.scheme == "https"
        else None,
    )
    assert same_origin(request, urlsplit(target_url)) is expected


@pytest.mark.parametrize(
    ("headers", "default", "expected"),
    [
        ({}, "0", "0"),
        ({}, "1", "1"),
        ({"Depth": "0"}, "1", "0"),
        ({"Depth": "1"}, "0", "1"),
        ({"Depth": "INFINITY"}, "0", "infinity"),
    ],
)
def test_parse_depth_header_valid(
    headers: dict[str, str], default: str, expected: str
) -> None:
    """parse_depth_header accepts 0, 1, infinity (case-insensitive) and defaults."""
    request = make_mocked_request("PROPFIND", "/work/", headers=headers)
    assert parse_depth_header(request, default=default) == expected


@pytest.mark.parametrize("bad_depth", ["garbage", "2", "-1", ""])
def test_parse_depth_header_invalid(bad_depth: str) -> None:
    """parse_depth_header rejects invalid Depth values with ValueError."""
    request = make_mocked_request("PROPFIND", "/work/", headers={"Depth": bad_depth})
    with pytest.raises(ValueError, match="Invalid Depth header"):
        parse_depth_header(request)


def test_parse_depth_header_duplicate_and_restricted_allowed() -> None:
    """parse_depth_header rejects duplicate Depth headers and enforces custom allowed sets."""
    dup_req = make_mocked_request(
        "PROPFIND", "/work/", headers=[("Depth", "0"), ("Depth", "1")]
    )
    with pytest.raises(ValueError, match="Duplicate Depth headers"):
        parse_depth_header(dup_req)

    sync_req = make_mocked_request("REPORT", "/work/", headers={"Depth": "1"})
    with pytest.raises(ValueError, match="Invalid Depth header"):
        parse_depth_header(sync_req, allowed=frozenset({"0"}))


def test_path_extractors() -> None:
    """collection_path and resource_path parse match_info into typed paths."""
    req = make_mocked_request(
        "GET",
        "/work/event.ics",
        match_info={"collection_id": "work", "resource_id": "event.ics"},
    )
    assert collection_path(req).canonical == "/work"
    assert resource_path(req).canonical == "/work/event.ics"


async def test_read_request_body_returns_plain_413_response() -> None:
    """read_request_body returns a plain web.Response (not HTTPException) on 413."""
    loop = asyncio.get_running_loop()
    stream = StreamReader(BaseProtocol(loop), limit=1024, loop=loop)
    stream.feed_data(b"x" * 32)
    stream.feed_eof()
    req = make_mocked_request("PROPPATCH", "/work/", payload=stream, client_max_size=8)
    result = await read_request_body(req)
    assert type(result) is web.Response
    assert result.status == 413
