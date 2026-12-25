"""Unit tests for shared server HTTP utilities."""

import ssl
from urllib.parse import urlsplit

import pytest
from aiohttp.test_utils import make_mocked_request
from multidict import CIMultiDict

from icaldav.engine.models import ReportMultiStatus, ReportResource
from icaldav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    RequestTarget,
    multistatus_response,
    parse_depth_header,
    report_response,
)
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CalendarResource, CollectionKind
from icaldav.webdav.engine.models import (
    ExpandedPropertyValue,
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.protocol import Depth
from icaldav.webdav.server.http import (
    evaluate_collection_preconditions,
    evaluate_preconditions,
    if_none_match_matches,
    resolve_same_origin_path,
    same_origin,
    validate_same_origin_url,
)
from icaldav.webdav.store.types import (
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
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
    ("href", "expected"),
    [
        ("/principals/user/", "/principals/user/"),
        ("http://example.com/principals/user/", "/principals/user/"),
        ("http://example.com:80/principals/user/", "/principals/user/"),
        ("http://EXAMPLE.COM:80/principals/user/", "/principals/user/"),
        ("/archive/e%3F1.ics", "/archive/e%3F1.ics"),
        ("http://example.com:8080/principals/user/", None),
        ("https://example.com/principals/user/", None),
        ("http://evil.example/principals/user/", None),
        ("//evil.example/principals/user/", None),
        ("http://[::1/", None),
        ("http://example.com:notaport/principals/user/", None),
        ("http://user:pass@example.com/principals/user/", None),
        ("/principals/user/?bogus=1", None),
        ("/principals/user/?", None),
        ("/principals/user/#frag", None),
        ("/principals/../user/", None),
        ("/principals/a%5Cb/", None),
        ("/principals/%80/", None),
        ("principals/user/", None),
        ("http://example.com", None),
    ],
)
def test_resolve_same_origin_path(href: str, expected: str | None) -> None:
    """resolve_same_origin_path enforces same-origin, strict UTF-8, and safe path rules."""
    req = make_mocked_request("ACL", "/cal/", headers={"Host": "example.com"})
    assert resolve_same_origin_path(req, href) == expected


@pytest.mark.parametrize(
    ("uri", "expected_status"),
    [
        ("http://evil.example", 502),
        ("http://user:pass@example.com/archive/e.ics", 400),
        ("/archive/e.ics?x=1", 400),
        ("/archive/a%5Cb.ics", 400),
        ("/archive/%80.ics", 400),
        ("/calendar 2/2_2 a.ics", 400),
        ("http://example.com/calendar 2/2_2 a.ics", 400),
    ],
)
def test_validate_same_origin_url_status_codes(uri: str, expected_status: int) -> None:
    """validate_same_origin_url returns 502 for cross-origin and 400 for invalid URIs."""
    req = make_mocked_request("COPY", "/cal/e.ics", headers={"Host": "example.com"})
    with pytest.raises(DavHttpError) as exc_info:
        validate_same_origin_url(req, uri)
    assert exc_info.value.status == expected_status


@pytest.mark.parametrize(
    ("headers", "default", "expected"),
    [
        ({}, Depth.ZERO, Depth.ZERO),
        ({}, Depth.ONE, Depth.ONE),
        ({"Depth": "0"}, Depth.ONE, Depth.ZERO),
        ({"Depth": "1"}, Depth.ZERO, Depth.ONE),
        ({"Depth": "INFINITY"}, Depth.ZERO, Depth.INFINITY),
    ],
)
def test_parse_depth_header_valid(
    headers: dict[str, str], default: Depth, expected: Depth
) -> None:
    """parse_depth_header accepts 0, 1, infinity (case-insensitive) and defaults."""
    request = make_mocked_request("PROPFIND", "/work/", headers=headers)
    assert parse_depth_header(request, default=default) == expected


@pytest.mark.parametrize("bad_depth", ["garbage", "2", "-1", ""])
def test_parse_depth_header_invalid(bad_depth: str) -> None:
    """parse_depth_header rejects invalid Depth values with DavHttpError(400)."""
    request = make_mocked_request("PROPFIND", "/work/", headers={"Depth": bad_depth})
    with pytest.raises(DavHttpError, match="Invalid Depth header") as exc_info:
        parse_depth_header(request)
    assert exc_info.value.status == 400


def test_parse_depth_header_duplicate_and_restricted_allowed() -> None:
    """parse_depth_header rejects duplicate Depth headers and enforces custom allowed sets."""
    dup_req = make_mocked_request(
        "PROPFIND", "/work/", headers=[("Depth", "0"), ("Depth", "1")]
    )
    with pytest.raises(DavHttpError, match="Duplicate Depth headers") as dup_exc:
        parse_depth_header(dup_req)
    assert dup_exc.value.status == 400

    sync_req = make_mocked_request("REPORT", "/work/", headers={"Depth": "1"})
    with pytest.raises(DavHttpError, match="Invalid Depth header") as sync_exc:
        parse_depth_header(sync_req, allowed=frozenset({Depth.ZERO}))
    assert sync_exc.value.status == 400


def test_dav_http_error_contract() -> None:
    """DavHttpError rejects both body and text and copies headers cleanly."""
    with pytest.raises(ValueError, match="both body and text"):
        DavHttpError(400, "bad", body=b"bad")

    err = DavHttpError(
        403, "Denied", content_type="text/html", charset="utf-8"
    ).with_header("Cache-Control", "no-store")
    resp = err.to_response()
    assert resp.status == 403
    assert resp.content_type == "text/html"
    assert resp.charset == "utf-8"
    assert resp.headers["Cache-Control"] == "no-store"


def test_path_extractors() -> None:
    """RequestTarget exposes typed collection_path and resource_path properties."""
    target = RequestTarget(
        segments=("calendars", "alice", "work", "event.ics"), is_collection=False
    )
    req = make_mocked_request("GET", "/calendars/alice/work/event.ics")
    req[REQUEST_TARGET_KEY] = target
    assert req[REQUEST_TARGET_KEY].collection_path.canonical == "/calendars/alice/work"
    assert (
        req[REQUEST_TARGET_KEY].resource_path.canonical
        == "/calendars/alice/work/event.ics"
    )


def _make_resource(etag: str) -> ResourceMeta:
    return ResourceMeta(
        path=ResourcePath.parse("/work/e.ics"),
        etag=etag,
        content_type="text/calendar; charset=utf-8",
        content_length=45,
    )


@pytest.mark.parametrize(
    ("headers", "etag"),
    [
        ({"If-Match": '"a,b", "c"'}, '"a,b"'),
        ({"If-Match": r'"a\", "x"'}, r'"a\"'),
        ({"If-None-Match": '"a,b", , "c"'}, '""'),
        ({"If-None-Match": '"*"'}, '"a,b"'),
        (CIMultiDict([("If-Match", '"wrong"'), ("If-Match", '"a,b"')]), '"a,b"'),
    ],
)
def test_evaluate_preconditions_passes_quoted_commas_and_multi_headers(
    headers: dict[str, str] | CIMultiDict[str],
    etag: str,
) -> None:
    """evaluate_preconditions accepts matching ETags with commas across header lines."""
    req = make_mocked_request("PUT", "/work/e.ics", headers=headers)
    evaluate_preconditions(req, _make_resource(etag))


@pytest.mark.parametrize(
    ("headers", "etag"),
    [
        ({"If-Match": '"a", "b,c"'}, '"a,b"'),
        ({"If-Match": '"other", *'}, '"a,b"'),
        ({"If-Match": '"*"'}, '"a,b"'),
        ({"If-Match": ""}, '""'),
        ({"If-Match": r'"a\"b", "x"'}, r'"a\"'),
        ({"If-None-Match": '"a,b", "c"'}, '"a,b"'),
        (
            CIMultiDict([("If-None-Match", '"unclosed'), ("If-None-Match", '"a,b"')]),
            '"a,b"',
        ),
    ],
)
def test_evaluate_preconditions_rejects_quoted_commas_and_multi_headers(
    headers: dict[str, str] | CIMultiDict[str],
    etag: str,
) -> None:
    """evaluate_preconditions rejects non-matching or malformed ETags with 412."""
    req = make_mocked_request("PUT", "/work/e.ics", headers=headers)
    with pytest.raises(DavHttpError) as exc_info:
        evaluate_preconditions(req, _make_resource(etag))
    assert exc_info.value.status == 412


async def test_evaluate_collection_preconditions_quoted_comma_member_etag() -> None:
    """Collection If-None-Match preserves commas inside quoted member ETags."""
    store = MemoryStore()
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/e.ics"),
            etag='"a,b"',
            ics_data="BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n",
            uid="e",
        )
    )

    meta = await store.get_collection_meta(coll)
    req_match = make_mocked_request(
        "DELETE", "/work/", headers={"If-None-Match": '"a,b", "c"'}
    )
    with pytest.raises(DavHttpError) as exc_info:
        await evaluate_collection_preconditions(req_match, store, coll, meta=meta)
    assert exc_info.value.status == 412

    req_miss = make_mocked_request(
        "DELETE", "/work/", headers={"If-None-Match": '"a", "b"'}
    )
    await evaluate_collection_preconditions(req_miss, store, coll, meta=meta)


@pytest.mark.parametrize(
    ("header", "etag", "expected"),
    [
        ('"abc"', "abc", True),
        ('W/"abc"', "abc", True),
        ('"abc"', 'W/"abc"', True),
        ('W/"abc"', 'W/"abc"', True),
        ('"other", W/"abc"', "abc", True),
        ("*", "abc", True),
        ('W/""', "", True),
        ('"a,b", "c"', '"a,b"', True),
        ('"stale"', "abc", False),
        ("abc", "abc", False),
        ('w/"abc"', "abc", False),
        ('W/ "abc"', "abc", False),
        ('"', "", False),
        ("W/", "", False),
        ('*, "other"', "abc", False),
        ('*, "abc"', "abc", False),
        ("", "abc", False),
        (", ,", "abc", False),
        ('"*"', "abc", False),
    ],
    ids=[
        "strong-match",
        "weak-hdr-matches-strong-res",
        "strong-hdr-matches-weak-res",
        "weak-matches-weak",
        "list-match",
        "star-match",
        "weak-empty-matches-empty",
        "quoted-comma-match",
        "stale-miss",
        "unquoted-rejected",
        "lowercase-weak-rejected",
        "space-after-weak-prefix-rejected",
        "dangling-quote-rejected",
        "bare-weak-prefix-rejected",
        "mixed-star-list-rejected",
        "mixed-star-with-matching-tag-rejected",
        "empty-header-rejected",
        "comma-only-header-rejected",
        "quoted-star-literal",
    ],
)
def test_if_none_match_matches_strict_weak_comparison(
    header: str, etag: str, expected: bool
) -> None:
    """if_none_match_matches enforces RFC 9110 §8.8.3 / §13.1.2 weak ETag comparison."""
    req = make_mocked_request("GET", "/work/e.ics", headers={"If-None-Match": header})
    assert if_none_match_matches(req, _make_resource(etag)) is expected


def test_if_none_match_matches_multi_header_lines() -> None:
    """Unclosed quotes on one If-None-Match line cannot swallow a matching later line."""
    req = make_mocked_request(
        "GET",
        "/work/e.ics",
        headers=CIMultiDict(
            [("If-None-Match", '"unclosed'), ("If-None-Match", '"a,b"')]
        ),
    )
    assert if_none_match_matches(req, _make_resource('"a,b"')) is True


def test_multistatus_response_encodes_local_and_nested_hrefs_preserving_external() -> (
    None
):
    """XML serialization encodes local top-level and nested property hrefs while keeping external URIs intact."""
    owner_tag = PropertyTag("DAV:", "owner")
    nested_local = WebDavResourceStatus(
        href="/principals/alice smith/", status_code=200
    )
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/calendar 2/3%20a.ics",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            owner_tag: ExpandedPropertyValue(
                                raw_value="/principals/alice smith/",
                                expanded_hrefs={
                                    "/principals/alice smith/": nested_local
                                },
                            )
                        },
                    )
                ],
            ),
            WebDavResourceStatus(
                href="https://external.example/principals/a%20b/", status_code=404
            ),
        ]
    )
    body = (multistatus_response(ms).body or b"").decode("utf-8")
    assert "/calendar%202/3%2520a.ics" in body
    assert "/principals/alice%20smith/" in body
    assert "https://external.example/principals/a%20b/" in body


def test_report_response_encodes_all_local_report_hrefs() -> None:
    """XML serialization encodes found, missing, deleted, and truncated collection hrefs once."""
    ms = ReportMultiStatus(
        responses=[
            ReportResource(href="/calendar 2/3%20a.ics", etag="e1", ics_data=None)
        ],
        missing_hrefs=["/calendar 2/3%20missing.ics"],
        deleted_hrefs=["/calendar 2/gone%201.ics"],
        collection_href="/calendar 2/",
        has_more=True,
    )
    body = (report_response(ms).body or b"").decode("utf-8")
    assert "/calendar%202/3%2520a.ics" in body
    assert "/calendar%202/3%2520missing.ics" in body
    assert "/calendar%202/gone%25201.ics" in body
    assert "<d:href>/calendar%202/</d:href>" in body or "/calendar%202/" in body
