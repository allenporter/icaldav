"""Unit tests for RFC 7240 / RFC 8144 Prefer header parsing and response helpers."""

from __future__ import annotations

import pytest
from aiohttp.test_utils import make_mocked_request

from icaldav.webdav.engine.models import (
    ExpandedPropertyValue,
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.protocol import DAV, DavProp, HttpHeader, PreferToken
from icaldav.webdav.server.prefer import (
    ParsedPrefer,
    apply_multistatus_prefer,
    minimal_applied_headers,
    parse_prefer_header,
)
from icaldav.webdav.store.types import PropertyTag


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ([], ParsedPrefer()),
        ([("Prefer", "return=minimal")], ParsedPrefer(return_mode="minimal")),
        (
            [("Prefer", "return=representation")],
            ParsedPrefer(return_mode="representation"),
        ),
        (
            [("Prefer", 'RETURN="minimal"; foo="a,return=representation"')],
            ParsedPrefer(return_mode="minimal"),
        ),
        (
            [("Prefer", "return=minimal, return=representation")],
            ParsedPrefer(return_mode="minimal"),
        ),
        (
            [("Prefer", "return=representation, return=minimal")],
            ParsedPrefer(return_mode="representation"),
        ),
        (
            [("Prefer", "return=MINIMAL")],
            ParsedPrefer(return_mode=None),
        ),
        (
            [("Prefer", 'return="minimal')],
            ParsedPrefer(return_mode=None),
        ),
        (
            [("Prefer", "depth-noroot")],
            ParsedPrefer(depth_noroot=True),
        ),
        (
            [("Prefer", "DEPTH-NOROOT; foo=bar")],
            ParsedPrefer(depth_noroot=True),
        ),
        (
            [("Prefer", "depth-noroot=unexpected")],
            ParsedPrefer(depth_noroot=False),
        ),
        (
            [("Prefer", "depth-noroot"), ("Prefer", "return=minimal")],
            ParsedPrefer(return_mode="minimal", depth_noroot=True),
        ),
        (
            [("Prefer", "unknown-pref=1, wait=10")],
            ParsedPrefer(),
        ),
        (
            [("Prefer", r'foo="a,\"b,return=minimal", depth-noroot')],
            ParsedPrefer(depth_noroot=True),
        ),
    ],
)
def test_parse_prefer_header(
    headers: list[tuple[str, str]],
    expected: ParsedPrefer,
) -> None:
    """Verify RFC 7240 §2 parsing: first-wins, quoting, case sensitivity, and unknown tokens."""
    req = make_mocked_request("PROPFIND", "/cal/", headers=headers)
    assert parse_prefer_header(req) == expected


def test_minimal_applied_headers() -> None:
    """Verify Preference-Applied helper returns return=minimal only when requested."""
    req_min = make_mocked_request("MKCOL", "/c/", headers={"Prefer": "return=minimal"})
    req_rep = make_mocked_request(
        "MKCOL", "/c/", headers={"Prefer": "return=representation"}
    )
    assert minimal_applied_headers(req_min) == {
        HttpHeader.PREFERENCE_APPLIED: PreferToken.RETURN_MINIMAL
    }
    assert minimal_applied_headers(req_rep) == {}


def test_apply_multistatus_prefer_zero_propstat_fallback_and_depth_noroot() -> None:
    """Verify return=minimal substitutes empty 200 propstat and depth-noroot drops root on depth>0."""
    missing = PropertyTag("urn:x", "missing")
    display = PropertyTag(DAV, DavProp.DISPLAYNAME)
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/cal/",
                propstats=[PropstatBlock(status_code=200, properties={display: "Cal"})],
            ),
            WebDavResourceStatus(
                href="/cal/e1.ics",
                propstats=[PropstatBlock(status_code=404, properties={missing: None})],
            ),
            WebDavResourceStatus(href="/cal/gone.ics", status_code=404),
        ]
    )
    req = make_mocked_request(
        "PROPFIND",
        "/cal/",
        headers={"Prefer": "depth-noroot, return=minimal"},
    )
    out, headers = apply_multistatus_prefer(ms, req, root_href="/cal/", depth=1)
    assert headers == {
        HttpHeader.PREFERENCE_APPLIED: "depth-noroot, return=minimal",
    }
    assert [r.href for r in out.responses] == ["/cal/e1.ics", "/cal/gone.ics"]
    assert out.responses[0].propstats == [PropstatBlock(status_code=200, properties={})]
    assert out.responses[1].status_code == 404


def test_apply_multistatus_prefer_depth0_ignores_depth_noroot() -> None:
    """Verify depth-noroot is ignored and not echoed in Preference-Applied at Depth: 0."""
    ms = WebDavMultiStatus(responses=[WebDavResourceStatus(href="/cal/", propstats=[])])
    req = make_mocked_request("PROPFIND", "/cal/", headers={"Prefer": "depth-noroot"})
    out, headers = apply_multistatus_prefer(ms, req, root_href="/cal/", depth=0)
    assert [r.href for r in out.responses] == ["/cal/"]
    assert headers == {}


def test_apply_multistatus_prefer_strips_nested_expand_property_404s() -> None:
    """Verify return=minimal recursively strips 404 propstats in ExpandedPropertyValue trees."""
    missing = PropertyTag("urn:x", "missing")
    owner_tag = PropertyTag(DAV, DavProp.OWNER)
    nested_sub = WebDavResourceStatus(
        href="/principals/alice/",
        propstats=[PropstatBlock(status_code=404, properties={missing: None})],
    )
    expanded = ExpandedPropertyValue(
        raw_value="/principals/alice/",
        expanded_hrefs={"/principals/alice/": nested_sub},
    )
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/cal/",
                propstats=[
                    PropstatBlock(status_code=200, properties={owner_tag: expanded}),
                    PropstatBlock(status_code=404, properties={missing: None}),
                ],
            )
        ]
    )
    req = make_mocked_request("REPORT", "/cal/", headers={"Prefer": "return=minimal"})
    out, headers = apply_multistatus_prefer(ms, req)
    assert headers == {HttpHeader.PREFERENCE_APPLIED: PreferToken.RETURN_MINIMAL}
    assert len(out.responses[0].propstats) == 1
    out_expanded = out.responses[0].propstats[0].properties[owner_tag]
    assert isinstance(out_expanded, ExpandedPropertyValue)
    assert out_expanded.expanded_hrefs["/principals/alice/"].propstats == [
        PropstatBlock(status_code=200, properties={})
    ]
