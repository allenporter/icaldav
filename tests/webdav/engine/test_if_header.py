"""Unit tests for RFC 4918 §10.4 WebDAV `If` header parsing and evaluation."""

from __future__ import annotations

import pytest

from icaldav.webdav.engine.if_header import (
    ResourceState,
    evaluate_if_header,
    parse_if_header,
)


def test_parse_if_header_absent_returns_none() -> None:
    assert parse_if_header([]) is None


@pytest.mark.parametrize(
    ("header", "expected_tokens"),
    [
        (
            "(<urn:uuid:11111111-1111-1111-1111-111111111111>)",
            frozenset({"urn:uuid:11111111-1111-1111-1111-111111111111"}),
        ),
        (
            '(<urn:uuid:11111111-1111-1111-1111-111111111111> ["wrong"]) (Not <DAV:no-lock>)',
            frozenset({"urn:uuid:11111111-1111-1111-1111-111111111111", "DAV:no-lock"}),
        ),
        ('([""])', frozenset()),
        ('([W/"e1"])', frozenset()),
        (
            "(NOT<urn:uuid:11111111-1111-1111-1111-111111111111>)",
            frozenset({"urn:uuid:11111111-1111-1111-1111-111111111111"}),
        ),
        (
            '</cal/a.ics> (["e1"]) (["e2"]) </cal/b.ics> (<urn:uuid:1>)',
            frozenset({"urn:uuid:1"}),
        ),
    ],
)
def test_parse_if_header_valid_and_submitted_tokens(
    header: str, expected_tokens: frozenset[str]
) -> None:
    parsed = parse_if_header([header])
    assert parsed is not None
    assert parsed.submitted_tokens == expected_tokens


@pytest.mark.parametrize(
    "headers",
    [
        [""],
        ["   "],
        ['(["e1"])', '(["e2"])'],
        ['(<urn:uuid:1>) </cal/> (["e1"])'],
        ["()"],
        ["</cal/>"],
        ["(Not)"],
        ["(Not Not <urn:uuid:1>)"],
        ['([ "e1" ])'],
        ['([w/"e1"])'],
        ['(["bad etag"])'],
        ["(<not-a-uri>)"],
        ["(</relative>)"],
        ['</a"b> (<urn:uuid:1>)'],
        ["(<urn:uuid:1>)\x0b"],
        ["unparsable"],
        ["(<urn:uuid:1>"],
    ],
)
def test_parse_if_header_rejects_invalid(headers: list[str]) -> None:
    with pytest.raises(ValueError):
        parse_if_header(headers)


def test_parse_if_header_trailing_whitespace_linear_time() -> None:
    with pytest.raises(ValueError):
        parse_if_header(['["' + " " * 20_000])
    parsed = parse_if_header(["(<urn:uuid:1>)" + " " * 20_000])
    assert parsed is not None
    assert parsed.submitted_tokens == frozenset({"urn:uuid:1"})


def test_evaluate_if_header_strong_etag_comparison() -> None:
    strong_state = {
        "/cal/ev.ics": ResourceState(exists=True, etag='"e1"', state_tokens=frozenset())
    }
    weak_state = {
        "/cal/ev.ics": ResourceState(
            exists=True, etag='W/"e1"', state_tokens=frozenset()
        )
    }
    parsed_strong = parse_if_header(['(["e1"])'])
    parsed_weak = parse_if_header(['([W/"e1"])'])
    assert parsed_strong is not None and parsed_weak is not None
    assert evaluate_if_header(parsed_strong, "/cal/ev.ics", {}, strong_state) is True
    assert evaluate_if_header(parsed_weak, "/cal/ev.ics", {}, strong_state) is False
    assert evaluate_if_header(parsed_strong, "/cal/ev.ics", {}, weak_state) is False
    assert evaluate_if_header(parsed_weak, "/cal/ev.ics", {}, weak_state) is False


def test_evaluate_if_header_unmapped_ignores_state_tokens() -> None:
    states = {
        "/cal/missing.ics": ResourceState(
            exists=False, etag=None, state_tokens=frozenset({"urn:uuid:1"})
        )
    }
    pos_tok = parse_if_header(["</cal/missing.ics> (<urn:uuid:1>)"])
    neg_tok = parse_if_header(["</cal/missing.ics> (Not <urn:uuid:1>)"])
    pos_etag = parse_if_header(['</cal/missing.ics> (["e1"])'])
    neg_etag = parse_if_header(['</cal/missing.ics> (Not ["e1"])'])
    tags = {"/cal/missing.ics": "/cal/missing.ics"}
    assert pos_tok is not None and neg_tok is not None
    assert pos_etag is not None and neg_etag is not None
    assert evaluate_if_header(pos_tok, "/cal/ev.ics", tags, states) is False
    assert evaluate_if_header(neg_tok, "/cal/ev.ics", tags, states) is True
    assert evaluate_if_header(pos_etag, "/cal/ev.ics", tags, states) is False
    assert evaluate_if_header(neg_etag, "/cal/ev.ics", tags, states) is True


def test_evaluate_if_header_tagged_disjunction_and_conjunction() -> None:
    states = {
        "/cal/a.ics": ResourceState(exists=True, etag='"e1"', state_tokens=frozenset()),
        "/cal/b.ics": ResourceState(
            exists=True, etag='"e2"', state_tokens=frozenset({"urn:uuid:b"})
        ),
    }
    parsed = parse_if_header(
        ['</cal/a.ics> (["wrong"]) </cal/b.ics> (<urn:uuid:b> ["e2"])']
    )
    assert parsed is not None
    tags = {"/cal/a.ics": "/cal/a.ics", "/cal/b.ics": "/cal/b.ics"}
    assert evaluate_if_header(parsed, "/cal/a.ics", tags, states) is True


def test_evaluate_if_header_sync_token_exact_match_and_negation() -> None:
    sync_tok = "data:,0123456789abcdef:3"
    states = {
        "/cal": ResourceState(
            exists=True, etag=None, state_tokens=frozenset({sync_tok})
        ),
        "/cal/ev.ics": ResourceState(
            exists=True, etag='"e1"', state_tokens=frozenset()
        ),
    }
    tags = {"/cal/": "/cal"}
    match_hdr = parse_if_header([f"</cal/> (<{sync_tok}>)"])
    stale_hdr = parse_if_header(["</cal/> (<data:,0123456789abcdef:2>)"])
    case_hdr = parse_if_header([f"</cal/> (<{sync_tok.upper()}>)"])
    untagged_hdr = parse_if_header([f"(<{sync_tok}>)"])
    not_stale_hdr = parse_if_header(["</cal/> (Not <data:,0123456789abcdef:2>)"])
    assert (
        match_hdr is not None
        and stale_hdr is not None
        and case_hdr is not None
        and untagged_hdr is not None
        and not_stale_hdr is not None
    )
    assert evaluate_if_header(match_hdr, "/cal/ev.ics", tags, states) is True
    assert evaluate_if_header(stale_hdr, "/cal/ev.ics", tags, states) is False
    assert evaluate_if_header(case_hdr, "/cal/ev.ics", tags, states) is False
    assert evaluate_if_header(untagged_hdr, "/cal/ev.ics", {}, states) is False
    assert evaluate_if_header(not_stale_hdr, "/cal/ev.ics", tags, states) is True
