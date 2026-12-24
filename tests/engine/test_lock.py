"""Unit tests for WebDAV Level 2 lock domain helpers (RFC 4918 §6, §9.10, §10.5, §10.7)."""

import pytest

from icaldav.engine.lock import (
    MAX_LOCK_TIMEOUT_SECONDS,
    check_lock_compatibility,
    format_lock_timeout,
    is_valid_absolute_uri,
    new_lock_token,
    parse_lock_token_header,
    parse_refresh_if_token,
    parse_timeout_header,
)


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ([], None),
        (["Second-3600"], 3600),
        (["Second-0"], 1),
        (["Infinite"], MAX_LOCK_TIMEOUT_SECONDS),
        (["Second-99999999"], MAX_LOCK_TIMEOUT_SECONDS),
        (["Second-4294967296, Second-120"], 120),
        (["Second- 60, Second-30"], 30),
        (["Second-" + "9" * 5000], None),
        (["Minutes-10", "Second-45"], 45),
        (["bogus"], None),
        (["Second-4294967295"], MAX_LOCK_TIMEOUT_SECONDS),
    ],
)
def test_parse_timeout_header(headers: list[str], expected: int | None) -> None:
    assert parse_timeout_header(headers) == expected


@pytest.mark.parametrize(
    ("expires_at", "now", "expected"),
    [
        (None, 100.0, "Infinite"),
        (100.0, 100.0, "Second-1"),
        (100.1, 100.0, "Second-1"),
        (160.0, 100.0, "Second-60"),
        (
            100.0 + MAX_LOCK_TIMEOUT_SECONDS + 500,
            100.0,
            f"Second-{MAX_LOCK_TIMEOUT_SECONDS}",
        ),
    ],
)
def test_format_lock_timeout(
    expires_at: float | None, now: float, expected: str
) -> None:
    assert format_lock_timeout(expires_at, now) == expected


@pytest.mark.parametrize(
    ("existing", "requested", "allowed"),
    [
        ([], "exclusive", True),
        ([], "shared", True),
        (["shared"], "shared", True),
        (["shared"], "exclusive", False),
        (["exclusive"], "shared", False),
        (["exclusive"], "exclusive", False),
    ],
)
def test_check_lock_compatibility(
    existing: list[str], requested: str, allowed: bool
) -> None:
    assert check_lock_compatibility(existing, requested) is allowed


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("urn:uuid:e71d4fae-5dec-22d6-fea5-00a0c91e6be4", True),
        ("opaquelocktoken:abc-123", True),
        ("http://example.com/lock/1", True),
        ("/relative/path", False),
        ("urn:uuid:bad#frag", False),
        ("urn:uuid:has space", False),
        ("", False),
    ],
)
def test_is_valid_absolute_uri(uri: str, expected: bool) -> None:
    assert is_valid_absolute_uri(uri) is expected


def test_parse_lock_token_header_valid() -> None:
    tok = "urn:uuid:11111111-1111-1111-1111-111111111111"
    assert parse_lock_token_header([f"<{tok}>"]) == tok


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [
            "<urn:uuid:11111111-1111-1111-1111-111111111111>",
            "<urn:uuid:22222222-2222-2222-2222-222222222222>",
        ],
        ["urn:uuid:11111111-1111-1111-1111-111111111111"],
        ["< urn:uuid:11111111-1111-1111-1111-111111111111 >"],
        ["</relative>"],
        ["<>"],
    ],
)
def test_parse_lock_token_header_rejects_invalid(headers: list[str]) -> None:
    with pytest.raises(ValueError):
        parse_lock_token_header(headers)


@pytest.mark.parametrize(
    ("header", "expected_tag", "expected_token"),
    [
        (
            "(<urn:uuid:11111111-1111-1111-1111-111111111111>)",
            None,
            "urn:uuid:11111111-1111-1111-1111-111111111111",
        ),
        (
            "( <urn:uuid:11111111-1111-1111-1111-111111111111> )",
            None,
            "urn:uuid:11111111-1111-1111-1111-111111111111",
        ),
        (
            "</cal/> (<urn:uuid:11111111-1111-1111-1111-111111111111>)",
            "/cal/",
            "urn:uuid:11111111-1111-1111-1111-111111111111",
        ),
    ],
)
def test_parse_refresh_if_token_valid(
    header: str, expected_tag: str | None, expected_token: str
) -> None:
    assert parse_refresh_if_token([header]) == (expected_tag, expected_token)


@pytest.mark.parametrize(
    "headers",
    [
        [],
        ["(<urn:uuid:1>)", "(<urn:uuid:2>)"],
        ["(Not <urn:uuid:11111111-1111-1111-1111-111111111111>)"],
        ['(<urn:uuid:11111111-1111-1111-1111-111111111111> ["etag"])'],
        [
            "(<urn:uuid:11111111-1111-1111-1111-111111111111> <urn:uuid:22222222-2222-2222-2222-222222222222>)"
        ],
        [
            "(<urn:uuid:11111111-1111-1111-1111-111111111111>) (<urn:uuid:22222222-2222-2222-2222-222222222222>)"
        ],
        ["(</relative>)"],
    ],
)
def test_parse_refresh_if_token_rejects_invalid(headers: list[str]) -> None:
    with pytest.raises(ValueError):
        parse_refresh_if_token(headers)


def test_new_lock_token_unique_valid_urn() -> None:
    t1 = new_lock_token()
    t2 = new_lock_token()
    assert t1 != t2
    assert t1.startswith("urn:uuid:")
    assert is_valid_absolute_uri(t1)
