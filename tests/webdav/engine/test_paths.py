"""Unit tests for `icaldav.webdav.engine.paths` raw path canonicalization."""

import pytest

from icaldav.webdav.engine.paths import canonicalize_raw_path


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", "/"),
        ("/", "/"),
        ("///", "/"),
        ("cal/", "/cal"),
        (
            "/principals/users/alice%40example.com/",
            "/principals/users/alice@example.com",
        ),
        ("/calendars/alice%7e1/", "/calendars/alice~1"),
        ("/calendars/my%2fcal/", "/calendars/my%2Fcal"),
        ("/calendars/na%c3%afve/", "/calendars/na%C3%AFve"),
        ("/calendars/a%20b/", "/calendars/a%20b"),
        ("/calendars/a%2540b/", "/calendars/a%2540b"),
        ("/calendars/a%b/", "/calendars/a%25b"),
        ("/calendars/a%3bb/", "/calendars/a%3Bb"),
        ("/calendars/a%2bb/", "/calendars/a%2Bb"),
        ("/calendars/a%26b/", "/calendars/a%26b"),
        ("/calendars/a%3db/", "/calendars/a%3Db"),
        ("/calendars/a%3ab/", "/calendars/a%3Ab"),
    ],
)
def test_canonicalize_raw_path(raw: str, expected: str) -> None:
    """canonicalize_raw_path decodes unreserved + `@`, uppercases other `%XX`, and trims `/`."""
    assert canonicalize_raw_path(raw) == expected
