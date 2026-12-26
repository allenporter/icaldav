"""Unit tests for storage data structures and PropfindItem properties."""

import pytest

from icaldav.store.types import CalendarResource
from icaldav.webdav.store.types import (
    CollectionPath,
    PropertyTag,
    ResourcePath,
    SyncToken,
    normalize_path,
)
from icaldav.webdav.xml.namespaces import DAV, DavProp
from icaldav.webdav.xml.propfind import Propstat
from icaldav.xml.namespaces import CALDAV
from icaldav.xml.propfind import PropfindItem


def test_calendar_resource_creation() -> None:
    """Test CalendarResource attributes and defaults."""
    res = CalendarResource(
        path=ResourcePath.parse("/work/event1.ics"),
        etag="etag123",
        ics_data="BEGIN:VCALENDAR\r\nEND:VCALENDAR",
    )
    assert res.href == "/work/event1.ics"
    assert res.path.canonical == "/work/event1.ics"
    assert res.path.collection_path == CollectionPath.parse("/work")
    assert res.path.filename == "event1.ics"
    assert res.etag == "etag123"
    assert res.ics_data == "BEGIN:VCALENDAR\r\nEND:VCALENDAR"
    assert res.uid is None

    res_with_uid = CalendarResource(
        path=ResourcePath.parse("/work/event2.ics"),
        etag="etag456",
        ics_data="BEGIN:VCALENDAR\r\nEND:VCALENDAR",
        uid="uid-123",
    )
    assert res_with_uid.uid == "uid-123"


def test_propfind_item_properties() -> None:
    """Test PropfindItem properties for collection, calendar, and etag."""
    # Empty item
    item_empty = PropfindItem(href="/work/")
    assert item_empty.is_collection is False
    assert item_empty.is_calendar is False
    assert item_empty.etag is None

    # Collection & Calendar item
    rt_tag = PropertyTag(DAV, DavProp.RESOURCETYPE)
    etag_tag = PropertyTag(DAV, DavProp.GETETAG)
    item_cal = PropfindItem(
        href="/work/",
        propstats=[
            Propstat(
                status_code=200,
                properties={
                    rt_tag: [
                        PropertyTag(DAV, "collection"),
                        PropertyTag(CALDAV, "calendar"),
                    ]
                },
            )
        ],
    )
    assert item_cal.is_collection is True
    assert item_cal.is_calendar is True
    assert item_cal.etag is None

    # File resource item with etag
    item_file = PropfindItem(
        href="/work/event1.ics",
        propstats=[
            Propstat(
                status_code=200,
                properties={etag_tag: '"etag-abc"'},
            )
        ],
    )
    assert item_file.is_collection is False
    assert item_file.is_calendar is False
    assert item_file.etag == '"etag-abc"'

    # Non-200 propstat should be ignored by helper properties
    item_404 = PropfindItem(
        href="/work/missing.ics",
        propstats=[
            Propstat(
                status_code=404,
                properties={
                    rt_tag: [
                        PropertyTag(DAV, "collection"),
                        PropertyTag(CALDAV, "calendar"),
                    ],
                    etag_tag: '"etag-xyz"',
                },
            )
        ],
    )
    assert item_404.is_collection is False
    assert item_404.is_calendar is False
    assert item_404.etag is None

    # Mutating href or propstats does not return stale cached values
    item_file.href = "/work/event2.ics/"
    item_file.propstats[0].properties[etag_tag] = '"etag-updated"'
    assert item_file.normalized_href == "/work/event2.ics"
    assert item_file.normalized_etag == "etag-updated"


def test_sync_token_parsing_and_formatting() -> None:
    """Test SyncToken parsing, sequence extraction, and formatting."""
    t_from_str = SyncToken.parse("data:,42")
    assert t_from_str.sequence == 42
    assert t_from_str.uri == "data:,42"

    t_opaque = SyncToken.parse("http://example.com/sync/99")
    assert t_opaque.sequence == 99
    assert t_opaque.uri == "http://example.com/sync/99"

    t_none = SyncToken.parse(None)
    assert t_none.sequence == 0
    assert t_none.uri == "data:,0"

    t_empty = SyncToken.parse("   ")
    assert t_empty.sequence == 0
    assert t_empty.uri == "data:,0"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", "/"),
        ("/", "/"),
        ("///", "/"),
        ("////", "/"),
        ("http://host//", "/"),
        ("http://host///", "/"),
        ("/work/", "/work"),
        ("work/", "/work"),
    ],
)
def test_collection_path_canonicalizes_root_and_slashes(
    raw: str, expected: str
) -> None:
    """CollectionPath.parse normalizes empty, multi-slash, and trailing-slash inputs."""
    assert CollectionPath.parse(raw).canonical == expected


def test_sync_token_collection_scoping() -> None:
    """SyncToken.for_collection and parse_for_collection enforce per-collection scoping and strict syntax."""
    tok_work = SyncToken.for_collection("/work/", 7)
    tok_other = SyncToken.for_collection("/other/", 7)
    assert tok_work.uri != tok_other.uri
    assert SyncToken.parse_for_collection(tok_work.uri, "/work") == 7
    assert SyncToken.parse_for_collection(tok_work.uri, "/work/") == 7
    assert SyncToken.parse_for_collection(tok_work.uri, "/other/") is None

    tok_root = SyncToken.for_collection("/", 0)
    assert SyncToken.parse_for_collection(tok_root.uri, "/") == 0
    assert SyncToken.parse_for_collection(tok_root.uri, "/work/") is None

    # Reject unscoped, leading-zero, negative, non-ASCII digits, and arbitrary URIs
    scope = tok_work.uri.split(",", 1)[1].split(":", 1)[0]
    for bad in (
        "data:,7",
        "https://example.com/sync/7",
        f"data:,{scope}:01",
        f"data:,{scope}:-1",
        f"data:,{scope}:7extra",
        f"data:,{scope}:1\u0662",
    ):
        assert SyncToken.parse_for_collection(bad, "/work/") is None


def test_normalize_path_preserves_trailing_whitespace() -> None:
    """normalize_path canonicalizes str and typed paths identically without stripping whitespace."""
    assert normalize_path("/cal/public.ics ") == "/cal/public.ics "
    assert normalize_path(ResourcePath(path="/cal/public.ics ")) == "/cal/public.ics "
    assert normalize_path("/cal/ ") == "/cal/ "
    assert normalize_path(ResourcePath(path="/cal/ ")) == "/cal/ "
    assert normalize_path("/cal/") == "/cal"
    assert normalize_path("/") == "/"


def test_sync_token_does_not_double_decode_percent_paths() -> None:
    """SyncToken scoping treats literal percent sequences distinctly from decoded slashes."""
    tok_encoded = SyncToken.for_collection("/foo%2Fbar", 1)
    tok_plain = SyncToken.for_collection("/foo/bar", 1)
    assert tok_encoded.uri != tok_plain.uri
    assert SyncToken.parse_for_collection(tok_encoded.uri, "/foo%2Fbar") == 1
    assert SyncToken.parse_for_collection(tok_encoded.uri, "/foo/bar") is None
