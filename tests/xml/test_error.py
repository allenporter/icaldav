"""Unit tests for `<DAV:error>` XML serialization and condition parsing."""

import pytest

from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.error import (
    DAV_NEED_PRIVILEGES,
    DAV_VALID_SYNC_TOKEN,
    DavErrorCondition,
    MultiStatusErrorEntry,
    MultiStatusErrorItem,
    build_dav_error_xml,
    build_error_multistatus_xml,
    build_need_privileges_xml,
    parse_dav_error,
    parse_dav_error_conditions,
    parse_error_multistatus,
)
from icaldav.webdav.xml.namespaces import DAV
from icaldav.xml.namespaces import CALDAV


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (
            build_dav_error_xml(DAV, "valid-sync-token"),
            (DAV_VALID_SYNC_TOKEN,),
        ),
        (
            build_dav_error_xml(DAV, "valid-sync-token", href="/work/"),
            (DAV_VALID_SYNC_TOKEN,),
        ),
        (
            b'<error xmlns="DAV:"><valid-sync-token/></error>',
            (DAV_VALID_SYNC_TOKEN,),
        ),
        (
            b'\xef\xbb\xbf<?xml version="1.0" encoding="utf-8"?>'
            b'<d:error xmlns:d="DAV:"><d:valid-sync-token/></d:error>',
            (DAV_VALID_SYNC_TOKEN,),
        ),
        (
            b'<x:error xmlns:x="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
            b"<x:supported-report/><c:no-uid-conflict/></x:error>",
            (
                PropertyTag(DAV, "supported-report"),
                PropertyTag(CALDAV, "no-uid-conflict"),
            ),
        ),
        (
            b'<d:error xmlns:d="DAV:" xmlns:o="urn:other">'
            b"<valid-sync-token/><o:valid-sync-token/></d:error>",
            (PropertyTag("urn:other", "valid-sync-token"),),
        ),
    ],
)
def test_parse_dav_error_conditions_valid(
    payload: bytes, expected: tuple[PropertyTag, ...]
) -> None:
    """Valid `<DAV:error>` payloads return direct child Clark-notation tags."""
    assert parse_dav_error_conditions(payload) == expected


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"   ",
        b"Forbidden",
        b"<html><body>403 Forbidden</body></html>",
        b"<d:error xmlns:d='DAV:'><d:valid-sync-token/></d:error",
        b'<d:error xmlns:d="DAV:"/>',
        b'<error xmlns="urn:other"><valid-sync-token/></error>',
        b'<!DOCTYPE foo><d:error xmlns:d="DAV:"><d:valid-sync-token/></d:error>',
    ],
)
def test_parse_dav_error_conditions_non_matching_returns_empty(
    payload: bytes,
) -> None:
    """Empty, non-XML, malformed, DTD-bearing, or non-DAV payloads return an empty tuple."""
    assert parse_dav_error_conditions(payload) == ()


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (
            build_dav_error_xml(DAV, "lock-token-submitted", href=" /work/doc.ics "),
            (
                DavErrorCondition(
                    tag=PropertyTag(DAV, "lock-token-submitted"),
                    hrefs=("/work/doc.ics",),
                ),
            ),
        ),
        (
            build_dav_error_xml(CALDAV, "no-uid-conflict", href="/cal/existing.ics"),
            (
                DavErrorCondition(
                    tag=PropertyTag(CALDAV, "no-uid-conflict"),
                    hrefs=("/cal/existing.ics",),
                ),
            ),
        ),
        (
            build_need_privileges_xml(
                [
                    ("/cal/a.ics", PropertyTag(DAV, "write")),
                    ("   ", PropertyTag(DAV, "read")),
                ]
            ),
            (
                DavErrorCondition(
                    tag=DAV_NEED_PRIVILEGES,
                    hrefs=("/cal/a.ics",),
                ),
            ),
        ),
        (b"plain text error", ()),
    ],
)
def test_parse_dav_error_extracts_conditions_and_hrefs(
    payload: bytes, expected: tuple[DavErrorCondition, ...]
) -> None:
    """parse_dav_error extracts direct and need-privileges `<DAV:href>` values."""
    assert parse_dav_error(payload) == expected


def test_parse_error_multistatus_round_trips_entries() -> None:
    """parse_error_multistatus preserves href, HTTP status, and `<DAV:error>` conditions."""
    payload = build_error_multistatus_xml(
        [
            MultiStatusErrorEntry(
                href="/dst/sub/a.ics",
                status_code=423,
                lock_token_hrefs=("/dst/sub/a.ics",),
            ),
            MultiStatusErrorEntry(
                href="/src/private.ics",
                status_code=403,
                need_privileges=(("/src/private.ics", PropertyTag(DAV, "read")),),
            ),
            MultiStatusErrorEntry(href="/src/other.ics", status_code=403),
        ]
    )
    assert parse_error_multistatus(payload) == (
        MultiStatusErrorItem(
            href="/dst/sub/a.ics",
            status=423,
            conditions=(
                DavErrorCondition(
                    tag=PropertyTag(DAV, "lock-token-submitted"),
                    hrefs=("/dst/sub/a.ics",),
                ),
            ),
        ),
        MultiStatusErrorItem(
            href="/src/private.ics",
            status=403,
            conditions=(
                DavErrorCondition(
                    tag=DAV_NEED_PRIVILEGES,
                    hrefs=("/src/private.ics",),
                ),
            ),
        ),
        MultiStatusErrorItem(href="/src/other.ics", status=403),
    )


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (b"", ()),
        (b"not xml", ()),
        (b"<d:multistatus", ()),
        (b'<d:prop xmlns:d="DAV:"/>', ()),
        (b'<d:multistatus xmlns:d="DAV:"><d:response/></d:multistatus>', ()),
        (
            b'<d:multistatus xmlns:d="DAV:"><d:response>'
            b"<d:href>/a</d:href>"
            b"<d:status>HTTP/1.1 423 Locked</d:status>"
            b"<d:status>HTTP/1.1 403 Forbidden</d:status>"
            b"</d:response></d:multistatus>",
            (MultiStatusErrorItem(href="/a", status=0),),
        ),
        (
            b'<d:multistatus xmlns:d="DAV:"><d:response>'
            b"<d:href>/b</d:href>"
            b"</d:response></d:multistatus>",
            (MultiStatusErrorItem(href="/b", status=0),),
        ),
        (
            b'<d:multistatus xmlns:d="DAV:"><d:response>'
            b"<d:href>/a</d:href>"
            b"<d:href>/b</d:href>"
            b"<d:status>HTTP/1.1 423 Locked</d:status>"
            b"<d:error><d:lock-token-submitted><d:href>/a</d:href></d:lock-token-submitted></d:error>"
            b"</d:response></d:multistatus>",
            (
                MultiStatusErrorItem(
                    href="/a",
                    status=423,
                    conditions=(
                        DavErrorCondition(
                            tag=PropertyTag(DAV, "lock-token-submitted"),
                            hrefs=("/a",),
                        ),
                    ),
                ),
                MultiStatusErrorItem(
                    href="/b",
                    status=423,
                    conditions=(
                        DavErrorCondition(
                            tag=PropertyTag(DAV, "lock-token-submitted"),
                            hrefs=("/a",),
                        ),
                    ),
                ),
            ),
        ),
    ],
)
def test_parse_error_multistatus_edge_cases(
    payload: bytes, expected: tuple[MultiStatusErrorItem, ...]
) -> None:
    """parse_error_multistatus handles empty, malformed, missing, and duplicate status entries."""
    assert parse_error_multistatus(payload) == expected
