"""Unit tests for `<DAV:error>` XML serialization and condition parsing."""

import pytest

from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.error import (
    DAV_NEED_PRIVILEGES,
    DAV_VALID_SYNC_TOKEN,
    DavErrorCondition,
    build_dav_error_xml,
    build_need_privileges_xml,
    parse_dav_error,
    parse_dav_error_conditions,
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
