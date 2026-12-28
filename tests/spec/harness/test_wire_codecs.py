"""Zero-fixup canary self-tests for spec wire-helper ACL and privilege codecs."""

from __future__ import annotations

import pytest

from ..wire_helpers import parse_acl_aces, parse_current_user_privileges


def test_parse_current_user_privileges_rejects_malformed_or_non_200() -> None:
    """Zero-fixup canary: parse_current_user_privileges fails loudly on non-200 or malformed children."""
    non_200 = (
        b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>/cal/</D:href>'
        b"<D:propstat><D:prop><D:current-user-privilege-set/></D:prop>"
        b"<D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat>"
        b"</D:response></D:multistatus>"
    )
    with pytest.raises(AssertionError, match="200 OK"):
        parse_current_user_privileges(non_200)

    malformed = (
        b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>/cal/</D:href>'
        b"<D:propstat><D:prop><D:current-user-privilege-set>"
        b"<D:privilege><D:read/><D:write/></D:privilege>"
        b"</D:current-user-privilege-set></D:prop>"
        b"<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
        b"</D:response></D:multistatus>"
    )
    with pytest.raises(AssertionError, match="Malformed"):
        parse_current_user_privileges(malformed)


def test_acl_codec_parses_valid_principals_and_splits_immutable() -> None:
    """Codec preserves <D:property> child tag and separates protected/inherited ACEs."""
    xml = (
        '<D:acl xmlns:D="DAV:">'
        "<D:ace><D:principal><D:property><D:owner/></D:property></D:principal>"
        "<D:grant><D:privilege><D:all/></D:privilege></D:grant><D:protected/></D:ace>"
        "<D:ace><D:principal><D:all/></D:principal>"
        "<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        "</D:acl>"
    )
    mutable, immutable = parse_acl_aces(xml)
    assert mutable == [
        {
            "principal": "all",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}read"],
        }
    ]
    assert immutable == [
        {
            "principal": "property:{DAV:}owner",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
            "protected": True,
            "inherited": False,
        }
    ]


@pytest.mark.parametrize(
    "bad_xml",
    [
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href> /p/ </D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:bogus/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:principal><D:self/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:invert><D:principal><D:all/></D:principal><D:principal><D:self/></D:principal></D:invert><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant><D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege/></D:grant></D:ace></D:acl>',
    ],
)
def test_acl_codec_rejects_malformed_wire_xml(bad_xml: str) -> None:
    """Zero-fixup canary: malformed ACE XML fails loudly instead of normalizing."""
    with pytest.raises(AssertionError):
        parse_acl_aces(bad_xml)
