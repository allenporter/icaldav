"""Unit tests for ACL domain models and privilege tree (RFC 3744, RFC 4791 §6.1)."""

import pytest

from icaldav.engine.acl import (
    ALL_NON_ABSTRACT_PRIVILEGES,
    AccessControlEntry,
    SupportedPrivilege,
    default_owner_acl,
    flatten_non_abstract_privileges,
)
from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import CALDAV, DAV, CalDavPrivilege, DavPrivilege


def test_flatten_non_abstract_privileges_skips_abstract_nodes() -> None:
    """Abstract nodes are excluded while their non-abstract descendants are retained."""
    tree = (
        SupportedPrivilege(
            tag=PropertyTag(DAV, DavPrivilege.ALL),
            description="All",
            abstract=True,
            children=(
                SupportedPrivilege(
                    tag=PropertyTag(DAV, DavPrivilege.READ),
                    description="Read",
                ),
            ),
        ),
    )
    assert flatten_non_abstract_privileges(tree) == [
        PropertyTag(DAV, DavPrivilege.READ)
    ]


def test_default_privileges_include_caldav_read_free_busy() -> None:
    """CALDAV:read-free-busy is non-abstract and present in ALL_NON_ABSTRACT_PRIVILEGES."""
    assert (
        PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY)
        in ALL_NON_ABSTRACT_PRIVILEGES
    )
    assert PropertyTag(DAV, DavPrivilege.ALL) in ALL_NON_ABSTRACT_PRIVILEGES


def test_default_owner_acl_grants_all_or_empty() -> None:
    """default_owner_acl returns an owner DAV:all ACE or empty list when owner is absent."""
    assert default_owner_acl(None) == []
    assert default_owner_acl("") == []
    aces = default_owner_acl("/principals/user/")
    assert len(aces) == 1
    assert aces[0].principal_href == "/principals/user/"
    assert aces[0].grant == (PropertyTag(DAV, DavPrivilege.ALL),)
    assert aces[0].deny == ()


@pytest.mark.parametrize(
    ("principal_href", "grant", "deny", "match"),
    [
        (
            "",
            (PropertyTag(DAV, DavPrivilege.READ),),
            (),
            "non-empty principal_href",
        ),
        (
            "/principals/u/",
            (),
            (),
            "exactly one non-empty grant or deny",
        ),
        (
            "/principals/u/",
            (PropertyTag(DAV, DavPrivilege.READ),),
            (PropertyTag(DAV, DavPrivilege.WRITE),),
            "exactly one non-empty grant or deny",
        ),
    ],
)
def test_access_control_entry_rejects_invalid_combinations(
    principal_href: str,
    grant: tuple[PropertyTag, ...],
    deny: tuple[PropertyTag, ...],
    match: str,
) -> None:
    """AccessControlEntry enforces non-empty principal_href and XOR grant/deny."""
    with pytest.raises(ValueError, match=match):
        AccessControlEntry(principal_href=principal_href, grant=grant, deny=deny)
