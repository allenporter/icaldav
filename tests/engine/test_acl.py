"""Unit tests for ACL domain models and privilege tree (RFC 3744, RFC 4791 §6.1)."""

import pytest

from icaldav.engine.acl import (
    ALL_NON_ABSTRACT_PRIVILEGES,
    AccessControlEntry,
    AclPrecondition,
    AclPreconditionError,
    PrincipalMatchKind,
    SupportedPrivilege,
    default_owner_acl,
    deserialize_acl,
    flatten_non_abstract_privileges,
    serialize_acl,
    validate_acl_aces,
)
from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import CALDAV, DAV, CalDavPrivilege, DavPrivilege, DavProp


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


def test_access_control_entry_property_and_non_href_validation() -> None:
    """PROPERTY requires principal_property; non-HREF kinds forbid principal_href/property."""
    with pytest.raises(ValueError, match="PROPERTY requires principal_property"):
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.PROPERTY,
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
        )
    with pytest.raises(ValueError, match="must not set"):
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.ALL,
            principal_href="/principals/u/",
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
        )


def test_serialize_and_deserialize_acl_round_trip() -> None:
    """serialize_acl and deserialize_acl round-trip all principal kinds, invert, protected, and inherited."""
    aces = [
        AccessControlEntry(
            principal_href="/principals/alice/",
            grant=(PropertyTag(DAV, DavPrivilege.ALL),),
            protected=True,
        ),
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.PROPERTY,
            principal_property=PropertyTag(DAV, DavProp.OWNER),
            invert=True,
            deny=(PropertyTag(DAV, DavPrivilege.WRITE),),
            inherited_href="/",
        ),
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.AUTHENTICATED,
            grant=(PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),),
        ),
    ]
    assert deserialize_acl(serialize_acl(aces)) == aces


def test_validate_acl_aces_preconditions() -> None:
    """validate_acl_aces enforces recognized-principal, not-supported-privilege, and no-abstract."""
    with pytest.raises(AclPreconditionError) as exc_p:
        validate_acl_aces(
            [
                AccessControlEntry(
                    principal_href="/principals/missing/",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                )
            ],
            known_principal_hrefs={"/principals/user/"},
        )
    assert exc_p.value.condition == AclPrecondition.RECOGNIZED_PRINCIPAL

    with pytest.raises(AclPreconditionError) as exc_u:
        validate_acl_aces(
            [
                AccessControlEntry(
                    principal_kind=PrincipalMatchKind.ALL,
                    grant=(PropertyTag("urn:x", "bogus"),),
                )
            ],
            known_principal_hrefs=set(),
        )
    assert exc_u.value.condition == AclPrecondition.NOT_SUPPORTED_PRIVILEGE

    abstract_tree = (
        SupportedPrivilege(
            tag=PropertyTag(DAV, DavPrivilege.ALL),
            description="Abstract all",
            abstract=True,
        ),
    )
    with pytest.raises(AclPreconditionError) as exc_a:
        validate_acl_aces(
            [
                AccessControlEntry(
                    principal_kind=PrincipalMatchKind.ALL,
                    grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                )
            ],
            known_principal_hrefs=set(),
            supported_privileges=abstract_tree,
        )
    assert exc_a.value.condition == AclPrecondition.NO_ABSTRACT
