"""Unit tests for ACL domain models and privilege tree (RFC 3744, RFC 4791 §6.1)."""

from functools import partial

import pytest

from icaldav.engine.acl import DEFAULT_SUPPORTED_PRIVILEGES
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    AclPrecondition,
    AclPreconditionError,
    PrincipalMatchKind,
    SupportedPrivilege,
    default_owner_acl,
    deserialize_acl,
    flatten_non_abstract_privileges,
    serialize_acl,
)
from icaldav.webdav.engine.acl import (
    evaluate_privileges as _webdav_evaluate_privileges,
)
from icaldav.webdav.engine.acl import (
    validate_acl_aces as _webdav_validate_acl_aces,
)
from icaldav.webdav.engine.acl_conflicts import validate_protected_ace_conflicts
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege, DavProp
from icaldav.xml.namespaces import CALDAV, CalDavPrivilege

ALL_NON_ABSTRACT_PRIVILEGES = tuple(
    flatten_non_abstract_privileges(DEFAULT_SUPPORTED_PRIVILEGES)
)
evaluate_privileges = partial(
    _webdav_evaluate_privileges, supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES
)
validate_acl_aces = partial(
    _webdav_validate_acl_aces, supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES
)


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


def test_evaluate_privileges_first_match_and_aggregate_denial() -> None:
    """evaluate_privileges enforces first-match ordering and prevents aggregate grant over denied sub-privileges."""
    # Empty ACL fails closed
    assert evaluate_privileges([], current_principal_href="/principals/alice/") == []

    # Deny write before grant all -> grants read/acl/unlock but NOT write or all
    aces = [
        AccessControlEntry(
            principal_href="/principals/bob/",
            deny=(PropertyTag(DAV, DavPrivilege.WRITE),),
        ),
        AccessControlEntry(
            principal_href="/principals/bob/",
            grant=(PropertyTag(DAV, DavPrivilege.ALL),),
        ),
    ]
    privs = set(evaluate_privileges(aces, current_principal_href="/principals/bob/"))
    assert PropertyTag(DAV, DavPrivilege.READ) in privs
    assert PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY) in privs
    assert PropertyTag(DAV, DavPrivilege.WRITE) not in privs
    assert PropertyTag(DAV, DavPrivilege.WRITE_CONTENT) not in privs
    assert PropertyTag(DAV, DavPrivilege.ALL) not in privs


def test_evaluate_privileges_all_principal_kinds_and_invert() -> None:
    """evaluate_privileges supports all, authenticated, unauthenticated, self, property(owner), and invert."""
    aces = [
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.UNAUTHENTICATED,
            grant=(PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),),
        ),
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.SELF,
            grant=(PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES),),
        ),
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.PROPERTY,
            principal_property=PropertyTag(DAV, DavProp.OWNER),
            grant=(PropertyTag(DAV, DavPrivilege.WRITE_ACL),),
        ),
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.AUTHENTICATED,
            invert=True,
            deny=(PropertyTag(DAV, DavPrivilege.READ),),
        ),
    ]
    unauth = set(evaluate_privileges(aces, current_principal_href=None))
    assert unauth == {PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY)}

    self_owner = set(
        evaluate_privileges(
            aces,
            current_principal_href="/principals/alice/",
            owner_href="/principals/alice/",
            resource_href="/principals/alice/",
        )
    )
    assert PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES) in self_owner
    assert PropertyTag(DAV, DavPrivilege.WRITE_ACL) in self_owner
    assert PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY) not in self_owner


@pytest.mark.parametrize(
    ("ace_href", "known"),
    [
        ("/principals/user", {"/principals/user/"}),
        ("/principals/user/", {"/principals/user"}),
        (
            "http://example.com/principals/user",
            {"http://example.com/principals/user/"},
        ),
        (
            "http://example.com:80/principals/user/",
            {"http://example.com/principals/user/"},
        ),
        (
            "https://example.com:443/principals/user/",
            {"https://example.com/principals/user/"},
        ),
        (
            "http://example.com:/principals/user/",
            {"http://example.com/principals/user/"},
        ),
        (
            "http://[::1]:80/principals/user/",
            {"http://[::1]/principals/user/"},
        ),
    ],
    ids=[
        "path-no-slash",
        "known-no-slash",
        "matching-origin",
        "http-default-port",
        "https-default-port",
        "empty-port",
        "ipv6-default-port",
    ],
)
def test_validate_acl_aces_accepts_normalized_hrefs(
    ace_href: str, known: set[str]
) -> None:
    """validate_acl_aces accepts equivalent trailing slashes, default/empty ports, and IPv6 origins."""
    aces = [
        AccessControlEntry(
            principal_href=ace_href,
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
        )
    ]
    validate_acl_aces(aces, known_principal_hrefs=known)


@pytest.mark.parametrize(
    "ace_href",
    [
        "https://evil.example/principals/user/",
        "//evil.example/principals/user/",
        "/principals/user/?x=1",
        "/principals/user/?",
        "/principals/user/#frag",
        "/principals/user/#",
        "/principals/user/\n",
        "http://example.com/principals/user\\/",
        "http://example.com:bad/principals/user/",
    ],
    ids=[
        "cross-origin",
        "scheme-relative",
        "query",
        "empty-query",
        "fragment",
        "empty-fragment",
        "newline",
        "backslash",
        "bad-port",
    ],
)
def test_validate_acl_aces_rejects_unsafe_hrefs(ace_href: str) -> None:
    """validate_acl_aces preserves origin and rejects query, fragment, and invalid URLs."""
    aces = [
        AccessControlEntry(
            principal_href=ace_href,
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
        )
    ]
    with pytest.raises(AclPreconditionError) as exc:
        validate_acl_aces(aces, known_principal_hrefs={"/principals/user/"})
    assert exc.value.condition == AclPrecondition.RECOGNIZED_PRINCIPAL


def test_validate_and_evaluate_unsupported_principal_property_fails_closed() -> None:
    """Unsupported DAV:property matchers fail validation and fail closed even under DAV:invert."""
    unsupported_ace = AccessControlEntry(
        principal_kind=PrincipalMatchKind.PROPERTY,
        principal_property=PropertyTag(DAV, DavProp.GROUP),
        invert=True,
        grant=(PropertyTag(DAV, DavPrivilege.ALL),),
    )
    with pytest.raises(AclPreconditionError) as exc:
        validate_acl_aces([unsupported_ace], known_principal_hrefs=set())
    assert exc.value.condition == AclPrecondition.ALLOWED_PRINCIPAL

    validate_acl_aces(
        [
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.PROPERTY,
                principal_property=PropertyTag(DAV, DavProp.OWNER),
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            )
        ],
        known_principal_hrefs=set(),
    )

    assert (
        evaluate_privileges(
            [unsupported_ace],
            current_principal_href="/principals/alice/",
            owner_href="/principals/owner/",
        )
        == []
    )


def test_evaluate_privileges_matches_groups_across_href_property_self_and_invert() -> (
    None
):
    """Group membership matches HREF, PROPERTY(owner), SELF, and DAV:invert; anon never matches groups."""
    read_tag = PropertyTag(DAV, DavPrivilege.READ)
    href_ace = AccessControlEntry(principal_href="/principals/team/", grant=(read_tag,))
    prop_ace = AccessControlEntry(
        principal_kind=PrincipalMatchKind.PROPERTY,
        principal_property=PropertyTag(DAV, DavProp.OWNER),
        grant=(read_tag,),
    )
    self_ace = AccessControlEntry(
        principal_kind=PrincipalMatchKind.SELF,
        grant=(read_tag,),
    )
    inv_ace = AccessControlEntry(
        principal_href="/principals/team/",
        invert=True,
        grant=(read_tag,),
    )

    assert read_tag in evaluate_privileges(
        [href_ace],
        current_principal_href="/principals/alice/",
        principal_groups=("/principals/team",),
    )
    assert read_tag in evaluate_privileges(
        [prop_ace],
        current_principal_href="/principals/alice/",
        principal_groups=("/principals/team/",),
        owner_href="/principals/team",
    )
    assert read_tag in evaluate_privileges(
        [self_ace],
        current_principal_href="/principals/alice/",
        principal_groups=("/principals/team/",),
        resource_href="/principals/team/",
    )
    assert (
        evaluate_privileges(
            [inv_ace],
            current_principal_href="/principals/alice/",
            principal_groups=("/principals/team/",),
        )
        == []
    )
    assert read_tag in evaluate_privileges(
        [inv_ace],
        current_principal_href="/principals/carol/",
        principal_groups=(),
    )
    # Unauthenticated callers must ignore any supplied principal_groups.
    assert (
        evaluate_privileges(
            [href_ace],
            current_principal_href=None,
            principal_groups=("/principals/team/",),
        )
        == []
    )
    assert (
        evaluate_privileges(
            [prop_ace],
            current_principal_href=None,
            principal_groups=("/principals/team/",),
            owner_href="/principals/team/",
        )
        == []
    )
    assert (
        evaluate_privileges(
            [self_ace],
            current_principal_href=None,
            principal_groups=("/principals/team/",),
            resource_href="/principals/team/",
        )
        == []
    )
    # Blank group entries must not normalize to "/".
    assert (
        evaluate_privileges(
            [self_ace],
            current_principal_href="/principals/carol/",
            principal_groups=("", "   "),
            resource_href="/",
        )
        == []
    )


def test_evaluate_privileges_group_deny_and_user_grant_first_match() -> None:
    """First-match ordering applies identically across group and user ACEs."""
    read_tag = PropertyTag(DAV, DavPrivilege.READ)
    group_deny = AccessControlEntry(
        principal_href="/principals/team/", deny=(read_tag,)
    )
    user_grant = AccessControlEntry(
        principal_href="/principals/alice/", grant=(read_tag,)
    )
    assert (
        evaluate_privileges(
            [group_deny, user_grant],
            current_principal_href="/principals/alice/",
            principal_groups=("/principals/team/",),
        )
        == []
    )
    assert read_tag in evaluate_privileges(
        [user_grant, group_deny],
        current_principal_href="/principals/alice/",
        principal_groups=("/principals/team/",),
    )


@pytest.mark.parametrize(
    ("protected_ace", "submitted_ace", "owner_href", "resource_href", "groups"),
    [
        # Direct href grant vs aggregate/child deny
        (
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(PropertyTag(DAV, DavPrivilege.WRITE),),
                protected=True,
            ),
            AccessControlEntry(
                principal_href="/principals/alice/",
                deny=(PropertyTag(DAV, DavPrivilege.WRITE_CONTENT),),
            ),
            None,
            None,
            {},
        ),
        # Symmetric: protected deny vs submitted grant
        (
            AccessControlEntry(
                principal_href="/principals/bob/",
                deny=(PropertyTag(DAV, DavPrivilege.WRITE),),
                protected=True,
            ),
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(PropertyTag(DAV, DavPrivilege.ALL),),
            ),
            None,
            None,
            {},
        ),
        # RFC 3744 §8.1.3: protected DAV:owner grant vs submitted owner href deny
        (
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.PROPERTY,
                principal_property=PropertyTag(DAV, DavProp.OWNER),
                grant=(PropertyTag(DAV, DavPrivilege.WRITE),),
                protected=True,
            ),
            AccessControlEntry(
                principal_href="/principals/alice/",
                deny=(PropertyTag(DAV, DavPrivilege.WRITE),),
            ),
            "/principals/alice/",
            "/cal/",
            {},
        ),
        # Group overlap via shared transitive member
        (
            AccessControlEntry(
                principal_href="/principals/team-a/",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
                protected=True,
            ),
            AccessControlEntry(
                principal_href="/principals/team-b/",
                deny=(PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),),
            ),
            None,
            None,
            {"/principals/bob/": ("/principals/team-a/", "/principals/team-b/")},
        ),
        # SELF on group principal vs member href
        (
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.SELF,
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
                protected=True,
            ),
            AccessControlEntry(
                principal_href="/principals/alice/",
                deny=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            None,
            "/principals/team/",
            {"/principals/alice/": ("/principals/team/",)},
        ),
        # Invert vs authenticated catches hypothetical future principal even in single-user store
        (
            AccessControlEntry(
                principal_href="/principals/alice/",
                invert=True,
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
                protected=True,
            ),
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.AUTHENTICATED,
                deny=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            None,
            None,
            {},
        ),
    ],
    ids=[
        "href-aggregate-privilege",
        "symmetric-protected-deny",
        "property-owner-vs-href",
        "shared-group-member",
        "self-group-vs-member",
        "invert-future-authenticated",
    ],
)
def test_validate_protected_ace_conflicts_rejects_conflicts(
    protected_ace: AccessControlEntry,
    submitted_ace: AccessControlEntry,
    owner_href: str | None,
    resource_href: str | None,
    groups: dict[str, tuple[str, ...]],
) -> None:
    """Conflicting submitted ACEs fail with AclPrecondition.NO_PROTECTED_ACE_CONFLICT."""
    with pytest.raises(AclPreconditionError) as exc:
        validate_protected_ace_conflicts(
            [submitted_ace],
            [protected_ace],
            supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES,
            owner_href=owner_href,
            resource_href=resource_href,
            resource_is_principal=bool(
                resource_href and resource_href.startswith("/principals/")
            ),
            principal_groups_by_href=groups,
        )
    assert exc.value.condition == AclPrecondition.NO_PROTECTED_ACE_CONFLICT


@pytest.mark.parametrize(
    ("protected_ace", "submitted_ace", "owner_href", "resource_href"),
    [
        # Same polarity (both grant)
        (
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                protected=True,
            ),
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            None,
            None,
        ),
        # Disjoint privileges
        (
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(PropertyTag(DAV, DavPrivilege.WRITE),),
                protected=True,
            ),
            AccessControlEntry(
                principal_href="/principals/alice/",
                deny=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            None,
            None,
        ),
        # Disjoint authenticated vs unauthenticated
        (
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.AUTHENTICATED,
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
                protected=True,
            ),
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.UNAUTHENTICATED,
                deny=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            None,
            None,
        ),
        # Disjoint alice vs invert(alice)
        (
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
                protected=True,
            ),
            AccessControlEntry(
                principal_href="/principals/alice/",
                invert=True,
                deny=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            None,
            None,
        ),
        # SELF on non-principal matches empty set
        (
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.SELF,
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
                protected=True,
            ),
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.ALL,
                deny=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            None,
            "/cal/ev.ics",
        ),
        # invert(all) matches empty set
        (
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.ALL,
                invert=True,
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
                protected=True,
            ),
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.ALL,
                deny=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            None,
            None,
        ),
    ],
    ids=[
        "same-action",
        "disjoint-privileges",
        "auth-vs-unauth",
        "alice-vs-invert-alice",
        "self-on-non-principal",
        "invert-all-empty",
    ],
)
def test_validate_protected_ace_conflicts_allows_disjoint_aces(
    protected_ace: AccessControlEntry,
    submitted_ace: AccessControlEntry,
    owner_href: str | None,
    resource_href: str | None,
) -> None:
    """Non-conflicting submitted ACEs pass protected ACE conflict validation."""
    validate_protected_ace_conflicts(
        [submitted_ace],
        [protected_ace],
        supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES,
        owner_href=owner_href,
        resource_href=resource_href,
    )
