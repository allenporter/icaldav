"""WebDAV / CalDAV Access Control domain models and privilege tree (RFC 3744, RFC 4791 §6.1).

RFC References:
    - RFC 3744 Section 3: Privileges and Aggregation of Predefined Privileges (§3.12).
    - RFC 3744 Section 5.3: DAV:supported-privilege-set.
    - RFC 3744 Section 5.4: DAV:current-user-privilege-set.
    - RFC 3744 Section 5.5: DAV:acl.
    - RFC 4791 Section 6.1.1: CALDAV:read-free-busy Privilege.
"""

from __future__ import annotations

from dataclasses import dataclass

from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import CALDAV, DAV, CalDavPrivilege, DavPrivilege


@dataclass(frozen=True)
class SupportedPrivilege:
    """A node in the RFC 3744 §5.3 DAV:supported-privilege-set hierarchy."""

    tag: PropertyTag
    """Qualified privilege element tag (e.g. PropertyTag(DAV, DavPrivilege.READ))."""

    description: str
    """Human-readable English description for `<DAV:description xml:lang="en">`."""

    children: tuple[SupportedPrivilege, ...] = ()
    """Nested privileges aggregated by this privilege."""

    abstract: bool = False
    """Whether this privilege is abstract and cannot be used directly in an ACE."""


@dataclass(frozen=True)
class AccessControlEntry:
    """Domain representation of a single RFC 3744 §5.5 `<DAV:ace>` entry."""

    principal_href: str
    """Principal URL href matching a specific principal (`<DAV:href>`)."""

    grant: tuple[PropertyTag, ...] = ()
    """Privileges granted by this ACE (mutually exclusive with `deny`)."""

    deny: tuple[PropertyTag, ...] = ()
    """Privileges denied by this ACE (mutually exclusive with `grant`)."""

    protected: bool = False
    """Whether this ACE is server-protected (`<DAV:protected/>`, RFC 3744 §5.5.3)."""

    def __post_init__(self) -> None:
        if not self.principal_href:
            raise ValueError("AccessControlEntry requires a non-empty principal_href")
        if bool(self.grant) == bool(self.deny):
            raise ValueError(
                "AccessControlEntry requires exactly one non-empty grant or deny privilege tuple"
            )


DEFAULT_SUPPORTED_PRIVILEGES: tuple[SupportedPrivilege, ...] = (
    SupportedPrivilege(
        tag=PropertyTag(DAV, DavPrivilege.ALL),
        description="Any operation",
        children=(
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.READ),
                description="Read any object",
                children=(
                    SupportedPrivilege(
                        tag=PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),
                        description="Read free/busy time information",
                    ),
                ),
            ),
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.WRITE),
                description="Write any object",
                children=(
                    SupportedPrivilege(
                        tag=PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES),
                        description="Write properties",
                    ),
                    SupportedPrivilege(
                        tag=PropertyTag(DAV, DavPrivilege.WRITE_CONTENT),
                        description="Write resource content",
                    ),
                    SupportedPrivilege(
                        tag=PropertyTag(DAV, DavPrivilege.BIND),
                        description="Add new member resources",
                    ),
                    SupportedPrivilege(
                        tag=PropertyTag(DAV, DavPrivilege.UNBIND),
                        description="Remove member resources",
                    ),
                ),
            ),
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.UNLOCK),
                description="Unlock resource",
            ),
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.READ_ACL),
                description="Read access control list",
            ),
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.WRITE_ACL),
                description="Write access control list",
            ),
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.READ_CURRENT_USER_PRIVILEGE_SET),
                description="Read current user privilege set",
            ),
        ),
    ),
)


def flatten_non_abstract_privileges(
    tree: tuple[SupportedPrivilege, ...] = DEFAULT_SUPPORTED_PRIVILEGES,
) -> list[PropertyTag]:
    """Return all non-abstract privilege tags in `tree` in pre-order."""
    result: list[PropertyTag] = []
    for node in tree:
        if not node.abstract:
            result.append(node.tag)
        result.extend(flatten_non_abstract_privileges(node.children))
    return result


ALL_NON_ABSTRACT_PRIVILEGES: tuple[PropertyTag, ...] = tuple(
    flatten_non_abstract_privileges()
)


def default_owner_acl(owner_href: str | None) -> list[AccessControlEntry]:
    """Build the default resource ACL granting DAV:all to `owner_href`."""
    if not owner_href:
        return []
    return [
        AccessControlEntry(
            principal_href=owner_href,
            grant=(PropertyTag(DAV, DavPrivilege.ALL),),
        )
    ]
