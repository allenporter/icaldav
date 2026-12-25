"""CalDAV Access Control defaults layered over `icaldav.webdav.engine.acl` (RFC 3744, RFC 4791 §6.1)."""

from __future__ import annotations

from collections.abc import Collection, Sequence

from icaldav.protocol import CALDAV, CalDavPrivilege
from icaldav.webdav.engine.acl import (
    WEBDAV_SUPPORTED_PRIVILEGES,
    AccessControlEntry,
    SupportedPrivilege,
)
from icaldav.webdav.engine.acl import (
    evaluate_privileges as _webdav_evaluate_privileges,
)
from icaldav.webdav.engine.acl import (
    flatten_non_abstract_privileges as _webdav_flatten_non_abstract_privileges,
)
from icaldav.webdav.engine.acl import (
    validate_acl_aces as _webdav_validate_acl_aces,
)
from icaldav.webdav.protocol import DAV, DavPrivilege
from icaldav.webdav.store.types import PropertyTag

# Extend the RFC 3744 privilege tree by nesting CALDAV:read-free-busy under DAV:read (RFC 4791 §6.1.1).
_WEBDAV_ROOT = WEBDAV_SUPPORTED_PRIVILEGES[0]
DEFAULT_SUPPORTED_PRIVILEGES: tuple[SupportedPrivilege, ...] = (
    SupportedPrivilege(
        tag=_WEBDAV_ROOT.tag,
        description=_WEBDAV_ROOT.description,
        children=tuple(
            SupportedPrivilege(
                tag=child.tag,
                description=child.description,
                children=(
                    *child.children,
                    SupportedPrivilege(
                        tag=PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),
                        description="Read free/busy time information",
                    ),
                ),
                abstract=child.abstract,
            )
            if child.tag == PropertyTag(DAV, DavPrivilege.READ)
            else child
            for child in _WEBDAV_ROOT.children
        ),
        abstract=_WEBDAV_ROOT.abstract,
    ),
)


def flatten_non_abstract_privileges(
    tree: tuple[SupportedPrivilege, ...] = DEFAULT_SUPPORTED_PRIVILEGES,
) -> list[PropertyTag]:
    """Return all non-abstract privilege tags in `tree` in pre-order."""
    return _webdav_flatten_non_abstract_privileges(tree)


ALL_NON_ABSTRACT_PRIVILEGES: tuple[PropertyTag, ...] = tuple(
    flatten_non_abstract_privileges()
)


def evaluate_privileges(
    aces: Sequence[AccessControlEntry],
    *,
    current_principal_href: str | None,
    principal_groups: Collection[str] = (),
    owner_href: str | None = None,
    resource_href: str | None = None,
    supported_privileges: tuple[SupportedPrivilege, ...] = DEFAULT_SUPPORTED_PRIVILEGES,
) -> list[PropertyTag]:
    """Evaluate RFC 3744 §6 ordered ACEs defaulting to the CalDAV privilege hierarchy."""
    return _webdav_evaluate_privileges(
        aces,
        current_principal_href=current_principal_href,
        principal_groups=principal_groups,
        owner_href=owner_href,
        resource_href=resource_href,
        supported_privileges=supported_privileges,
    )


def validate_acl_aces(
    aces: Sequence[AccessControlEntry],
    *,
    known_principal_hrefs: Collection[str],
    supported_privileges: tuple[SupportedPrivilege, ...] = DEFAULT_SUPPORTED_PRIVILEGES,
) -> None:
    """Validate submitted ACEs against RFC 3744 §8.1.1 preconditions using the CalDAV privilege hierarchy."""
    _webdav_validate_acl_aces(
        aces,
        known_principal_hrefs=known_principal_hrefs,
        supported_privileges=supported_privileges,
    )
