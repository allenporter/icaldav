"""CalDAV Access Control defaults layered over `icaldav.webdav.engine.acl` (RFC 3744, RFC 4791 §6.1)."""

from __future__ import annotations

from icaldav.protocol import CALDAV, CalDavPrivilege
from icaldav.webdav.engine.acl import (
    WEBDAV_SUPPORTED_PRIVILEGES,
    SupportedPrivilege,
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
