"""Self-contained asynchronous WebDAV client subpackage."""

from icaldav.webdav.client import auth, exceptions
from icaldav.webdav.client.client import (
    AddMemberResult,
    WebDavClient,
    WebDavStreamResponse,
)
from icaldav.webdav.client.lock import LockResult
from icaldav.webdav.client.options import OptionsResult
from icaldav.webdav.client.transport import RetryPolicy
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    SupportedPrivilege,
)

__all__ = [
    "AccessControlEntry",
    "AddMemberResult",
    "LockResult",
    "OptionsResult",
    "PrincipalMatchKind",
    "RetryPolicy",
    "SupportedPrivilege",
    "WebDavClient",
    "WebDavStreamResponse",
    "auth",
    "exceptions",
]
