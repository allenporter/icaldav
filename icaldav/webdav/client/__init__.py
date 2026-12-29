"""Self-contained asynchronous WebDAV client subpackage."""

from icaldav.webdav.client import auth, exceptions
from icaldav.webdav.client.client import (
    AddMemberResult,
    OptionsResult,
    WebDavClient,
    WebDavStreamResponse,
)
from icaldav.webdav.client.lock import LockResult
from icaldav.webdav.client.transport import RetryPolicy

__all__ = [
    "AddMemberResult",
    "LockResult",
    "OptionsResult",
    "RetryPolicy",
    "WebDavClient",
    "WebDavStreamResponse",
    "auth",
    "exceptions",
]
