"""CalDAV client, local-first sync engine, auth providers, and exceptions."""

from icaldav.client.auth import BasicAuth, BearerAuth, OAuthAuth
from icaldav.client.client import CalDavClient
from icaldav.client.discovery import CalendarInfo
from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavConstraintError,
    CalDavError,
    CalDavInvalidDataError,
    CalDavLockError,
    CalDavNeedPrivilegesError,
    CalDavPreconditionError,
    CalDavPropfindDepthError,
    CalDavProtectedPropertyError,
    CalDavResponseTooLargeError,
    CalDavSyncTokenError,
    CalDavUidConflictError,
    CalDavUnsupportedReportError,
)
from icaldav.client.sync import (
    CalDavSyncManager,
    SyncItemError,
    SyncPath,
    SyncResult,
)

__all__ = [
    "BasicAuth",
    "BearerAuth",
    "CalDavAuthError",
    "CalDavClient",
    "CalDavConstraintError",
    "CalDavError",
    "CalDavInvalidDataError",
    "CalDavLockError",
    "CalDavNeedPrivilegesError",
    "CalDavPreconditionError",
    "CalDavPropfindDepthError",
    "CalDavProtectedPropertyError",
    "CalDavResponseTooLargeError",
    "CalDavSyncManager",
    "CalDavSyncTokenError",
    "CalDavUidConflictError",
    "CalDavUnsupportedReportError",
    "CalendarInfo",
    "OAuthAuth",
    "SyncItemError",
    "SyncPath",
    "SyncResult",
]
