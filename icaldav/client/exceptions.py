"""CalDAV client exception aliases and CalDAV precondition classes."""

from icaldav.protocol import CALDAV
from icaldav.protocol import CalDavError as CalDavErrorTag
from icaldav.webdav.client.exceptions import (
    WebDavAuthError as CalDavAuthError,
)
from icaldav.webdav.client.exceptions import (
    WebDavError as CalDavError,
)
from icaldav.webdav.client.exceptions import (
    WebDavLockError as CalDavLockError,
)
from icaldav.webdav.client.exceptions import (
    WebDavMkcolError as CalDavMkcolError,
)
from icaldav.webdav.client.exceptions import (
    WebDavMultiStatusError as CalDavMultiStatusError,
)
from icaldav.webdav.client.exceptions import (
    WebDavNeedPrivilegesError as CalDavNeedPrivilegesError,
)
from icaldav.webdav.client.exceptions import (
    WebDavPreconditionError as CalDavPreconditionError,
)
from icaldav.webdav.client.exceptions import (
    WebDavPropfindDepthError as CalDavPropfindDepthError,
)
from icaldav.webdav.client.exceptions import (
    WebDavProtectedPropertyError as CalDavProtectedPropertyError,
)
from icaldav.webdav.client.exceptions import (
    WebDavRedirectError as CalDavRedirectError,
)
from icaldav.webdav.client.exceptions import (
    WebDavResponseTooLargeError as CalDavResponseTooLargeError,
)
from icaldav.webdav.client.exceptions import (
    WebDavSyncTokenError as CalDavSyncTokenError,
)
from icaldav.webdav.client.exceptions import (
    WebDavUnsupportedReportError as CalDavUnsupportedReportError,
)
from icaldav.webdav.store.types import PropertyTag


class CalDavNotFoundError(CalDavError):
    """Exception raised when a target calendar resource or item is not found."""


class CalDavUidConflictError(CalDavPreconditionError):
    """Precondition error for `CALDAV:no-uid-conflict` (RFC 4791 §5.3.2.1)."""


class CalDavInvalidDataError(CalDavPreconditionError):
    """Precondition error for invalid/unsupported iCalendar data, components, or time zones (RFC 4791 §5.3.2.1, RFC 7809)."""


class CalDavConstraintError(CalDavPreconditionError):
    """Precondition error for CalDAV collection size/date/recurrence/location limits (RFC 4791 §5.3.2.1)."""


CALDAV_ERROR_CLASSES: dict[PropertyTag, type[CalDavPreconditionError]] = {
    PropertyTag(CALDAV, "no-uid-conflict"): CalDavUidConflictError,
    PropertyTag(CALDAV, "supported-calendar-data"): CalDavInvalidDataError,
    PropertyTag(CALDAV, "valid-calendar-data"): CalDavInvalidDataError,
    PropertyTag(CALDAV, CalDavErrorTag.VALID_TIMEZONE): CalDavInvalidDataError,
    PropertyTag(CALDAV, "valid-calendar-object-resource"): CalDavInvalidDataError,
    PropertyTag(CALDAV, "supported-calendar-component"): CalDavInvalidDataError,
    PropertyTag(CALDAV, "calendar-collection-location-ok"): CalDavConstraintError,
    PropertyTag(CALDAV, "max-resource-size"): CalDavConstraintError,
    PropertyTag(CALDAV, "min-date-time"): CalDavConstraintError,
    PropertyTag(CALDAV, "max-date-time"): CalDavConstraintError,
    PropertyTag(CALDAV, "max-instances"): CalDavConstraintError,
    PropertyTag(CALDAV, "max-attendees-per-instance"): CalDavConstraintError,
}

__all__ = [
    "CALDAV_ERROR_CLASSES",
    "CalDavAuthError",
    "CalDavConstraintError",
    "CalDavError",
    "CalDavInvalidDataError",
    "CalDavLockError",
    "CalDavMkcolError",
    "CalDavMultiStatusError",
    "CalDavNeedPrivilegesError",
    "CalDavNotFoundError",
    "CalDavPreconditionError",
    "CalDavPropfindDepthError",
    "CalDavProtectedPropertyError",
    "CalDavRedirectError",
    "CalDavResponseTooLargeError",
    "CalDavSyncTokenError",
    "CalDavUidConflictError",
    "CalDavUnsupportedReportError",
]
