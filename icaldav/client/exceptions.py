"""CalDAV client exception aliases, CalDAV precondition classes, and WWW-Authenticate helpers."""

from icaldav.protocol import CALDAV
from icaldav.webdav.client.exceptions import (
    AuthChallenge as AuthChallenge,
)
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
    WebDavResponseTooLargeError as CalDavResponseTooLargeError,
)
from icaldav.webdav.client.exceptions import (
    WebDavSyncTokenError as CalDavSyncTokenError,
)
from icaldav.webdav.client.exceptions import (
    WebDavUnsupportedReportError as CalDavUnsupportedReportError,
)
from icaldav.webdav.client.exceptions import (
    parse_www_authenticate as parse_www_authenticate,
)
from icaldav.webdav.store.types import PropertyTag


class CalDavUidConflictError(CalDavPreconditionError):
    """Precondition error for `CALDAV:no-uid-conflict` (RFC 4791 §5.3.2.1)."""


class CalDavInvalidDataError(CalDavPreconditionError):
    """Precondition error for invalid or unsupported iCalendar data/components (RFC 4791 §5.3.2.1)."""


class CalDavConstraintError(CalDavPreconditionError):
    """Precondition error for CalDAV collection size/date/recurrence/location limits (RFC 4791 §5.3.2.1)."""


CALDAV_ERROR_CLASSES: dict[PropertyTag, type[CalDavPreconditionError]] = {
    PropertyTag(CALDAV, "no-uid-conflict"): CalDavUidConflictError,
    PropertyTag(CALDAV, "supported-calendar-data"): CalDavInvalidDataError,
    PropertyTag(CALDAV, "valid-calendar-data"): CalDavInvalidDataError,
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
    "AuthChallenge",
    "CalDavAuthError",
    "CalDavConstraintError",
    "CalDavError",
    "CalDavInvalidDataError",
    "CalDavLockError",
    "CalDavMultiStatusError",
    "CalDavNeedPrivilegesError",
    "CalDavPreconditionError",
    "CalDavPropfindDepthError",
    "CalDavProtectedPropertyError",
    "CalDavResponseTooLargeError",
    "CalDavSyncTokenError",
    "CalDavUidConflictError",
    "CalDavUnsupportedReportError",
    "parse_www_authenticate",
]
