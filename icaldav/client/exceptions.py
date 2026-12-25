"""CalDAV client exception aliases and WWW-Authenticate helpers re-exported from `icaldav.webdav.client.exceptions`."""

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
    WebDavPreconditionError as CalDavPreconditionError,
)
from icaldav.webdav.client.exceptions import (
    WebDavResponseTooLargeError as CalDavResponseTooLargeError,
)
from icaldav.webdav.client.exceptions import (
    parse_www_authenticate as parse_www_authenticate,
)

__all__ = [
    "AuthChallenge",
    "CalDavAuthError",
    "CalDavError",
    "CalDavPreconditionError",
    "CalDavResponseTooLargeError",
    "parse_www_authenticate",
]
