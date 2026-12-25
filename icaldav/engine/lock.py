"""Compatibility re-exports of `icaldav.webdav.engine.lock`."""

from icaldav.webdav.engine.lock import (
    DEFAULT_LOCK_TIMEOUT_SECONDS as DEFAULT_LOCK_TIMEOUT_SECONDS,
)
from icaldav.webdav.engine.lock import (
    MAX_LOCK_TIMEOUT_SECONDS as MAX_LOCK_TIMEOUT_SECONDS,
)
from icaldav.webdav.engine.lock import (
    MAX_RFC4918_TIMEOUT_SECONDS as MAX_RFC4918_TIMEOUT_SECONDS,
)
from icaldav.webdav.engine.lock import (
    SUPPORTED_LOCKS as SUPPORTED_LOCKS,
)
from icaldav.webdav.engine.lock import (
    check_lock_compatibility as check_lock_compatibility,
)
from icaldav.webdav.engine.lock import (
    check_write_locks as check_write_locks,
)
from icaldav.webdav.engine.lock import (
    format_lock_timeout as format_lock_timeout,
)
from icaldav.webdav.engine.lock import (
    is_valid_absolute_uri as is_valid_absolute_uri,
)
from icaldav.webdav.engine.lock import (
    lock_covers_path as lock_covers_path,
)
from icaldav.webdav.engine.lock import (
    new_lock_token as new_lock_token,
)
from icaldav.webdav.engine.lock import (
    parse_lock_token_header as parse_lock_token_header,
)
from icaldav.webdav.engine.lock import (
    parse_refresh_if_token as parse_refresh_if_token,
)
from icaldav.webdav.engine.lock import (
    parse_timeout_header as parse_timeout_header,
)
