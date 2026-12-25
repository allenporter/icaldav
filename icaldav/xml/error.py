"""Compatibility re-exports of `icaldav.webdav.xml.error`."""

from icaldav.webdav.xml.error import (
    DAV_VALID_SYNC_TOKEN as DAV_VALID_SYNC_TOKEN,
)
from icaldav.webdav.xml.error import (
    MultiStatusErrorEntry as MultiStatusErrorEntry,
)
from icaldav.webdav.xml.error import (
    build_dav_error_xml as build_dav_error_xml,
)
from icaldav.webdav.xml.error import (
    build_error_multistatus_xml as build_error_multistatus_xml,
)
from icaldav.webdav.xml.error import (
    build_lock_token_submitted_xml as build_lock_token_submitted_xml,
)
from icaldav.webdav.xml.error import (
    build_need_privileges_xml as build_need_privileges_xml,
)
from icaldav.webdav.xml.error import (
    parse_dav_error_conditions as parse_dav_error_conditions,
)
