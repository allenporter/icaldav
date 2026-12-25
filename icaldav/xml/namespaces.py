"""CalDAV XML namespace constants, prefix registration, and WebDAV re-exports.

Registers the `c` (`CALDAV:`) and `cs` (`http://calendarserver.org/ns/`) prefixes
on top of `icaldav.webdav.xml.namespaces` (which registers `d` for `DAV:`).
"""

import xml.etree.ElementTree as ET

from icaldav.protocol import (
    CALDAV as CALDAV,
)
from icaldav.protocol import (
    CALSERVER as CALSERVER,
)
from icaldav.protocol import (
    CalDavDataTag as CalDavDataTag,
)
from icaldav.protocol import (
    CalDavFilterTag as CalDavFilterTag,
)
from icaldav.protocol import (
    CalDavPrivilege as CalDavPrivilege,
)
from icaldav.protocol import (
    CalDavProp as CalDavProp,
)
from icaldav.protocol import (
    CalDavReport as CalDavReport,
)
from icaldav.protocol import (
    CalServerProp as CalServerProp,
)
from icaldav.webdav.xml.namespaces import qname

ET.register_namespace("c", CALDAV)
ET.register_namespace("cs", CALSERVER)

CALDAV_CALENDAR_QUERY = qname(CALDAV, CalDavReport.CALENDAR_QUERY)
CALDAV_CALENDAR_MULTIGET = qname(CALDAV, CalDavReport.CALENDAR_MULTIGET)
CALDAV_FREE_BUSY_QUERY = qname(CALDAV, CalDavReport.FREE_BUSY_QUERY)
