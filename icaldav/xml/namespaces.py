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
from icaldav.webdav.xml.namespaces import (
    DAV as DAV,
)
from icaldav.webdav.xml.namespaces import (
    DAV_ACL_PRINCIPAL_PROP_SET as DAV_ACL_PRINCIPAL_PROP_SET,
)
from icaldav.webdav.xml.namespaces import (
    DAV_ERROR as DAV_ERROR,
)
from icaldav.webdav.xml.namespaces import (
    DAV_EXPAND_PROPERTY as DAV_EXPAND_PROPERTY,
)
from icaldav.webdav.xml.namespaces import (
    DAV_HREF as DAV_HREF,
)
from icaldav.webdav.xml.namespaces import (
    DAV_MULTISTATUS as DAV_MULTISTATUS,
)
from icaldav.webdav.xml.namespaces import (
    DAV_PRINCIPAL_MATCH as DAV_PRINCIPAL_MATCH,
)
from icaldav.webdav.xml.namespaces import (
    DAV_PRINCIPAL_PROPERTY_SEARCH as DAV_PRINCIPAL_PROPERTY_SEARCH,
)
from icaldav.webdav.xml.namespaces import (
    DAV_PRINCIPAL_SEARCH_PROPERTY_SET as DAV_PRINCIPAL_SEARCH_PROPERTY_SET,
)
from icaldav.webdav.xml.namespaces import (
    DAV_PROP as DAV_PROP,
)
from icaldav.webdav.xml.namespaces import (
    DAV_PROPSTAT as DAV_PROPSTAT,
)
from icaldav.webdav.xml.namespaces import (
    DAV_RESPONSE as DAV_RESPONSE,
)
from icaldav.webdav.xml.namespaces import (
    DAV_STATUS as DAV_STATUS,
)
from icaldav.webdav.xml.namespaces import (
    DAV_SYNC_COLLECTION as DAV_SYNC_COLLECTION,
)
from icaldav.webdav.xml.namespaces import (
    DAV_SYNC_TOKEN as DAV_SYNC_TOKEN,
)
from icaldav.webdav.xml.namespaces import (
    XML_LANG as XML_LANG,
)
from icaldav.webdav.xml.namespaces import (
    XML_NS as XML_NS,
)
from icaldav.webdav.xml.namespaces import (
    DavPrivilege as DavPrivilege,
)
from icaldav.webdav.xml.namespaces import (
    DavProp as DavProp,
)
from icaldav.webdav.xml.namespaces import (
    DavReport as DavReport,
)
from icaldav.webdav.xml.namespaces import (
    DavTag as DavTag,
)
from icaldav.webdav.xml.namespaces import (
    qname as qname,
)
from icaldav.webdav.xml.namespaces import (
    strip_ns as strip_ns,
)

ET.register_namespace("c", CALDAV)
ET.register_namespace("cs", CALSERVER)

CALDAV_CALENDAR_QUERY = qname(CALDAV, CalDavReport.CALENDAR_QUERY)
CALDAV_CALENDAR_MULTIGET = qname(CALDAV, CalDavReport.CALENDAR_MULTIGET)
CALDAV_FREE_BUSY_QUERY = qname(CALDAV, CalDavReport.FREE_BUSY_QUERY)
