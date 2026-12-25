"""XML Namespace constants, ElementTree prefix registration, and Clark notation utilities.

Re-exports the zero-dependency protocol vocabulary from `icaldav.protocol` for
backwards compatibility and registers standard ElementTree namespace prefixes
(`d`, `c`, `cs`).

RFC References:
  - RFC 4918 Section 14: WebDAV XML Element Definitions (Namespace: DAV:).
  - RFC 4791 Section 3: CalDAV XML Namespaces (Namespace: urn:ietf:params:xml:ns:caldav).
"""

import xml.etree.ElementTree as ET

from icaldav.protocol import (
    CALDAV as CALDAV,
)
from icaldav.protocol import (
    CALSERVER as CALSERVER,
)
from icaldav.protocol import (
    DAV as DAV,
)
from icaldav.protocol import (
    XML_NS as XML_NS,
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
from icaldav.protocol import (
    DavPrivilege as DavPrivilege,
)
from icaldav.protocol import (
    DavProp as DavProp,
)
from icaldav.protocol import (
    DavReport as DavReport,
)
from icaldav.protocol import (
    DavTag as DavTag,
)
from icaldav.protocol import (
    qname as qname,
)
from icaldav.protocol import (
    strip_ns as strip_ns,
)

ET.register_namespace("d", DAV)
ET.register_namespace("c", CALDAV)
ET.register_namespace("cs", CALSERVER)

# Shared Clark-notation structural tag constants
DAV_MULTISTATUS = qname(DAV, DavTag.MULTISTATUS)
DAV_RESPONSE = qname(DAV, DavTag.RESPONSE)
DAV_PROPSTAT = qname(DAV, DavTag.PROPSTAT)
DAV_PROP = qname(DAV, DavTag.PROP)
DAV_STATUS = qname(DAV, DavTag.STATUS)
DAV_ERROR = qname(DAV, DavTag.ERROR)
DAV_HREF = qname(DAV, DavTag.HREF)
DAV_SYNC_TOKEN = qname(DAV, DavProp.SYNC_TOKEN)
DAV_EXPAND_PROPERTY = qname(DAV, DavReport.EXPAND_PROPERTY)
DAV_ACL_PRINCIPAL_PROP_SET = qname(DAV, DavReport.ACL_PRINCIPAL_PROP_SET)
DAV_PRINCIPAL_MATCH = qname(DAV, DavReport.PRINCIPAL_MATCH)
DAV_PRINCIPAL_PROPERTY_SEARCH = qname(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH)
DAV_PRINCIPAL_SEARCH_PROPERTY_SET = qname(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET)
DAV_SYNC_COLLECTION = qname(DAV, DavReport.SYNC_COLLECTION)
CALDAV_CALENDAR_QUERY = qname(CALDAV, CalDavReport.CALENDAR_QUERY)
CALDAV_CALENDAR_MULTIGET = qname(CALDAV, CalDavReport.CALENDAR_MULTIGET)
CALDAV_FREE_BUSY_QUERY = qname(CALDAV, CalDavReport.FREE_BUSY_QUERY)
XML_LANG = qname(XML_NS, "lang")
