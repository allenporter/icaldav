"""WebDAV XML namespace constants, ElementTree prefix registration, and Clark notation utilities.

Re-exports the zero-dependency WebDAV protocol vocabulary from `icaldav.webdav.protocol`
and registers the standard `d` ElementTree prefix for `DAV:`.

RFC References:
  - RFC 4918 Section 14: WebDAV XML Element Definitions (Namespace: DAV:).
"""

import xml.etree.ElementTree as ET

from icaldav.webdav.protocol import (
    DAV as DAV,
)
from icaldav.webdav.protocol import (
    XML_NS as XML_NS,
)
from icaldav.webdav.protocol import (
    DavPrivilege as DavPrivilege,
)
from icaldav.webdav.protocol import (
    DavProp as DavProp,
)
from icaldav.webdav.protocol import (
    DavReport as DavReport,
)
from icaldav.webdav.protocol import (
    DavTag as DavTag,
)
from icaldav.webdav.protocol import (
    qname as qname,
)
from icaldav.webdav.protocol import (
    strip_ns as strip_ns,
)

ET.register_namespace("d", DAV)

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
XML_LANG = qname(XML_NS, "lang")
