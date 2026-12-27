"""Shared WebDAV Clark-notation XML structural tag constants.

RFC References:
  - RFC 4918 Section 14: WebDAV XML Element Definitions (Namespace: DAV:).
"""

from icaldav.webdav.protocol import DAV, XML_NS, DavProp, DavReport, DavTag, qname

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
