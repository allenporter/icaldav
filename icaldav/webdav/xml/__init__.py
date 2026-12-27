"""WebDAV XML parsing and serialization."""

import xml.etree.ElementTree as ET

from icaldav.webdav.protocol import DAV

__all__: list[str] = []

ET.register_namespace("d", DAV)
