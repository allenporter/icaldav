"""CalDAV XML parsing and serialization."""

import xml.etree.ElementTree as ET

from icaldav.protocol import (
    CALDAV,
    CALSERVER,
    register_supported_calendar_component_set_decoder,
)
from icaldav.xml.codec import parse_supported_calendar_component_set

__all__: list[str] = []

ET.register_namespace("c", CALDAV)
ET.register_namespace("cs", CALSERVER)
register_supported_calendar_component_set_decoder(
    parse_supported_calendar_component_set
)
