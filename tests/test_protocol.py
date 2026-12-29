"""Unit tests for the zero-dependency `icaldav.webdav.protocol` and `icaldav.protocol` hooks."""

from __future__ import annotations

import ast
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest

import icaldav.protocol as protocol
import icaldav.webdav.protocol as webdav_protocol
import icaldav.webdav.protocol.infoset as webdav_infoset
from icaldav.protocol import CALDAV, CalDavProp, decode_supported_calendar_component_set
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    format_etag,
    format_http_date,
    qname,
    strip_ns,
    unquote_etag,
)
from icaldav.webdav.protocol.infoset import (
    XML_INFOSET_PREFIX,
    InfosetCodec,
    decode_infoset_hrefs,
    decode_plain_text_property_value,
    is_infoset_value,
    strip_infoset_prefix,
)


def _imported_modules(file_path: Path) -> set[str]:
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(file_path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    return imported


def test_webdav_protocol_module_has_zero_xml_or_internal_imports() -> None:
    """`icaldav/webdav/protocol.py` must remain a stdlib-only zero-dependency module."""
    imported = _imported_modules(Path(webdav_protocol.__file__))
    forbidden = [
        mod
        for mod in imported
        if mod.startswith(("icaldav", "ical", "xml", "defusedxml", "aiohttp", "yarl"))
    ]
    assert forbidden == []


def test_caldav_protocol_module_only_imports_webdav_protocol() -> None:
    """`icaldav/protocol.py` may only import `icaldav.webdav.protocol` internally."""
    imported = _imported_modules(Path(protocol.__file__))
    internal = [mod for mod in imported if mod.startswith("icaldav")]
    forbidden = [
        mod
        for mod in imported
        if mod == "ical"
        or mod.startswith(("ical.", "xml", "defusedxml", "aiohttp", "yarl"))
    ]
    assert internal
    assert all(
        mod == "icaldav.webdav.protocol" or mod.startswith("icaldav.webdav.protocol.")
        for mod in internal
    )
    assert forbidden == []


def test_protocol_clark_and_http_helpers() -> None:
    """Pure Clark-notation, HTTP-date, and ETag helpers work without XML dependencies."""
    assert qname(DAV, DavProp.GETETAG) == "{DAV:}getetag"
    assert strip_ns(qname(CALDAV, CalDavProp.CALENDAR_DATA)) == "calendar-data"
    assert strip_ns("plain") == "plain"
    assert format_http_date(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)) == (
        "Fri, 02 Jan 2026 03:04:05 GMT"
    )
    assert format_etag("abc") == '"abc"'
    assert unquote_etag('"abc"') == "abc"
    assert unquote_etag('W/"abc"') == 'W/"abc"'


def test_infoset_helpers_handle_plain_and_injected_codec() -> None:
    """Plain values bypass XML decoding; Infoset values use injected codecs/decoders."""
    assert not is_infoset_value("plain")
    assert is_infoset_value(f"{XML_INFOSET_PREFIX}<x/>")
    assert strip_infoset_prefix(f"{XML_INFOSET_PREFIX}<x/>") == "<x/>"

    assert decode_plain_text_property_value("hello") == "hello"
    assert decode_infoset_hrefs("plain") == []
    with pytest.raises(ValueError, match="at least one CALDAV:comp"):
        decode_supported_calendar_component_set("plain")

    codec = InfosetCodec(
        extract_plain_text=lambda raw: f"decoded:{strip_infoset_prefix(raw)}",
        extract_hrefs=lambda _raw: ["/principals/alice/"],
    )
    payload = f"{XML_INFOSET_PREFIX}<x/>"
    assert decode_plain_text_property_value(payload, codec=codec) == "decoded:<x/>"
    assert decode_infoset_hrefs(payload, codec=codec) == ["/principals/alice/"]
    assert decode_supported_calendar_component_set(
        payload, decoder=lambda _raw: ("VEVENT",)
    ) == ("VEVENT",)


def test_infoset_helpers_fail_closed_when_unregistered() -> None:
    """Infoset payloads raise ValueError when WebDAV or CalDAV decoders are unregistered."""
    payload = f"{XML_INFOSET_PREFIX}<x/>"
    with (
        patch.object(webdav_infoset, "_registered_infoset_codec", None),
        patch.object(protocol, "_registered_component_set_decoder", None),
    ):
        with pytest.raises(ValueError, match="not registered"):
            decode_plain_text_property_value(payload)
        with pytest.raises(ValueError, match="not registered"):
            decode_infoset_hrefs(payload)
        with pytest.raises(ValueError, match="not registered"):
            decode_supported_calendar_component_set(payload)
