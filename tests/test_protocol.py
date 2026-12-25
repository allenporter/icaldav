"""Unit tests for the zero-dependency `icaldav.protocol` vocabulary and Infoset codec hooks."""

from __future__ import annotations

import ast
from datetime import UTC, datetime
from pathlib import Path

import pytest

import icaldav.protocol as protocol
from icaldav.protocol import (
    CALDAV,
    DAV,
    XML_INFOSET_PREFIX,
    CalDavProp,
    DavProp,
    InfosetCodec,
    decode_infoset_hrefs,
    decode_plain_text_property_value,
    decode_supported_calendar_component_set,
    format_etag,
    format_http_date,
    is_infoset_value,
    qname,
    strip_infoset_prefix,
    strip_ns,
    unquote_etag,
)


def test_protocol_module_has_zero_xml_or_internal_imports() -> None:
    """`icaldav/protocol.py` must remain a zero-dependency stdlib-only vocabulary module."""
    source = Path(protocol.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=protocol.__file__)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    forbidden = [
        mod
        for mod in imported
        if mod.startswith(("icaldav", "xml", "defusedxml", "aiohttp"))
    ]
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
    """Plain values bypass XML decoding; Infoset values use the injected InfosetCodec."""
    assert not is_infoset_value("plain")
    assert is_infoset_value(f"{XML_INFOSET_PREFIX}<x/>")
    assert strip_infoset_prefix(f"{XML_INFOSET_PREFIX}<x/>") == "<x/>"

    assert decode_plain_text_property_value("hello") == "hello"
    assert decode_infoset_hrefs("plain") == []
    with pytest.raises(ValueError, match="at least one CALDAV:comp"):
        decode_supported_calendar_component_set("plain")

    codec = InfosetCodec(
        extract_plain_text=lambda raw: f"decoded:{strip_infoset_prefix(raw)}",
        parse_supported_calendar_component_set=lambda _raw: ("VEVENT",),
        extract_hrefs=lambda _raw: ["/principals/alice/"],
    )
    payload = f"{XML_INFOSET_PREFIX}<x/>"
    assert decode_plain_text_property_value(payload, codec=codec) == "decoded:<x/>"
    assert decode_supported_calendar_component_set(payload, codec=codec) == ("VEVENT",)
    assert decode_infoset_hrefs(payload, codec=codec) == ["/principals/alice/"]


def test_infoset_helpers_fail_closed_when_unregistered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Infoset payloads raise ValueError when no XML InfosetCodec is registered."""
    monkeypatch.setattr(protocol, "_registered_infoset_codec", None)
    payload = f"{XML_INFOSET_PREFIX}<x/>"
    with pytest.raises(ValueError, match="not registered"):
        decode_plain_text_property_value(payload)
    with pytest.raises(ValueError, match="not registered"):
        decode_supported_calendar_component_set(payload)
    with pytest.raises(ValueError, match="not registered"):
        decode_infoset_hrefs(payload)
