"""Dependency-injected XML Infoset dead-property codec hooks for `icaldav.webdav.protocol`."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

XML_INFOSET_PREFIX = "\x00xml:"
"""Internal sentinel prefix for stored XML Infoset dead-property payloads (U+0000 is illegal in XML 1.0 text)."""


def is_infoset_value(val: object) -> bool:
    """Return True if `val` is an encoded XML Infoset dead-property payload."""
    return isinstance(val, str) and val.startswith(XML_INFOSET_PREFIX)


def strip_infoset_prefix(stored_value: str) -> str:
    """Strip the internal XML Infoset prefix from a stored dead-property string."""
    return stored_value.removeprefix(XML_INFOSET_PREFIX)


@dataclass(frozen=True)
class InfosetCodec:
    """Dependency-injected decoders for XML Infoset dead-property payloads."""

    extract_plain_text: Callable[[str], str]
    extract_hrefs: Callable[[str], list[str]]


_registered_infoset_codec: InfosetCodec | None = None


def register_infoset_codec(codec: InfosetCodec) -> None:
    """Register the XML Infoset decoder implementation provided by `icaldav.webdav.xml.codec`."""
    global _registered_infoset_codec
    _registered_infoset_codec = codec


def _resolve_infoset_codec(codec: InfosetCodec | None) -> InfosetCodec:
    """Return `codec` if given, or the registered InfosetCodec, failing closed if absent."""
    active = codec if codec is not None else _registered_infoset_codec
    if active is None:
        raise ValueError(
            "XML Infoset codec is not registered; import icaldav.webdav.xml.codec or pass codec"
        )
    return active


def decode_plain_text_property_value(
    stored_value: str,
    *,
    codec: InfosetCodec | None = None,
) -> str:
    """Extract plain PCDATA text from a stored property value, unwrapping XML Infoset if needed."""
    if not is_infoset_value(stored_value):
        return stored_value
    return _resolve_infoset_codec(codec).extract_plain_text(stored_value)


def decode_infoset_hrefs(
    stored_value: str,
    *,
    codec: InfosetCodec | None = None,
) -> list[str]:
    """Extract unique leaf `<DAV:href>` URIs from an XML Infoset dead-property payload."""
    if not is_infoset_value(stored_value):
        return []
    return _resolve_infoset_codec(codec).extract_hrefs(stored_value)
