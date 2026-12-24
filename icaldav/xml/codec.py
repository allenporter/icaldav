"""Shared XML parsing, serialization, status, validation, and Infoset primitives."""

from __future__ import annotations

import http.client
import logging
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from email.utils import format_datetime
from typing import Literal, NoReturn, overload

from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import (
    DAV_ERROR,
    DAV_PROP,
    DAV_PROPSTAT,
    DAV_STATUS,
    XML_LANG,
    qname,
    strip_ns,
)

MAX_XML_DEPTH = 64
"""Maximum allowed XML element nesting depth (root element is depth 1)."""

_LOGGER = logging.getLogger(__name__)
_XML_INFOSET_PREFIX = "\x00xml:"
"""Internal sentinel prefix for stored XML Infoset dead-property payloads (U+0000 is illegal in XML 1.0 text)."""


def _expat_to_clark(name: str) -> str:
    """Convert an expat `uri}local` name (with `namespace_separator='}'`) to Clark notation."""
    if "}" not in name:
        return name
    ns, local = name.rsplit("}", 1)
    if "}" in ns:
        raise ValueError("Invalid XML payload: namespace URI must not contain '}'")
    return f"{{{ns}}}{local}"


def _make_dtd_rejector(reason: str) -> Callable[..., NoReturn]:
    """Return an expat callback that immediately rejects forbidden DTD/entity constructs."""

    def _reject(*_args: object) -> NoReturn:
        raise ValueError(f"Invalid XML payload: {reason}")

    return _reject


class _RootTagFound(Exception):
    """Internal sentinel used to abort streaming root-tag inspection early."""

    def __init__(self, tag: str) -> None:
        self.tag = tag


def _create_safe_expat_parser(encoding: str | None = None) -> expat.XMLParserType:
    """Create an expat parser configured to reject DTDs, entities, and external refs."""
    parser = expat.ParserCreate(encoding, "}")
    parser.buffer_text = True
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    reject_doctype = _make_dtd_rejector("DOCTYPE declarations are forbidden")
    reject_entity = _make_dtd_rejector("entity declarations are forbidden")
    reject_dtd = _make_dtd_rejector("DTD declarations are forbidden")
    parser.StartDoctypeDeclHandler = reject_doctype
    parser.EntityDeclHandler = reject_entity
    parser.UnparsedEntityDeclHandler = reject_entity
    parser.ElementDeclHandler = reject_dtd
    parser.AttlistDeclHandler = reject_dtd
    parser.NotationDeclHandler = reject_dtd
    parser.ExternalEntityRefHandler = _make_dtd_rejector(
        "external entities are forbidden"
    )
    parser.SkippedEntityHandler = _make_dtd_rejector(
        "external or undeclared entities are forbidden"
    )
    return parser


def _check_direct_child_limit(
    local_tag: str,
    limits: Mapping[str, int],
    counts: dict[str, int],
) -> None:
    """Increment and enforce per-tag direct-child limits (depth 2)."""
    limit = limits.get(local_tag)
    if limit is None:
        return
    count = counts.get(local_tag, 0) + 1
    if count > limit:
        raise ValueError(
            f"Invalid XML payload: {local_tag} element count exceeds limit of {limit}"
        )
    counts[local_tag] = count


def _validate_direct_child_limits(limits: Mapping[str, int]) -> None:
    """Ensure every direct-child limit is a positive non-bool integer."""
    for tag, limit in limits.items():
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError(
                f"direct_child_limits[{tag!r}] must be a positive integer, got {limit!r}"
            )


def _parse_xml_bytes(
    xml_bytes: bytes,
    *,
    max_depth: int = MAX_XML_DEPTH,
    encoding: str | None = None,
    direct_child_limits: Mapping[str, int] | None = None,
) -> ET.Element:
    """Parse XML bytes safely via expat, forbidding DTD/entity declarations and capping depth."""
    if direct_child_limits is not None:
        _validate_direct_child_limits(direct_child_limits)
    parser = _create_safe_expat_parser(encoding)

    builder = ET.TreeBuilder()
    depth = 0
    child_counts: dict[str, int] = {}

    def _start_element(name: str, attrs: dict[str, str]) -> None:
        nonlocal depth
        depth += 1
        if depth > max_depth:
            raise ValueError(
                f"Invalid XML payload: nesting depth exceeds limit of {max_depth}"
            )
        clark_name = _expat_to_clark(name)
        if depth == 2 and direct_child_limits is not None:
            _check_direct_child_limit(
                strip_ns(clark_name), direct_child_limits, child_counts
            )
        fixed_attrs = {_expat_to_clark(k): v for k, v in attrs.items()} if attrs else {}
        builder.start(clark_name, fixed_attrs)

    def _end_element(name: str) -> None:
        nonlocal depth
        depth -= 1
        builder.end(_expat_to_clark(name))

    parser.StartElementHandler = _start_element
    parser.EndElementHandler = _end_element
    parser.CharacterDataHandler = builder.data

    try:
        parser.Parse(xml_bytes, True)
    except expat.ExpatError as err:
        raise ValueError(f"Invalid XML payload: {err}") from err
    return builder.close()


def qname_tag(tag: PropertyTag) -> str:
    """Construct a Clark-notation tag name from a PropertyTag."""
    return qname(tag.namespace, tag.name)


def parse_clark_tag(tag: str, *, default_ns: str | None = None) -> PropertyTag:
    """Parse a Clark-notation `{ns}local` tag (or local tag with `default_ns`) into a PropertyTag.

    Raises:
        ValueError: If the tag is missing a namespace when `default_ns` is None,
            or has an empty namespace or local name.
    """
    if tag.startswith("{") and "}" in tag:
        ns, local = tag[1:].split("}", 1)
        if ns and local:
            return PropertyTag(ns, local)
        raise ValueError(f"Invalid Clark-notation XML tag: {tag!r}")
    if default_ns is not None and tag:
        return PropertyTag(default_ns, tag)
    raise ValueError(f"Expected namespace-qualified XML tag, got {tag!r}")


@overload
def parse_xml(
    xml_bytes: bytes,
    *,
    expected_root: str | None = None,
    allow_empty: Literal[False] = False,
    direct_child_limits: Mapping[str, int] | None = None,
) -> ET.Element: ...


@overload
def parse_xml(
    xml_bytes: bytes,
    *,
    expected_root: str | None = None,
    allow_empty: Literal[True],
    direct_child_limits: Mapping[str, int] | None = None,
) -> ET.Element | None: ...


def parse_xml(
    xml_bytes: bytes,
    *,
    expected_root: str | None = None,
    allow_empty: bool = False,
    direct_child_limits: Mapping[str, int] | None = None,
) -> ET.Element | None:
    """Parse XML bytes strictly, rejecting DTD/entities and excessive nesting depth.

    Args:
        xml_bytes: Raw XML payload bytes.
        expected_root: Optional required Clark-notation root tag name.
        allow_empty: When True, empty/whitespace input returns None instead of raising ValueError.
        direct_child_limits: Optional mapping from namespace-stripped direct child local
            tag name (depth 2) to maximum allowed element count enforced while parsing.

    Raises:
        ValueError: If input is empty (when `allow_empty` is False), invalid XML, contains
            forbidden DTD/entity declarations, exceeds `MAX_XML_DEPTH`, exceeds any
            `direct_child_limits` cap, or has wrong root tag.
    """
    if not xml_bytes or not xml_bytes.strip():
        if allow_empty:
            return None
        raise ValueError("Empty XML payload")
    root = _parse_xml_bytes(xml_bytes, direct_child_limits=direct_child_limits)
    if expected_root is not None and root.tag != expected_root:
        raise ValueError(f"Expected root tag {expected_root!r}, got {root.tag!r}")
    return root


def parse_xml_tolerant(
    xml_bytes: bytes,
    *,
    expected_root: str | None = None,
) -> ET.Element | None:
    """Parse XML bytes tolerantly, returning None on empty, unsafe, invalid XML, or wrong root tag.

    `expected_root` is matched strictly in Clark notation (e.g. `"{DAV:}multistatus"`).
    """
    if not xml_bytes or not xml_bytes.strip():
        return None
    try:
        root = _parse_xml_bytes(xml_bytes)
    except ValueError:
        _LOGGER.debug("Failed to parse XML payload", exc_info=True)
        return None
    if expected_root is not None and root.tag != expected_root:
        return None
    return root


def parse_root_tag(xml_bytes: bytes) -> str:
    """Return the Clark-notation root tag name of an XML payload, or empty string if invalid."""
    root = parse_xml_tolerant(xml_bytes)
    return root.tag if root is not None else ""


def peek_root_tag(xml_bytes: bytes) -> str:
    """Return the Clark-notation root tag name via streaming expat without building a DOM.

    Rejects DTD/entity declarations and invalid namespaces encountered before the root
    start tag; callers must still run full XML parsing for body validation.
    """
    if not xml_bytes or not xml_bytes.strip():
        return ""
    parser = _create_safe_expat_parser()

    def _on_start(name: str, _attrs: dict[str, str]) -> NoReturn:
        raise _RootTagFound(_expat_to_clark(name))

    parser.StartElementHandler = _on_start
    try:
        parser.Parse(xml_bytes, True)
    except _RootTagFound as found:
        return found.tag
    except (ValueError, expat.ExpatError):
        _LOGGER.debug("Failed to peek XML root tag", exc_info=True)
        return ""
    return ""


def serialize_xml(root: ET.Element) -> bytes:
    """Serialize an ElementTree root element to UTF-8 XML bytes with XML declaration."""
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def format_http_date(dt: datetime) -> str:
    """Format a datetime as an IMF-fixdate HTTP-date string in GMT (RFC 9110 §5.6.7)."""
    utc = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return format_datetime(utc, usegmt=True)


def format_http_status(code: int) -> str:
    """Format an HTTP/1.1 status-line string using standard reason phrases."""
    phrase = http.client.responses.get(code, "Error")
    return f"HTTP/1.1 {code} {phrase}"


def parse_http_status(text: str | None, default: int = 200) -> int:
    """Extract the numeric HTTP status code from an HTTP status-line string."""
    if not text:
        return default
    parts = text.strip().split()
    if len(parts) >= 2 and parts[1].isascii() and parts[1].isdigit():
        return int(parts[1])
    return default


def _is_quoted_strong_etag(value: str) -> bool:
    """Return True if `value` is a double-quoted strong ETag with no inner quotes."""
    return (
        len(value) >= 2
        and value[0] == '"'
        and value[-1] == '"'
        and '"' not in value[1:-1]
    )


def format_etag(etag: str) -> str:
    """Format an entity tag as a quoted HTTP ETag header value.

    Preserves quoted strong ETags (`"abc"`) and weak ETags (`W/"abc"`)
    without double-quoting, and wraps unquoted values (including `""`) in
    double quotes. Raises `ValueError` for embedded quotes or an unquoted
    `W/` weak indicator.
    """
    value = etag.strip()
    if _is_quoted_strong_etag(value):
        return value
    if value.startswith("W/") and _is_quoted_strong_etag(value[2:]):
        return value
    if '"' in value or value.startswith("W/"):
        raise ValueError(f"Invalid ETag value: {etag!r}")
    return f'"{value}"'


def unquote_etag(etag: str) -> str:
    """Remove surrounding quotes from a strong ETag while preserving weak ETags (`W/"..."`)."""
    value = etag.strip()
    if _is_quoted_strong_etag(value):
        return value[1:-1]
    return value


def append_prop_elements(
    parent: ET.Element,
    props: Sequence[PropertyTag],
) -> ET.Element:
    """Append a `<DAV:prop>` element containing empty child elements for `props`."""
    prop_elem = ET.SubElement(parent, DAV_PROP)
    for tag in props:
        ET.SubElement(prop_elem, qname_tag(tag))
    return prop_elem


def append_propstat(
    resp: ET.Element,
    elements: Sequence[ET.Element],
    status_code: int,
    *,
    error_condition: tuple[str, str] | None = None,
) -> ET.Element:
    """Append a `<DAV:propstat>` block to a `<DAV:response>` element."""
    propstat = ET.SubElement(resp, DAV_PROPSTAT)
    prop = ET.SubElement(propstat, DAV_PROP)
    for elem in elements:
        prop.append(elem)
    ET.SubElement(propstat, DAV_STATUS).text = format_http_status(status_code)
    if error_condition is not None:
        err_elem = ET.SubElement(propstat, DAV_ERROR)
        ET.SubElement(err_elem, qname(*error_condition))
    return propstat


def assert_element_only(elem: ET.Element, label: str) -> None:
    """Ensure `elem` contains only child elements and whitespace text."""
    if (elem.text or "").strip() or any((c.tail or "").strip() for c in elem):
        raise ValueError(f"{label} must not contain character data")


def assert_empty_element(elem: ET.Element, label: str) -> None:
    """Ensure `elem` has no child elements and no non-whitespace text."""
    if len(elem) != 0 or (elem.text or "").strip():
        raise ValueError(f"{label} must be an empty element")


def optional_single_child(
    elem: ET.Element,
    tag: str,
    label: str,
) -> ET.Element | None:
    """Return the unique matching direct child element if present, or raise ValueError on duplicates."""
    matches = [child for child in elem if child.tag == tag]
    if len(matches) > 1:
        raise ValueError(f"Duplicate {label} element")
    return matches[0] if matches else None


def require_single_child(
    elem: ET.Element,
    tag: str,
    label: str,
    *,
    parent_label: str | None = None,
) -> ET.Element:
    """Return the unique direct child of `elem` matching `tag`, or raise ValueError."""
    matches = [child for child in elem if child.tag == tag]
    if len(matches) != 1:
        prefix = f"{parent_label} must" if parent_label else "Element must"
        raise ValueError(f"{prefix} contain exactly one {label} element")
    return matches[0]


def effective_xml_lang(elem: ET.Element, inherited_lang: str | None) -> str | None:
    """Resolve `xml:lang` on `elem`, respecting explicit `xml:lang=""` reset (XML 1.0 §2.12)."""
    if XML_LANG in elem.attrib:
        return elem.attrib[XML_LANG] or None
    return inherited_lang


def is_infoset_value(val: object) -> bool:
    """Return True if `val` is an encoded XML Infoset dead-property payload."""
    return isinstance(val, str) and val.startswith(_XML_INFOSET_PREFIX)


def encode_infoset(elem: ET.Element) -> str:
    """Encode an XML element as an Infoset dead-property string."""
    return f"{_XML_INFOSET_PREFIX}{ET.tostring(elem, encoding='unicode')}"


def strip_infoset_prefix(stored_value: str) -> str:
    """Strip the internal XML Infoset prefix from a stored dead-property string."""
    return stored_value.removeprefix(_XML_INFOSET_PREFIX)


def decode_infoset(stored_value: str) -> ET.Element:
    """Decode an encoded XML Infoset dead-property string back into an Element.

    Raises:
        ValueError: If the stored XML is malformed, contains forbidden DTD/entity
            declarations, or exceeds `MAX_XML_DEPTH`.
    """
    return _parse_xml_bytes(
        strip_infoset_prefix(stored_value).encode("utf-8"),
        encoding="utf-8",
    )


def extract_plain_text_property_value(stored_value: str) -> str:
    """Extract plain PCDATA text from a stored dead-property value (unwrapping XML Infoset if needed).

    Raises:
        ValueError: If the stored XML Infoset element contains child XML elements.
    """
    if not is_infoset_value(stored_value):
        return stored_value
    elem = decode_infoset(stored_value)
    if len(elem) > 0:
        raise ValueError(
            "Expected PCDATA-only property value, found child XML elements"
        )
    return elem.text or ""
