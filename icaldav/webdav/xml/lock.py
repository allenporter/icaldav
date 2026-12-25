"""WebDAV Level 2 lock XML request parsing and live property serialization (RFC 4918 §14–§15)."""

from __future__ import annotations

import copy
import time
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.webdav.engine.lock import format_lock_timeout
from icaldav.webdav.store.types import LockRecord
from icaldav.webdav.xml.codec import (
    append_href,
    assert_element_only,
    assert_empty_element,
    decode_infoset,
    effective_xml_lang,
    encode_infoset,
    optional_single_child,
    parse_xml,
    require_single_child,
    serialize_xml,
)
from icaldav.webdav.xml.namespaces import DAV, DAV_PROP, XML_LANG, DavProp, qname

_DAV_LOCKINFO = qname(DAV, "lockinfo")
_DAV_LOCKSCOPE = qname(DAV, "lockscope")
_DAV_LOCKTYPE = qname(DAV, "locktype")
_DAV_EXCLUSIVE = qname(DAV, "exclusive")
_DAV_SHARED = qname(DAV, "shared")
_DAV_WRITE = qname(DAV, "write")
_DAV_OWNER = qname(DAV, "owner")
_DAV_DEPTH = qname(DAV, "depth")
_DAV_TIMEOUT = qname(DAV, "timeout")
_DAV_LOCKTOKEN = qname(DAV, "locktoken")
_DAV_LOCKROOT = qname(DAV, "lockroot")
_DAV_LOCKENTRY = qname(DAV, "lockentry")
_DAV_ACTIVELOCK = qname(DAV, "activelock")
_DAV_SUPPORTEDLOCK = qname(DAV, DavProp.SUPPORTEDLOCK)
_DAV_LOCKDISCOVERY = qname(DAV, DavProp.LOCKDISCOVERY)

_SCOPE_NAMES: dict[str, str] = {_DAV_EXCLUSIVE: "exclusive", _DAV_SHARED: "shared"}


@dataclass(frozen=True)
class LockRequest:
    """Parsed RFC 4918 §14.11 `<DAV:lockinfo>` request payload."""

    scope: str
    lock_type: str
    owner_xml: str | None


def _parse_lockscope(elem: ET.Element) -> str:
    assert_element_only(elem, "DAV:lockscope")
    if len(elem) != 1 or elem[0].tag not in _SCOPE_NAMES:
        raise ValueError(
            "DAV:lockscope must contain exactly one of DAV:exclusive or DAV:shared"
        )
    assert_empty_element(elem[0], elem[0].tag)
    return _SCOPE_NAMES[elem[0].tag]


def _parse_locktype(elem: ET.Element) -> str:
    assert_element_only(elem, "DAV:locktype")
    if len(elem) != 1 or elem[0].tag != _DAV_WRITE:
        raise ValueError("DAV:locktype must contain exactly one empty DAV:write")
    assert_empty_element(elem[0], elem[0].tag)
    return "write"


def _encode_owner(elem: ET.Element, root_lang: str | None) -> str | None:
    """Encode non-empty `<DAV:owner>` preserving full XML Infoset and inherited `xml:lang`."""
    eff_lang = effective_xml_lang(elem, root_lang)
    if len(elem) == 0 and not elem.text and not elem.attrib and eff_lang is None:
        return None
    owner_copy = copy.deepcopy(elem)
    owner_copy.tail = None
    if XML_LANG not in owner_copy.attrib and eff_lang is not None:
        owner_copy.set(XML_LANG, eff_lang)
    return encode_infoset(owner_copy)


_ALLOWED_LOCKINFO_CHILDREN = frozenset({_DAV_LOCKSCOPE, _DAV_LOCKTYPE, _DAV_OWNER})


def parse_lock_request(xml_bytes: bytes) -> LockRequest:
    """Parse and validate an RFC 4918 §14.11 `<DAV:lockinfo>` XML request body.

    Accepts `<DAV:lockscope>` and `<DAV:locktype>` in either order (matching
    RFC 4918 §9.10.9 and real-world clients) plus optional `<DAV:owner>`.

    Raises:
        ValueError: If XML is empty, malformed, unsafe, or violates the lockinfo DTD.
    """
    root = parse_xml(xml_bytes, expected_root=_DAV_LOCKINFO)
    assert_element_only(root, "DAV:lockinfo")
    unexpected = [c.tag for c in root if c.tag not in _ALLOWED_LOCKINFO_CHILDREN]
    if unexpected:
        raise ValueError(f"Unexpected child element in DAV:lockinfo: {unexpected[0]!r}")
    scope_el = require_single_child(
        root, _DAV_LOCKSCOPE, "DAV:lockscope", parent_label="DAV:lockinfo"
    )
    type_el = require_single_child(
        root, _DAV_LOCKTYPE, "DAV:locktype", parent_label="DAV:lockinfo"
    )
    owner_el = optional_single_child(root, _DAV_OWNER, "DAV:owner")
    owner_xml = (
        _encode_owner(owner_el, effective_xml_lang(root, None))
        if owner_el is not None
        else None
    )
    return LockRequest(
        scope=_parse_lockscope(scope_el),
        lock_type=_parse_locktype(type_el),
        owner_xml=owner_xml,
    )


def build_supportedlock_element(entries: Sequence[tuple[str, str]]) -> ET.Element:
    """Build `<DAV:supportedlock>` from `(scope, lock_type)` pairs (RFC 4918 §15.10)."""
    root = ET.Element(_DAV_SUPPORTEDLOCK)
    for scope, lock_type in entries:
        entry = ET.SubElement(root, _DAV_LOCKENTRY)
        scope_el = ET.SubElement(entry, _DAV_LOCKSCOPE)
        ET.SubElement(scope_el, qname(DAV, scope))
        type_el = ET.SubElement(entry, _DAV_LOCKTYPE)
        ET.SubElement(type_el, qname(DAV, lock_type))
    return root


def _build_activelock_element(lock: LockRecord, now: float) -> ET.Element:
    """Build `<DAV:activelock>` in exact RFC 4918 §14.1 DTD child order."""
    activelock = ET.Element(_DAV_ACTIVELOCK)
    scope_el = ET.SubElement(activelock, _DAV_LOCKSCOPE)
    ET.SubElement(scope_el, qname(DAV, lock.scope))
    type_el = ET.SubElement(activelock, _DAV_LOCKTYPE)
    ET.SubElement(type_el, qname(DAV, lock.lock_type))
    ET.SubElement(activelock, _DAV_DEPTH).text = lock.depth
    if lock.owner_xml is not None:
        activelock.append(decode_infoset(lock.owner_xml))
    ET.SubElement(activelock, _DAV_TIMEOUT).text = format_lock_timeout(
        lock.expires_at, now
    )
    token_el = ET.SubElement(activelock, _DAV_LOCKTOKEN)
    append_href(token_el, lock.token)
    root_el = ET.SubElement(activelock, _DAV_LOCKROOT)
    append_href(root_el, lock.lock_root_href or lock.lock_root)
    return activelock


def build_lockdiscovery_element(
    locks: Sequence[LockRecord], *, now: float | None = None
) -> ET.Element:
    """Build `<DAV:lockdiscovery>` from active `LockRecord` entries (RFC 4918 §15.8)."""
    effective_now = time.time() if now is None else now
    root = ET.Element(_DAV_LOCKDISCOVERY)
    for lock in locks:
        root.append(_build_activelock_element(lock, effective_now))
    return root


def build_dav_lock_property(name: str, val: object) -> ET.Element | None:
    """Build RFC 4918 §15.8/§15.10 lock live property XML elements."""
    if not isinstance(val, Sequence) or isinstance(val, (str, bytes)):
        return None
    if name == DavProp.SUPPORTEDLOCK:
        return build_supportedlock_element(val)
    if name == DavProp.LOCKDISCOVERY:
        return build_lockdiscovery_element(val)
    return None


def build_lock_prop_response_xml(
    locks: Sequence[LockRecord], *, now: float | None = None
) -> bytes:
    """Build `<DAV:prop><DAV:lockdiscovery>...</DAV:lockdiscovery></DAV:prop>` for LOCK responses."""
    prop = ET.Element(DAV_PROP)
    prop.append(build_lockdiscovery_element(locks, now=now))
    return serialize_xml(prop)
