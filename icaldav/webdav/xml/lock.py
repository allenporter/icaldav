"""WebDAV Level 2 lock XML request parsing and live property serialization (RFC 4918 §14–§15)."""

from __future__ import annotations

import copy
import time
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.webdav.engine.lock import format_lock_timeout
from icaldav.webdav.protocol import DavTag, LockScope, LockType
from icaldav.webdav.store.types import LockRecord
from icaldav.webdav.xml.codec import (
    XML_WHITESPACE,
    append_href,
    assert_allowed_children,
    assert_element_only,
    assert_empty_reserved_element,
    decode_infoset,
    effective_xml_lang,
    encode_infoset,
    optional_single_child,
    parse_xml,
    require_single_child,
    serialize_xml,
)
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_HREF,
    DAV_PROP,
    XML_LANG,
    DavProp,
    qname,
)

_DAV_PREFIX = f"{{{DAV}}}"
_DAV_LOCKINFO = qname(DAV, DavTag.LOCKINFO)
_DAV_LOCKSCOPE = qname(DAV, DavTag.LOCKSCOPE)
_DAV_LOCKTYPE = qname(DAV, DavTag.LOCKTYPE)
_DAV_EXCLUSIVE = qname(DAV, LockScope.EXCLUSIVE)
_DAV_SHARED = qname(DAV, LockScope.SHARED)
_DAV_WRITE = qname(DAV, LockType.WRITE)
_DAV_OWNER = qname(DAV, DavProp.OWNER)
_DAV_DEPTH = qname(DAV, DavTag.DEPTH)
_DAV_TIMEOUT = qname(DAV, DavTag.TIMEOUT)
_DAV_LOCKTOKEN = qname(DAV, DavTag.LOCKTOKEN)
_DAV_LOCKROOT = qname(DAV, DavTag.LOCKROOT)
_DAV_LOCKENTRY = qname(DAV, DavTag.LOCKENTRY)
_DAV_ACTIVELOCK = qname(DAV, DavTag.ACTIVELOCK)
_DAV_SUPPORTEDLOCK = qname(DAV, DavProp.SUPPORTEDLOCK)
_DAV_LOCKDISCOVERY = qname(DAV, DavProp.LOCKDISCOVERY)

_SCOPE_NAMES: dict[str, LockScope] = {
    _DAV_EXCLUSIVE: LockScope.EXCLUSIVE,
    _DAV_SHARED: LockScope.SHARED,
}


@dataclass(frozen=True)
class LockRequest:
    """Parsed RFC 4918 §14.11 `<DAV:lockinfo>` request payload."""

    scope: LockScope
    lock_type: LockType
    owner_xml: str | None


_ALLOWED_LOCKSCOPE_CHILDREN = frozenset(_SCOPE_NAMES)
_ALLOWED_LOCKTYPE_CHILDREN = frozenset({_DAV_WRITE})
_ALLOWED_HREF_WRAPPER_CHILDREN = frozenset({DAV_HREF})
_ALLOWED_ACTIVELOCK_CHILDREN = frozenset(
    {
        _DAV_LOCKSCOPE,
        _DAV_LOCKTYPE,
        _DAV_DEPTH,
        _DAV_OWNER,
        _DAV_TIMEOUT,
        _DAV_LOCKTOKEN,
        _DAV_LOCKROOT,
    }
)
_ALLOWED_LOCKDISCOVERY_CHILDREN = frozenset({_DAV_ACTIVELOCK})
_ALLOWED_LOCKENTRY_CHILDREN = frozenset({_DAV_LOCKSCOPE, _DAV_LOCKTYPE})
_ALLOWED_SUPPORTEDLOCK_CHILDREN = frozenset({_DAV_LOCKENTRY})


def _parse_lockscope(elem: ET.Element) -> LockScope:
    assert_allowed_children(elem, "DAV:lockscope", (DAV,), _ALLOWED_LOCKSCOPE_CHILDREN)
    dav_children = [c for c in elem if c.tag.startswith(_DAV_PREFIX)]
    if len(dav_children) != 1:
        raise ValueError(
            "DAV:lockscope must contain exactly one of DAV:exclusive or DAV:shared"
        )
    assert_empty_reserved_element(dav_children[0], dav_children[0].tag, (DAV,))
    return _SCOPE_NAMES[dav_children[0].tag]


def _parse_locktype(elem: ET.Element) -> LockType:
    assert_allowed_children(elem, "DAV:locktype", (DAV,), _ALLOWED_LOCKTYPE_CHILDREN)
    dav_children = [c for c in elem if c.tag.startswith(_DAV_PREFIX)]
    if len(dav_children) != 1:
        raise ValueError("DAV:locktype must contain exactly one empty DAV:write")
    assert_empty_reserved_element(dav_children[0], dav_children[0].tag, (DAV,))
    return LockType.WRITE


def _normalize_owner_element(
    elem: ET.Element, root_lang: str | None
) -> ET.Element | None:
    """Copy a non-empty `<DAV:owner>` element with inherited `xml:lang` preserved."""
    eff_lang = effective_xml_lang(elem, root_lang)
    if len(elem) == 0 and not elem.text and not elem.attrib and eff_lang is None:
        return None
    owner_copy = copy.deepcopy(elem)
    owner_copy.tail = None
    if XML_LANG not in owner_copy.attrib and eff_lang is not None:
        owner_copy.set(XML_LANG, eff_lang)
    return owner_copy


def _encode_owner(elem: ET.Element, root_lang: str | None) -> str | None:
    """Encode non-empty `<DAV:owner>` as an Infoset string for store persistence."""
    owner_copy = _normalize_owner_element(elem, root_lang)
    return encode_infoset(owner_copy) if owner_copy is not None else None


_ALLOWED_LOCKINFO_CHILDREN = frozenset({_DAV_LOCKSCOPE, _DAV_LOCKTYPE, _DAV_OWNER})


def parse_lock_request(xml_bytes: bytes) -> LockRequest:
    """Parse and validate an RFC 4918 §14.11 `<DAV:lockinfo>` XML request body.

    Accepts `<DAV:lockscope>` and `<DAV:locktype>` in either order (matching
    RFC 4918 §9.10.9 and real-world clients) plus optional `<DAV:owner>`.
    Unrecognized non-`DAV:` extension child elements (and their subtrees) are
    ignored per RFC 4918 §17, while unexpected, missing, malformed, or duplicate
    `DAV:` children are rejected.

    Raises:
        ValueError: If XML is empty, malformed, unsafe, or violates the lockinfo DTD.
    """
    root = parse_xml(xml_bytes, expected_root=_DAV_LOCKINFO)
    # RFC 4918 §17: ignore foreign-namespace extensions; DAV: is reserved for WebDAV RFCs.
    assert_allowed_children(root, "DAV:lockinfo", (DAV,), _ALLOWED_LOCKINFO_CHILDREN)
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


def _build_activelock_element(
    lock: LockRecord, now: float, *, base_path: str = ""
) -> ET.Element:
    """Build `<DAV:activelock>` in exact RFC 4918 §14.1 DTD child order."""
    activelock = ET.Element(_DAV_ACTIVELOCK)
    scope_el = ET.SubElement(activelock, _DAV_LOCKSCOPE)
    ET.SubElement(scope_el, qname(DAV, lock.scope))
    type_el = ET.SubElement(activelock, _DAV_LOCKTYPE)
    ET.SubElement(type_el, qname(DAV, lock.lock_type))
    ET.SubElement(activelock, _DAV_DEPTH).text = lock.depth
    if lock.owner_xml is not None:
        try:
            owner_el = decode_infoset(lock.owner_xml)
        except ValueError:
            owner_el = None
        if owner_el is not None and owner_el.tag == _DAV_OWNER:
            activelock.append(owner_el)
    ET.SubElement(activelock, _DAV_TIMEOUT).text = format_lock_timeout(
        lock.expires_at, now
    )
    token_el = ET.SubElement(activelock, _DAV_LOCKTOKEN)
    append_href(token_el, lock.token)
    root_el = ET.SubElement(activelock, _DAV_LOCKROOT)
    append_href(root_el, lock.lock_root_href or lock.lock_root, base_path=base_path)
    return activelock


def build_lockdiscovery_element(
    locks: Sequence[LockRecord],
    *,
    now: float | None = None,
    base_path: str = "",
) -> ET.Element:
    """Build `<DAV:lockdiscovery>` from active `LockRecord` entries (RFC 4918 §15.8)."""
    effective_now = time.time() if now is None else now
    root = ET.Element(_DAV_LOCKDISCOVERY)
    for lock in locks:
        root.append(_build_activelock_element(lock, effective_now, base_path=base_path))
    return root


def build_dav_lock_property(
    name: str, val: object, *, base_path: str = ""
) -> ET.Element | None:
    """Build RFC 4918 §15.8/§15.10 lock live property XML elements."""
    if not isinstance(val, Sequence) or isinstance(val, (str, bytes)):
        return None
    if name == DavProp.SUPPORTEDLOCK:
        return build_supportedlock_element(val)
    if name == DavProp.LOCKDISCOVERY:
        return build_lockdiscovery_element(val, base_path=base_path)
    return None


@dataclass(frozen=True)
class LockEntry:
    """Parsed RFC 4918 §14.10 `<DAV:lockentry>` supported lock capability pair."""

    scope: LockScope
    lock_type: LockType


@dataclass(frozen=True)
class ActiveLock:
    """Parsed RFC 4918 §14.1 `<DAV:activelock>` entry from a LOCK or PROPFIND response.

    `owner_xml`, when present, is a serialized `<DAV:owner>` XML string (without
    any internal storage prefix).
    """

    scope: LockScope
    lock_type: LockType
    depth: str
    timeout: str | None = None
    token: str | None = None
    lock_root: str | None = None
    owner_xml: str | None = None


def build_lock_request_xml(
    scope: str = LockScope.EXCLUSIVE,
    lock_type: str = LockType.WRITE,
    owner: str | None = None,
) -> bytes:
    """Build an RFC 4918 §14.11 `<DAV:lockinfo>` XML request body."""
    if scope not in (LockScope.EXCLUSIVE, LockScope.SHARED):
        raise ValueError(f"Unsupported lock scope: {scope!r}")
    if lock_type != LockType.WRITE:
        raise ValueError(f"Unsupported lock type: {lock_type!r}")
    root = ET.Element(_DAV_LOCKINFO)
    scope_el = ET.SubElement(root, _DAV_LOCKSCOPE)
    ET.SubElement(scope_el, qname(DAV, scope))
    type_el = ET.SubElement(root, _DAV_LOCKTYPE)
    ET.SubElement(type_el, qname(DAV, lock_type))
    if owner is not None:
        ET.SubElement(root, _DAV_OWNER).text = owner
    return serialize_xml(root)


def _extract_optional_child_href(
    parent: ET.Element, tag: str, label: str
) -> str | None:
    """Extract stripped text from an optional `<tag><DAV:href>...</DAV:href></tag>` child."""
    wrapper = optional_single_child(parent, tag, label)
    if wrapper is None:
        return None
    assert_allowed_children(wrapper, label, (DAV,), _ALLOWED_HREF_WRAPPER_CHILDREN)
    href_el = require_single_child(wrapper, DAV_HREF, "DAV:href", parent_label=label)
    if (
        len(href_el) != 0
        or not href_el.text
        or not (href := href_el.text.strip(XML_WHITESPACE))
    ):
        raise ValueError(f"{label} must contain a non-empty DAV:href")
    return href


def _parse_activelock(elem: ET.Element, root_lang: str | None) -> ActiveLock:
    """Parse one RFC 4918 §14.1 `<DAV:activelock>` element."""
    assert_allowed_children(
        elem, "DAV:activelock", (DAV,), _ALLOWED_ACTIVELOCK_CHILDREN
    )
    scope_el = require_single_child(
        elem, _DAV_LOCKSCOPE, "DAV:lockscope", parent_label="DAV:activelock"
    )
    type_el = require_single_child(
        elem, _DAV_LOCKTYPE, "DAV:locktype", parent_label="DAV:activelock"
    )
    depth_el = require_single_child(
        elem, _DAV_DEPTH, "DAV:depth", parent_label="DAV:activelock"
    )
    depth = (depth_el.text or "").strip(XML_WHITESPACE) if len(depth_el) == 0 else ""
    if not depth:
        raise ValueError("DAV:activelock/DAV:depth must contain non-empty text")
    owner_el = optional_single_child(elem, _DAV_OWNER, "DAV:owner")
    timeout_el = optional_single_child(elem, _DAV_TIMEOUT, "DAV:timeout")
    if timeout_el is not None and len(timeout_el) != 0:
        raise ValueError("DAV:activelock/DAV:timeout must contain only character data")
    timeout = (
        (timeout_el.text or "").strip(XML_WHITESPACE) or None
        if timeout_el is not None
        else None
    )
    owner_copy = (
        _normalize_owner_element(owner_el, effective_xml_lang(elem, root_lang))
        if owner_el is not None
        else None
    )
    return ActiveLock(
        scope=_parse_lockscope(scope_el),
        lock_type=_parse_locktype(type_el),
        depth=depth,
        timeout=timeout,
        token=_extract_optional_child_href(elem, _DAV_LOCKTOKEN, "DAV:locktoken"),
        lock_root=_extract_optional_child_href(elem, _DAV_LOCKROOT, "DAV:lockroot"),
        owner_xml=(
            ET.tostring(owner_copy, encoding="unicode")
            if owner_copy is not None
            else None
        ),
    )


def _parse_lockentry(elem: ET.Element) -> LockEntry:
    """Parse one RFC 4918 §14.10 `<DAV:lockentry>` element."""
    assert_allowed_children(elem, "DAV:lockentry", (DAV,), _ALLOWED_LOCKENTRY_CHILDREN)
    scope_el = require_single_child(
        elem, _DAV_LOCKSCOPE, "DAV:lockscope", parent_label="DAV:lockentry"
    )
    type_el = require_single_child(
        elem, _DAV_LOCKTYPE, "DAV:locktype", parent_label="DAV:lockentry"
    )
    return LockEntry(
        scope=_parse_lockscope(scope_el), lock_type=_parse_locktype(type_el)
    )


def parse_supportedlock_element(elem: ET.Element) -> list[LockEntry]:
    """Parse an RFC 4918 §15.10 `<DAV:supportedlock>` element into `LockEntry` pairs.

    Accepts RFC 4918 `DAV:exclusive`/`DAV:shared` `DAV:write` lock entries and
    ignores foreign-namespace extension elements per RFC 4918 §17.

    Raises:
        ValueError: If a `DAV:` child element is unexpected, missing, or malformed.
    """
    assert_allowed_children(
        elem, "DAV:supportedlock", (DAV,), _ALLOWED_SUPPORTEDLOCK_CHILDREN
    )
    return [_parse_lockentry(child) for child in elem if child.tag == _DAV_LOCKENTRY]


def parse_lockdiscovery_element(
    elem: ET.Element, *, root_lang: str | None = None
) -> list[ActiveLock]:
    """Parse an RFC 4918 §15.8 `<DAV:lockdiscovery>` element into `ActiveLock` entries.

    Raises:
        ValueError: If a `DAV:` child element is unexpected, missing, or malformed.
    """
    assert_allowed_children(
        elem, "DAV:lockdiscovery", (DAV,), _ALLOWED_LOCKDISCOVERY_CHILDREN
    )
    disc_lang = effective_xml_lang(elem, root_lang)
    return [
        _parse_activelock(child, disc_lang)
        for child in elem
        if child.tag == _DAV_ACTIVELOCK
    ]


def parse_lock_response_xml(xml_bytes: bytes) -> list[ActiveLock]:
    """Parse an RFC 4918 §9.10.6 `<DAV:prop><DAV:lockdiscovery>` LOCK response body.

    Raises:
        ValueError: If XML is empty, malformed, unsafe, or missing required lock elements.
    """
    prop = parse_xml(xml_bytes, expected_root=DAV_PROP)
    assert_element_only(prop, "DAV:prop")
    discovery = require_single_child(
        prop, _DAV_LOCKDISCOVERY, "DAV:lockdiscovery", parent_label="DAV:prop"
    )
    return parse_lockdiscovery_element(
        discovery, root_lang=effective_xml_lang(prop, None)
    )


def build_lock_prop_response_xml(
    locks: Sequence[LockRecord],
    *,
    now: float | None = None,
    base_path: str = "",
) -> bytes:
    """Build `<DAV:prop><DAV:lockdiscovery>...</DAV:lockdiscovery></DAV:prop>` for LOCK responses."""
    prop = ET.Element(DAV_PROP)
    prop.append(build_lockdiscovery_element(locks, now=now, base_path=base_path))
    return serialize_xml(prop)
