"""WebDAV Level 2 lock XML request parsing and live property serialization (RFC 4918 §14–§15)."""

from __future__ import annotations

import copy
import time
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.webdav.engine.lock import format_lock_timeout
from icaldav.webdav.protocol import DAV, DavProp, DavTag, LockScope, LockType
from icaldav.webdav.store.types import LockRecord
from icaldav.webdav.xml.codec import (
    decode_infoset,
    effective_xml_lang,
    encode_infoset,
    parse_xml,
    serialize_xml,
)
from icaldav.webdav.xml.dom import Ns, XmlReader, el, href_el
from icaldav.webdav.xml.namespaces import DAV_PROP, XML_LANG

_D = Ns(DAV)
_SCOPE_MAP: dict[str, LockScope] = {
    _D(LockScope.EXCLUSIVE): LockScope.EXCLUSIVE,
    _D(LockScope.SHARED): LockScope.SHARED,
}
_TYPE_MAP: dict[str, LockType] = {_D(LockType.WRITE): LockType.WRITE}


@dataclass(frozen=True)
class LockRequest:
    """Parsed RFC 4918 §14.11 `<DAV:lockinfo>` request payload."""

    scope: LockScope
    lock_type: LockType
    owner_xml: str | None


@dataclass(frozen=True)
class LockEntry:
    """Parsed RFC 4918 §14.10 `<DAV:lockentry>` supported lock capability pair."""

    scope: LockScope
    lock_type: LockType


@dataclass(frozen=True)
class ActiveLock:
    """Parsed RFC 4918 §14.1 `<DAV:activelock>` entry from a LOCK or PROPFIND response."""

    scope: LockScope
    lock_type: LockType
    depth: str
    timeout: str | None = None
    token: str | None = None
    lock_root: str | None = None
    owner_xml: str | None = None


def _parse_lockscope(elem: ET.Element) -> LockScope:
    return XmlReader(elem, "DAV:lockscope", allowed=_SCOPE_MAP).enum_child(_SCOPE_MAP)


def _parse_locktype(elem: ET.Element) -> LockType:
    return XmlReader(elem, "DAV:locktype", allowed=_TYPE_MAP).enum_child(_TYPE_MAP)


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


def parse_lock_request(xml_bytes: bytes) -> LockRequest:
    """Parse and validate an RFC 4918 §14.11 `<DAV:lockinfo>` XML request body."""
    root = parse_xml(xml_bytes, expected_root=_D(DavTag.LOCKINFO))
    scope_tag, type_tag, owner_tag = (
        _D(DavTag.LOCKSCOPE),
        _D(DavTag.LOCKTYPE),
        _D(DavProp.OWNER),
    )
    reader = XmlReader(root, "DAV:lockinfo", allowed=(scope_tag, type_tag, owner_tag))
    owner_el = reader.opt(owner_tag, "DAV:owner")
    owner_copy = (
        _normalize_owner_element(owner_el, effective_xml_lang(root, None))
        if owner_el is not None
        else None
    )
    return LockRequest(
        scope=_parse_lockscope(reader.one(scope_tag, "DAV:lockscope")),
        lock_type=_parse_locktype(reader.one(type_tag, "DAV:locktype")),
        owner_xml=encode_infoset(owner_copy) if owner_copy is not None else None,
    )


def build_supportedlock_element(entries: Sequence[tuple[str, str]]) -> ET.Element:
    """Build `<DAV:supportedlock>` from `(scope, lock_type)` pairs (RFC 4918 §15.10)."""
    return el(
        _D(DavProp.SUPPORTEDLOCK),
        *(
            el(
                _D(DavTag.LOCKENTRY),
                el(_D(DavTag.LOCKSCOPE), el(_D(scope))),
                el(_D(DavTag.LOCKTYPE), el(_D(lock_type))),
            )
            for scope, lock_type in entries
        ),
    )


def _decode_owner_element(owner_xml: str | None) -> ET.Element | None:
    if owner_xml is None:
        return None
    try:
        owner_el = decode_infoset(owner_xml)
    except ValueError:
        return None
    return owner_el if owner_el.tag == _D(DavProp.OWNER) else None


def _build_activelock_element(
    lock: LockRecord, now: float, *, base_path: str = ""
) -> ET.Element:
    """Build `<DAV:activelock>` in exact RFC 4918 §14.1 DTD child order."""
    return el(
        _D(DavTag.ACTIVELOCK),
        el(_D(DavTag.LOCKSCOPE), el(_D(lock.scope))),
        el(_D(DavTag.LOCKTYPE), el(_D(lock.lock_type))),
        el(_D(DavTag.DEPTH), text=lock.depth),
        _decode_owner_element(lock.owner_xml),
        el(_D(DavTag.TIMEOUT), text=format_lock_timeout(lock.expires_at, now)),
        el(_D(DavTag.LOCKTOKEN), href_el(lock.token)),
        el(
            _D(DavTag.LOCKROOT),
            href_el(lock.lock_root_href or lock.lock_root, base_path=base_path),
        ),
    )


def build_lockdiscovery_element(
    locks: Sequence[LockRecord],
    *,
    now: float | None = None,
    base_path: str = "",
) -> ET.Element:
    """Build `<DAV:lockdiscovery>` from active `LockRecord` entries (RFC 4918 §15.8)."""
    effective_now = time.time() if now is None else now
    return el(
        _D(DavProp.LOCKDISCOVERY),
        *(
            _build_activelock_element(lock, effective_now, base_path=base_path)
            for lock in locks
        ),
    )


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
    return serialize_xml(
        el(
            _D(DavTag.LOCKINFO),
            el(_D(DavTag.LOCKSCOPE), el(_D(scope))),
            el(_D(DavTag.LOCKTYPE), el(_D(lock_type))),
            el(_D(DavProp.OWNER), text=owner) if owner is not None else None,
        )
    )


def _parse_activelock(elem: ET.Element, root_lang: str | None) -> ActiveLock:
    """Parse one RFC 4918 §14.1 `<DAV:activelock>` element."""
    scope_t, type_t, depth_t = (
        _D(DavTag.LOCKSCOPE),
        _D(DavTag.LOCKTYPE),
        _D(DavTag.DEPTH),
    )
    owner_t, timeout_t, token_t, root_t = (
        _D(DavProp.OWNER),
        _D(DavTag.TIMEOUT),
        _D(DavTag.LOCKTOKEN),
        _D(DavTag.LOCKROOT),
    )
    reader = XmlReader(
        elem,
        "DAV:activelock",
        allowed=(scope_t, type_t, depth_t, owner_t, timeout_t, token_t, root_t),
    )
    owner_el = reader.opt(owner_t, "DAV:owner")
    owner_copy = (
        _normalize_owner_element(owner_el, effective_xml_lang(elem, root_lang))
        if owner_el is not None
        else None
    )
    timeout = reader.opt_text(timeout_t, label="DAV:timeout") or None
    return ActiveLock(
        scope=_parse_lockscope(reader.one(scope_t, "DAV:lockscope")),
        lock_type=_parse_locktype(reader.one(type_t, "DAV:locktype")),
        depth=reader.text(depth_t, non_empty=True, label="DAV:depth"),
        timeout=timeout,
        token=reader.opt_href(token_t, "DAV:locktoken"),
        lock_root=reader.opt_href(root_t, "DAV:lockroot"),
        owner_xml=(
            ET.tostring(owner_copy, encoding="unicode")
            if owner_copy is not None
            else None
        ),
    )


def parse_supportedlock_element(elem: ET.Element) -> list[LockEntry]:
    """Parse an RFC 4918 §15.10 `<DAV:supportedlock>` element into `LockEntry` pairs."""
    entry_t, scope_t, type_t = (
        _D(DavTag.LOCKENTRY),
        _D(DavTag.LOCKSCOPE),
        _D(DavTag.LOCKTYPE),
    )
    entries: list[LockEntry] = []
    for child in XmlReader(elem, "DAV:supportedlock", allowed=(entry_t,)).many(entry_t):
        r = XmlReader(child, "DAV:lockentry", allowed=(scope_t, type_t))
        entries.append(
            LockEntry(
                scope=_parse_lockscope(r.one(scope_t, "DAV:lockscope")),
                lock_type=_parse_locktype(r.one(type_t, "DAV:locktype")),
            )
        )
    return entries


def parse_lockdiscovery_element(
    elem: ET.Element, *, root_lang: str | None = None
) -> list[ActiveLock]:
    """Parse an RFC 4918 §15.8 `<DAV:lockdiscovery>` element into `ActiveLock` entries."""
    active_t = _D(DavTag.ACTIVELOCK)
    disc_lang = effective_xml_lang(elem, root_lang)
    return [
        _parse_activelock(c, disc_lang)
        for c in XmlReader(elem, "DAV:lockdiscovery", allowed=(active_t,)).many(
            active_t
        )
    ]


def parse_lock_response_xml(xml_bytes: bytes) -> list[ActiveLock]:
    """Parse an RFC 4918 §9.10.6 `<DAV:prop><DAV:lockdiscovery>` LOCK response body."""
    prop = parse_xml(xml_bytes, expected_root=DAV_PROP)
    disc_t = _D(DavProp.LOCKDISCOVERY)
    discovery = XmlReader(prop, "DAV:prop").one(disc_t, "DAV:lockdiscovery")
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
    return serialize_xml(
        el(DAV_PROP, build_lockdiscovery_element(locks, now=now, base_path=base_path))
    )
