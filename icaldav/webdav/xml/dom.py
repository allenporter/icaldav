"""Declarative RFC 4918 §17-compliant XML DOM reader, tree builder, and budget primitives."""

from __future__ import annotations

import copy
import xml.etree.ElementTree as ET
from collections.abc import Collection, Mapping
from typing import TypeVar

from icaldav.webdav.protocol import DAV, qname
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    XML_WHITESPACE,
    append_href,
    assert_element_only,
    assert_empty_reserved_element,
    effective_xml_lang,
    encode_infoset,
    parse_clark_tag,
)
from icaldav.webdav.xml.namespaces import DAV_HREF, XML_LANG

_T = TypeVar("_T")


class Ns:
    """Callable namespace helper caching Clark-notation tags (`D(DavTag.HREF)` -> `'{DAV:}href'`)."""

    def __init__(self, uri: str) -> None:
        self.uri = uri
        self._cache: dict[str, str] = {}

    def __call__(self, local: str) -> str:
        cached = self._cache.get(local)
        if cached is None:
            cached = qname(self.uri, local)
            self._cache[local] = cached
        return cached


def el(
    tag: str,
    *children: ET.Element | None,
    text: str | None = None,
    attrib: Mapping[str, str] | None = None,
) -> ET.Element:
    """Build an `ET.Element` declaratively, skipping `None` children."""
    elem = ET.Element(tag, dict(attrib)) if attrib else ET.Element(tag)
    if text is not None:
        elem.text = text
    for child in children:
        if child is not None:
            elem.append(child)
    return elem


def href_el(href: str, *, base_path: str = "") -> ET.Element:
    """Build a `<DAV:href>` element using canonical percent-encoding and `base_path`."""
    dummy = ET.Element("_")
    append_href(dummy, href, base_path=base_path)
    return dummy[0]


def snapshot_element_infoset(elem: ET.Element, inherited_lang: str | None) -> str:
    """Deep-copy `elem`, attach inherited `xml:lang` if absent, clear `.tail`, and Infoset-encode."""
    cloned = copy.deepcopy(elem)
    cloned.tail = None
    lang = effective_xml_lang(elem, inherited_lang)
    if lang is not None and XML_LANG not in cloned.attrib:
        cloned.set(XML_LANG, lang)
    return encode_infoset(cloned)


class RecursionBudget:
    """Tracks XML recursion depth and cumulative node count against DoS limits."""

    def __init__(self, *, max_depth: int, max_nodes: int, label: str = "XML") -> None:
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.label = label
        self.nodes = 0

    def enter(self, depth: int) -> None:
        """Record entry at `depth`, raising `ValueError` if depth or node limits are exceeded."""
        if depth > self.max_depth:
            raise ValueError(
                f"{self.label} nesting depth exceeds limit ({self.max_depth})"
            )
        self.nodes += 1
        if self.nodes > self.max_nodes:
            raise ValueError(
                f"{self.label} element count exceeds limit ({self.max_nodes})"
            )


class XmlReader:
    """Single-pass RFC 4918 §17-compliant child reader for an XML element.

    Validates element-only content (rejecting non-XML-whitespace mixed text),
    rejects unexpected children in `reserved` namespaces while ignoring foreign
    extension elements, and indexes allowed children by Clark tag.
    """

    def __init__(
        self,
        elem: ET.Element,
        label: str,
        *,
        allowed: Collection[str] | None = None,
        reserved: tuple[str, ...] = (DAV,),
    ) -> None:
        self.elem = elem
        self.label = label
        self._reserved = reserved
        self._buckets: dict[str, list[ET.Element]] = {}
        assert_element_only(elem, label)
        prefixes = tuple(f"{{{ns}}}" for ns in reserved)
        for child in elem:
            if allowed is not None and child.tag not in allowed:
                if child.tag.startswith(prefixes):
                    raise ValueError(
                        f"Unexpected child element in {label}: {child.tag!r}"
                    )
                continue
            self._buckets.setdefault(child.tag, []).append(child)

    def many(self, tag: str) -> list[ET.Element]:
        """Return all direct children matching `tag` in document order."""
        return self._buckets.get(tag, [])

    def opt(self, tag: str, label: str | None = None) -> ET.Element | None:
        """Return the unique direct child matching `tag`, or `None`; raise on duplicates."""
        matches = self._buckets.get(tag)
        if not matches:
            return None
        if len(matches) > 1:
            raise ValueError(f"Duplicate {label or tag} element in {self.label}")
        return matches[0]

    def one(self, tag: str, label: str | None = None) -> ET.Element:
        """Return the unique required direct child matching `tag`, raising on 0 or >1."""
        matches = self._buckets.get(tag)
        if not matches or len(matches) != 1:
            raise ValueError(
                f"{self.label} must contain exactly one {label or tag} element"
            )
        return matches[0]

    def opt_one_of(
        self, *tags: str, label: str | None = None
    ) -> tuple[str, ET.Element] | None:
        """Return `(tag, child)` if at most one of `tags` is present (and unique), else `None`."""
        found: tuple[str, ET.Element] | None = None
        for tag in tags:
            child = self.opt(tag)
            if child is not None:
                if found is not None:
                    detail = (
                        f"must contain exactly one {label}"
                        if label
                        else f"cannot combine {found[0]!r} and {tag!r}"
                    )
                    raise ValueError(f"{self.label} {detail}")
                found = (tag, child)
        return found

    def one_of(self, *tags: str, label: str | None = None) -> tuple[str, ET.Element]:
        """Return `(tag, child)` requiring exactly one unique match among `tags`."""
        found = self.opt_one_of(*tags, label=label)
        if found is None:
            detail = (
                f"must contain exactly one {label}"
                if label
                else "missing required child element"
            )
            raise ValueError(f"{self.label} {detail}")
        return found

    def _read_text(
        self,
        child: ET.Element,
        *,
        strip: bool,
        non_empty: bool,
        label: str,
    ) -> str:
        if len(child) != 0:
            raise ValueError(f"{label} must contain only text")
        raw = child.text or ""
        val = raw.strip(XML_WHITESPACE) if strip else raw
        if non_empty and not val:
            raise ValueError(f"{label} must not be empty")
        return val

    def opt_text(
        self,
        tag: str,
        *,
        strip: bool = True,
        non_empty: bool = False,
        label: str | None = None,
    ) -> str | None:
        """Read PCDATA-only text from optional unique child `tag`."""
        child = self.opt(tag, label=label)
        if child is None:
            return None
        return self._read_text(
            child, strip=strip, non_empty=non_empty, label=label or tag
        )

    def text(
        self,
        tag: str,
        *,
        strip: bool = True,
        non_empty: bool = False,
        label: str | None = None,
    ) -> str:
        """Read PCDATA-only text from required unique child `tag`."""
        return self._read_text(
            self.one(tag, label=label),
            strip=strip,
            non_empty=non_empty,
            label=label or tag,
        )

    def opt_empty(self, tag: str, label: str | None = None) -> bool:
        """Return `True` if unique empty child `tag` is present, `False` if absent."""
        child = self.opt(tag, label=label)
        if child is None:
            return False
        assert_empty_reserved_element(child, label or tag, self._reserved)
        return True

    def enum_child(self, mapping: Mapping[str, _T]) -> _T:
        """Require exactly one empty child in `mapping` and return its mapped value."""
        tag, child = self.one_of(*mapping)
        assert_empty_reserved_element(child, tag, self._reserved)
        return mapping[tag]

    def opt_href(self, tag: str, label: str | None = None) -> str | None:
        """Read `<tag><DAV:href>...</DAV:href></tag>` returning stripped non-empty href or `None`."""
        wrapper = self.opt(tag, label=label)
        if wrapper is None:
            return None
        return XmlReader(
            wrapper, label or tag, allowed=(DAV_HREF,), reserved=self._reserved
        ).text(DAV_HREF, non_empty=True, label="DAV:href")

    def prop_tag(self) -> PropertyTag:
        """Parse a single empty property element child (`<wrapper><ns:prop/></wrapper>`)."""
        children = list(self.elem)
        if len(children) != 1:
            raise ValueError(f"{self.label} must contain exactly one property element")
        assert_empty_reserved_element(children[0], children[0].tag, self._reserved)
        return parse_clark_tag(children[0].tag)

    def attr(
        self, name: str, *, required: bool = True, strip: bool = True
    ) -> str | None:
        """Read attribute `name` from `self.elem`, raising if `required` and missing/blank."""
        raw = self.elem.attrib.get(name)
        if raw is None:
            if required:
                raise ValueError(f"{self.label} missing required attribute {name!r}")
            return None
        val = raw.strip(XML_WHITESPACE) if strip else raw
        if required and not val:
            raise ValueError(f"{self.label} attribute {name!r} must not be empty")
        return val

    def bool_attr(self, name: str, *, default: bool = False) -> bool:
        """Read a `'yes'`/`'no'` attribute from `self.elem`."""
        raw = self.elem.attrib.get(name)
        if raw is None:
            return default
        if raw == "yes":
            return True
        if raw == "no":
            return False
        raise ValueError(f"Invalid {self.label} {name} attribute: {raw!r}")
