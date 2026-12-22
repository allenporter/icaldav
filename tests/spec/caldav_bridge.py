"""Zero-fixup HTTP/XML wire bridge for testing `icaldav` against spec invariants.

Per `tests/spec/AGENTS.md`:
- Never normalize, quote, strip, or default broken wire output.
- Preserve exact HTTP status codes, raw header pairs (including duplicates),
  raw body bytes (no transparent decompression), and verbatim XML elements
  (including nested children, duplicates, and `<DAV:error>` blocks).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal, Self

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import LocalStore

StoreBackend = Literal["memory", "sqlite"]
RequestHeaders = Mapping[str, str] | Sequence[tuple[str, str]]

_DAV_NS = "DAV:"


@dataclass(frozen=True)
class WireResponse:
    """Verbatim HTTP response observed on the wire (preserving duplicate headers)."""

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes

    def headers_all(self, name: str) -> tuple[str, ...]:
        """Case-insensitive lookup returning all raw header values in wire order."""
        target = name.lower()
        return tuple(v for k, v in self.headers if k.lower() == target)

    def header(self, name: str) -> str | None:
        """Return the single raw header value, or None if absent.

        Raises:
            ValueError: If multiple headers with `name` are present on the wire
                (use `headers_all()` when duplicates are expected or being tested).
        """
        values = self.headers_all(name)
        if not values:
            return None
        if len(values) > 1:
            raise ValueError(
                f"Multiple {name!r} headers present on wire: {values!r}; "
                "use headers_all() to inspect duplicates"
            )
        return values[0]


@dataclass(frozen=True)
class VerbatimProperty:
    """Verbatim property element inside `<DAV:prop>`."""

    tag: str
    text: str
    child_tags: tuple[str, ...]
    xml: str


@dataclass(frozen=True)
class VerbatimPropstat:
    """Verbatim `<DAV:propstat>` block extracted without status or value fixups."""

    statuses: tuple[str, ...]
    props: tuple[VerbatimProperty, ...]
    errors: tuple[str, ...]

    @property
    def status(self) -> str | None:
        """Convenience accessor when 0 or 1 `<DAV:status>` element is present."""
        if not self.statuses:
            return None
        if len(self.statuses) > 1:
            raise ValueError(f"Multiple <DAV:status> elements: {self.statuses!r}")
        return self.statuses[0]

    def props_by_tag(self, clark_tag: str) -> tuple[VerbatimProperty, ...]:
        """Return all property entries matching `clark_tag` in document order."""
        return tuple(p for p in self.props if p.tag == clark_tag)


@dataclass(frozen=True)
class VerbatimMultiStatusEntry:
    """Verbatim `<DAV:response>` entry extracted from a 207 Multi-Status XML body."""

    hrefs: tuple[str, ...]
    statuses: tuple[str, ...]
    propstats: tuple[VerbatimPropstat, ...]
    errors: tuple[str, ...]

    @property
    def href(self) -> str | None:
        """Convenience accessor when 0 or 1 `<DAV:href>` element is present."""
        if not self.hrefs:
            return None
        if len(self.hrefs) > 1:
            raise ValueError(f"Multiple <DAV:href> elements: {self.hrefs!r}")
        return self.hrefs[0]


@dataclass(frozen=True)
class VerbatimMultiStatus:
    """Verbatim parsed `<DAV:multistatus>` document."""

    entries: tuple[VerbatimMultiStatusEntry, ...]
    sync_tokens: tuple[str, ...]
    unexpected_children: tuple[str, ...]

    @property
    def sync_token(self) -> str | None:
        """Convenience accessor when 0 or 1 `<DAV:sync-token>` element is present."""
        if not self.sync_tokens:
            return None
        if len(self.sync_tokens) > 1:
            raise ValueError(
                f"Multiple <DAV:sync-token> elements: {self.sync_tokens!r}"
            )
        return self.sync_tokens[0]


def parse_http_status_code(status_line: str | None) -> int | None:
    """Strictly parse a 3-digit HTTP status code from a WebDAV `<DAV:status>` line.

    Requires an `HTTP/` version prefix followed by a 3-digit ASCII status code
    (e.g. `HTTP/1.1 200 OK`). Returns `None` for missing or malformed lines.
    """
    if not isinstance(status_line, str):
        return None
    parts = status_line.split()
    if (
        len(parts) >= 2
        and parts[0].startswith("HTTP/")
        and len(parts[1]) == 3
        and parts[1].isascii()
        and parts[1].isdigit()
    ):
        return int(parts[1])
    return None


def _elem_text(elem: ET.Element) -> str:
    """Return element text verbatim (empty element -> '', distinct from absent)."""
    return elem.text if elem.text is not None else ""


def _parse_propstat(ps_elem: ET.Element) -> VerbatimPropstat:
    """Parse a single `<DAV:propstat>` element verbatim."""
    ps_statuses = tuple(
        _elem_text(el) for el in ps_elem.findall(f"{{{_DAV_NS}}}status")
    )
    ps_errors = tuple(
        ET.tostring(el, encoding="unicode")
        for el in ps_elem.findall(f"{{{_DAV_NS}}}error")
    )
    props = tuple(
        VerbatimProperty(
            tag=prop_elem.tag,
            text=_elem_text(prop_elem),
            child_tags=tuple(sub.tag for sub in prop_elem),
            xml=ET.tostring(prop_elem, encoding="unicode"),
        )
        for prop_container in ps_elem.findall(f"{{{_DAV_NS}}}prop")
        for prop_elem in prop_container
    )
    return VerbatimPropstat(statuses=ps_statuses, props=props, errors=ps_errors)


def _parse_response_entry(resp_elem: ET.Element) -> VerbatimMultiStatusEntry:
    """Parse a single `<DAV:response>` element verbatim."""
    hrefs = tuple(_elem_text(el) for el in resp_elem.findall(f"{{{_DAV_NS}}}href"))
    statuses = tuple(_elem_text(el) for el in resp_elem.findall(f"{{{_DAV_NS}}}status"))
    errors = tuple(
        ET.tostring(el, encoding="unicode")
        for el in resp_elem.findall(f"{{{_DAV_NS}}}error")
    )
    propstats = tuple(
        _parse_propstat(ps_elem)
        for ps_elem in resp_elem.findall(f"{{{_DAV_NS}}}propstat")
    )
    return VerbatimMultiStatusEntry(
        hrefs=hrefs,
        statuses=statuses,
        propstats=propstats,
        errors=errors,
    )


def parse_multistatus_verbatim(body: bytes) -> VerbatimMultiStatus:
    """Parse a WebDAV `<DAV:multistatus>` XML body verbatim without fixups.

    Raises:
        ET.ParseError: If `body` is not well-formed XML.
        ValueError: If the root element is not `{DAV:}multistatus`.
    """
    root = ET.fromstring(body)
    expected_root = f"{{{_DAV_NS}}}multistatus"
    if root.tag != expected_root:
        raise ValueError(f"Expected root element {expected_root!r}, got {root.tag!r}")

    entries: list[VerbatimMultiStatusEntry] = []
    sync_tokens: list[str] = []
    unexpected_children: list[str] = []

    for child in root:
        if child.tag == f"{{{_DAV_NS}}}response":
            entries.append(_parse_response_entry(child))
        elif child.tag == f"{{{_DAV_NS}}}sync-token":
            sync_tokens.append(_elem_text(child))
        elif child.tag != f"{{{_DAV_NS}}}responsedescription":
            unexpected_children.append(child.tag)

    return VerbatimMultiStatus(
        entries=tuple(entries),
        sync_tokens=tuple(sync_tokens),
        unexpected_children=tuple(unexpected_children),
    )


def _create_store(backend: StoreBackend) -> LocalStore:
    if backend == "memory":
        return MemoryStore()
    if backend == "sqlite":
        return SQLiteStore(":memory:")
    raise ValueError(f"Unsupported store backend: {backend!r}")


class CalDavWireBridge:
    """Async context manager driving an aiohttp app over HTTP with zero fixups."""

    def __init__(
        self,
        *,
        backend: StoreBackend | None = None,
        app: web.Application | None = None,
    ) -> None:
        if (backend is None) == (app is None):
            raise ValueError("Provide exactly one of `backend` or `app`")
        self._backend = backend
        self._custom_app = app
        self._store: LocalStore | None = None
        self._client: TestClient[web.Request, web.Application] | None = None

    async def __aenter__(self) -> Self:
        if self._custom_app is not None:
            app = self._custom_app
        else:
            if self._backend is None:
                raise RuntimeError("Missing store backend")
            self._store = _create_store(self._backend)
            app = create_app(self._store)
        client = TestClient(TestServer(app))
        try:
            await client.__aenter__()
        except BaseException:
            if isinstance(self._store, SQLiteStore):
                await self._store.close()
            self._store = None
            raise
        self._client = client
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        if self._client is not None:
            await self._client.__aexit__(None, None, None)
            self._client = None
        if isinstance(self._store, SQLiteStore):
            await self._store.close()
        self._store = None

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        body: bytes | None = None,
    ) -> WireResponse:
        """Send an HTTP request and return the exact verbatim WireResponse."""
        if self._client is None:
            raise RuntimeError("CalDavWireBridge must be entered as an async context")
        resp = await self._client.request(
            method,
            path,
            headers=headers,
            data=body,
            allow_redirects=False,
            auto_decompress=False,
        )
        raw_body = await resp.read()
        return WireResponse(
            status=resp.status,
            headers=tuple(resp.headers.items()),
            body=raw_body,
        )
