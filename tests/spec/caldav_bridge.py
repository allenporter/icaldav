"""Zero-fixup HTTP/XML wire bridge for testing `icaldav` against spec invariants.

Per `tests/spec/AGENTS.md`:
- Never normalize, quote, strip, or default broken wire output.
- Preserve exact HTTP status codes, raw header pairs (including duplicates),
  raw body bytes (no transparent decompression), and verbatim XML elements
  (including nested children, duplicates, and `<DAV:error>` blocks).
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Self

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore

from .predicates.common import parse_http_status_code as parse_http_status_code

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


def _create_store(backend: StoreBackend) -> CalendarStore:
    if backend == "memory":
        return MemoryStore()
    if backend == "sqlite":
        return SQLiteStore(":memory:")
    raise ValueError(f"Unsupported store backend: {backend!r}")


_HREF_ELEM_RE = re.compile(
    rb"(<(?:[A-Za-z0-9_.-]+:)?href(?:\s[^>]*)?>)(/[^<]*)(</(?:[A-Za-z0-9_.-]+:)?href>)"
)


def _is_xml_content_type(headers: RequestHeaders | None) -> bool:
    if headers is None:
        return False
    pairs = headers.items() if isinstance(headers, Mapping) else headers
    return any(k.lower() == "content-type" and "xml" in v.lower() for k, v in pairs)


class CalDavWireBridge:
    """Async context manager driving an aiohttp app or external CalDAV URL with zero fixups."""

    def __init__(
        self,
        *,
        backend: StoreBackend | None = None,
        app: web.Application | None = None,
        base_url: str | None = None,
        path_prefix: str = "",
        default_headers: Mapping[str, str] | None = None,
    ) -> None:
        modes = sum(x is not None for x in (backend, app, base_url))
        if modes != 1:
            raise ValueError("Provide exactly one of `backend`, `app`, or `base_url`")
        self._backend = backend
        self._custom_app = app
        self._base_url = base_url.rstrip("/") if base_url is not None else None
        self._path_prefix = (
            f"/{path_prefix.strip('/')}" if path_prefix.strip("/") else ""
        )
        self._default_headers = {
            "Accept-Encoding": "identity",
            **(dict(default_headers) if default_headers else {}),
        }
        self._store: CalendarStore | None = None
        self._client: TestClient[web.Request, web.Application] | None = None
        self._session: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> Self:
        if self._base_url is not None:
            self._session = aiohttp.ClientSession(headers=self._default_headers)
            return self

        if self._custom_app is not None:
            app = self._custom_app
        else:
            if self._backend is None:
                raise RuntimeError("Missing store backend")
            self._store = _create_store(self._backend)
            app = create_app(self._store, default_user="user")
        client = TestClient(TestServer(app))
        try:
            await client.__aenter__()
        except BaseException:
            if self._store is not None:
                await self._store.close()
            self._store = None
            raise
        self._client = client
        return self

    def make_url(self, path: str) -> str:
        """Return the absolute URL for `path` against the live test server or external base URL."""
        full_path = self._apply_prefix(path)
        if self._base_url is not None:
            return f"{self._base_url}{full_path}"
        assert self._client is not None, "CalDavWireBridge is not entered"
        return str(self._client.make_url(full_path))

    async def __aexit__(self, *exc_info: object) -> None:
        try:
            if self._session is not None:
                await self._session.close()
                self._session = None
        finally:
            try:
                if self._client is not None:
                    await self._client.__aexit__(None, None, None)
                    self._client = None
            finally:
                if self._store is not None:
                    await self._store.close()
                    self._store = None

    def _apply_prefix(self, path: str) -> str:
        if not self._path_prefix or not path.startswith("/"):
            return path
        if path == self._path_prefix or path.startswith(f"{self._path_prefix}/"):
            return path
        return f"{self._path_prefix}{path}"

    def _rewrite_outbound_headers(
        self, headers: RequestHeaders | None
    ) -> list[tuple[str, str]] | None:
        if headers is None:
            return None
        pairs = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
        if self._base_url is None:
            return pairs
        rewritten: list[tuple[str, str]] = []
        for k, v in pairs:
            if (
                k.lower() == "destination"
                and v.startswith("/")
                and not v.startswith("//")
            ):
                rewritten.append((k, f"{self._base_url}{self._apply_prefix(v)}"))
            else:
                rewritten.append((k, v))
        return rewritten

    def _rewrite_outbound_body(
        self, body: bytes | None, headers: RequestHeaders | None
    ) -> bytes | None:
        if body is None or not self._path_prefix or not _is_xml_content_type(headers):
            return body
        prefix_bytes = self._path_prefix.encode("utf-8")

        def _add_prefix(match: re.Match[bytes]) -> bytes:
            open_tag, href_bytes, close_tag = match.groups()
            if href_bytes == prefix_bytes or href_bytes.startswith(prefix_bytes + b"/"):
                return match.group(0)
            return open_tag + prefix_bytes + href_bytes + close_tag

        return _HREF_ELEM_RE.sub(_add_prefix, body)

    def _unmap_inbound_hrefs(
        self, body: bytes, response_headers: Sequence[tuple[str, str]]
    ) -> bytes:
        """Strip virtual `path_prefix` strictly from `<*:href>` elements in XML responses."""
        if not self._path_prefix or not _is_xml_content_type(response_headers):
            return body
        prefix_bytes = self._path_prefix.encode("utf-8")

        def _strip_prefix(match: re.Match[bytes]) -> bytes:
            open_tag, href_bytes, close_tag = match.groups()
            if href_bytes == prefix_bytes:
                return open_tag + b"/" + close_tag
            if href_bytes.startswith(prefix_bytes + b"/"):
                return open_tag + href_bytes[len(prefix_bytes) :] + close_tag
            return match.group(0)

        return _HREF_ELEM_RE.sub(_strip_prefix, body)

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: RequestHeaders | None = None,
        body: bytes | None = None,
    ) -> WireResponse:
        """Send an HTTP request and return the exact verbatim WireResponse."""
        if self._session is not None and self._base_url is not None:
            url = f"{self._base_url}{self._apply_prefix(path)}"
            req_headers = self._rewrite_outbound_headers(headers)
            req_body = self._rewrite_outbound_body(body, headers)
            async with self._session.request(
                method,
                url,
                headers=req_headers,
                data=req_body,
                allow_redirects=False,
                auto_decompress=False,
            ) as resp:
                raw_body = await resp.read()
                resp_headers = tuple(resp.headers.items())
                mapped_body = self._unmap_inbound_hrefs(raw_body, resp_headers)
                return WireResponse(
                    status=resp.status,
                    headers=resp_headers,
                    body=mapped_body,
                )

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


class ReusableBridgePool:
    """Module-scoped in-process bridges reused across synchronous Hypothesis examples."""

    def __init__(self) -> None:
        self._runner: asyncio.Runner | None = None
        self._stack: contextlib.AsyncExitStack | None = None
        self._bridges: dict[StoreBackend, CalDavWireBridge] = {}
        self._seq = 0

    def next_collection(self, prefix: str) -> str:
        """Return a unique collection path for isolating examples on a reused bridge."""
        self._seq += 1
        return f"/{prefix.strip('/')}-{self._seq}/"

    def run[T](
        self,
        backend: StoreBackend,
        coro_fn: Callable[[CalDavWireBridge], Coroutine[Any, Any, T]],
    ) -> T:
        """Run `coro_fn(bridge)` against a lazily opened in-process bridge for `backend`."""
        if self._runner is None:
            runner = asyncio.Runner()
            stack = contextlib.AsyncExitStack()
            try:
                runner.run(stack.__aenter__())
            except BaseException:
                runner.close()
                raise
            self._runner = runner
            self._stack = stack
        assert self._stack is not None
        bridge = self._bridges.get(backend)
        if bridge is None:
            bridge = self._runner.run(
                self._stack.enter_async_context(CalDavWireBridge(backend=backend))
            )
            self._bridges[backend] = bridge
        return self._runner.run(coro_fn(bridge))

    def close(self) -> None:
        """Close all open bridges and shut down the shared event-loop runner."""
        runner = self._runner
        stack = self._stack
        self._runner = None
        self._stack = None
        self._bridges.clear()
        if runner is not None:
            try:
                if stack is not None:
                    runner.run(stack.aclose())
            finally:
                runner.close()
