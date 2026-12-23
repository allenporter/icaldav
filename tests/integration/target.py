"""Swappable CalDAV server targets for client interoperability tests.

Provides a unified `CalDavTarget` abstraction that connects `CalDavClient` to either:
1. An in-process `icaldav` server (`MemoryStore` or `SQLiteStore`) over zero-I/O
   `aiohttp.test_utils.TestServer`, or
2. An external live CalDAV server (e.g. Radicale running in Docker) over real HTTP.

Each target provisions an isolated per-test calendar collection via `MKCALENDAR`
and cleans it up on exit.
"""

from __future__ import annotations

import base64
import os
import uuid
from dataclasses import dataclass
from typing import Literal, Self
from urllib.parse import urlparse

import aiohttp
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.auth import AuthProfile
from icaldav.client.client import CalDavClient
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import LocalStore

StoreBackend = Literal["memory", "sqlite"]


@dataclass(frozen=True)
class LiveServerConfig:
    """Connection settings for an external live CalDAV server."""

    base_url: str
    home_path: str
    username: str | None = None
    password: str | None = None


def load_live_server_config() -> LiveServerConfig | None:
    """Load external CalDAV server configuration from environment variables.

    Environment variables:
        ICALDAV_LIVE_URL: Base URL of the running server (e.g. `http://localhost:5232`).
        ICALDAV_LIVE_USERNAME: Optional HTTP Basic Auth username.
        ICALDAV_LIVE_PASSWORD: Optional HTTP Basic Auth password.
        ICALDAV_LIVE_HOME_PATH: Optional calendar home path prefix. Defaults to
            `/{username}/` when username is set (matching Radicale), else `/`.
    """
    raw_url = os.environ.get("ICALDAV_LIVE_URL", "").strip()
    if not raw_url:
        return None

    username = os.environ.get("ICALDAV_LIVE_USERNAME") or None
    password = os.environ.get("ICALDAV_LIVE_PASSWORD") or None
    raw_home = os.environ.get("ICALDAV_LIVE_HOME_PATH", "").strip()
    if raw_home:
        stripped = raw_home.strip("/")
        home_path = f"/{stripped}/" if stripped else "/"
    elif username:
        home_path = f"/{username}/"
    else:
        home_path = "/"

    return LiveServerConfig(
        base_url=raw_url.rstrip("/"),
        home_path=home_path,
        username=username,
        password=password,
    )


@dataclass(frozen=True)
class CalDavTarget:
    """Active CalDAV client bound to an isolated calendar collection."""

    name: str
    client: CalDavClient
    collection_url: str
    collection_path: str

    def resource_url(self, filename: str) -> str:
        """Return full URL for a calendar object resource inside this collection."""
        return f"{self.collection_url}{filename.lstrip('/')}"

    def resource_path(self, filename: str) -> str:
        """Return path-only href for a calendar object resource inside this collection."""
        return f"{self.collection_path}{filename.lstrip('/')}"


def _create_store(backend: StoreBackend) -> LocalStore:
    if backend == "memory":
        return MemoryStore()
    if backend == "sqlite":
        return SQLiteStore(":memory:")
    raise ValueError(f"Unsupported store backend: {backend!r}")


class InProcessCalDavTarget:
    """Async context manager running `CalDavClient` against in-process `CalDavRouter`."""

    def __init__(self, backend: StoreBackend = "memory") -> None:
        self._backend = backend
        self._store: LocalStore | None = None
        self._server: TestServer | None = None
        self._http_client: TestClient | None = None
        self._client: CalDavClient | None = None

    async def __aenter__(self) -> CalDavTarget:
        self._store = _create_store(self._backend)
        app = create_app(self._store, default_user="user")
        self._server = TestServer(app)
        self._http_client = TestClient(self._server)
        try:
            await self._http_client.__aenter__()
            collection_path = f"/caldav-test-{uuid.uuid4().hex[:8]}/"
            async with self._http_client.request("MKCALENDAR", collection_path) as resp:
                if resp.status not in (200, 201):
                    body = await resp.text()
                    raise RuntimeError(
                        f"MKCALENDAR {collection_path} failed with HTTP {resp.status}: {body}"
                    )
            self._client = CalDavClient(session=self._http_client.session)
            await self._client.__aenter__()
            collection_url = str(self._server.make_url(collection_path))
            return CalDavTarget(
                name=f"icaldav-{self._backend}",
                client=self._client,
                collection_url=collection_url,
                collection_path=collection_path,
            )
        except BaseException:
            await self.__aexit__(None, None, None)
            raise

    async def __aexit__(self, *exc_info: object) -> None:
        try:
            if self._client is not None:
                await self._client.__aexit__(None, None, None)
                self._client = None
        finally:
            try:
                if self._http_client is not None:
                    await self._http_client.__aexit__(None, None, None)
                    self._http_client = None
                self._server = None
            finally:
                if self._store is not None:
                    await self._store.close()
                    self._store = None


class ExternalCalDavTarget:
    """Async context manager running `CalDavClient` against an external CalDAV server."""

    def __init__(self, config: LiveServerConfig) -> None:
        self._config = config
        self._lifecycle_session: aiohttp.ClientSession | None = None
        self._client: CalDavClient | None = None
        self._collection_url: str | None = None

    async def __aenter__(self) -> CalDavTarget:
        auth_profile: AuthProfile | None = None
        lifecycle_headers: dict[str, str] = {}
        if self._config.username or self._config.password:
            auth_profile = AuthProfile(
                server_url=self._config.base_url,
                username=self._config.username,
                password=self._config.password,
            )
            if self._config.username is not None:
                raw = f"{self._config.username}:{self._config.password or ''}".encode()
                encoded = base64.b64encode(raw).decode("ascii")
                lifecycle_headers["Authorization"] = f"Basic {encoded}"

        self._lifecycle_session = aiohttp.ClientSession(headers=lifecycle_headers)
        collection_slug = f"icaldav-test-{uuid.uuid4().hex[:8]}"
        collection_url = (
            f"{self._config.base_url}{self._config.home_path}{collection_slug}/"
        )
        collection_path = urlparse(collection_url).path

        try:
            async with self._lifecycle_session.request(
                "MKCALENDAR", collection_url
            ) as resp:
                if resp.status not in (200, 201):
                    body = await resp.text()
                    raise RuntimeError(
                        f"MKCALENDAR {collection_url} failed with HTTP {resp.status}: {body}"
                    )
            self._collection_url = collection_url
            self._client = CalDavClient(auth_profile=auth_profile)
            await self._client.__aenter__()
            return CalDavTarget(
                name="live",
                client=self._client,
                collection_url=collection_url,
                collection_path=collection_path,
            )
        except BaseException:
            await self.__aexit__(None, None, None)
            raise

    async def __aexit__(self, *exc_info: object) -> None:
        try:
            if self._client is not None:
                await self._client.__aexit__(None, None, None)
                self._client = None
        finally:
            if self._lifecycle_session is not None:
                try:
                    if self._collection_url is not None:
                        try:
                            async with self._lifecycle_session.delete(
                                self._collection_url
                            ) as resp:
                                await resp.read()
                        except aiohttp.ClientError:
                            pass
                        self._collection_url = None
                finally:
                    await self._lifecycle_session.close()
                    self._lifecycle_session = None

    async def close(self: Self) -> None:
        """Close resources if used outside an async-with block."""
        await self.__aexit__(None, None, None)
