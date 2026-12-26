# icaldav

[![CI](https://github.com/allenporter/icaldav/actions/workflows/test.yaml/badge.svg)](https://github.com/allenporter/icaldav/actions)
[![PyPI version](https://img.shields.io/pypi/v/icaldav.svg)](https://pypi.org/project/icaldav/)
[![Documentation](https://img.shields.io/badge/docs-allenporter.github.io%2Ficaldav-blue)](https://allenporter.github.io/icaldav/)

An async Python library for CalDAV (RFC 4791) and WebDAV (RFC 4918, RFC 3744, RFC 6578), built on `aiohttp`, `aiosqlite`, and [`ical`](https://github.com/allenporter/ical). It gives you two equal capabilities: an async CalDAV client with a pull-only local-first sync engine, and an embeddable `aiohttp` CalDAV/WebDAV server router. An `icaldav` CLI ships alongside both for probing servers, issuing requests, and running a local server.

## Why `icaldav`?

CalDAV servers differ widely in how they handle server-side `calendar-query` filtering and recurrence expansion. On the client side, `icaldav` downloads raw `.ics` objects into a local SQLite cache using RFC 6578 `sync-collection` (falling back automatically to `PROPFIND` ETag diffing plus `calendar-multiget`) and hands parsing and timeline evaluation to `ical`. The tradeoff is extra local disk usage in exchange for predictable offline queries and recurrence handling.

On the server side, `CalDavRouter` mounts into any `aiohttp.web.Application` with SQLite or in-memory storage, RFC 3744 ACLs, locking, and sync tokens so native clients (iOS, macOS, Thunderbird, DAVx⁵) can talk directly to your Python service.

| Capability | `icaldav` | `python-caldav` | Raw WebDAV clients |
| :--- | :--- | :--- | :--- |
| Concurrency | Async-native (`aiohttp`) | Sync-first with async wrappers | Varies (often sync-only) |
| Data model | `ical` (Pydantic v2) | `icalendar` / `vobject` | Raw XML and strings |
| Recurrence queries | Local via `ical` `Timeline` | Client-side or server-side | Manual |
| Incremental sync | RFC 6578 with ETag diff fallback | Optional sync helpers | Manual |
| Embeddable server | `CalDavRouter` (`aiohttp`) | Client only | Client only |
| Typing | Strict `py.typed` | Partial | None |
| Maturity & ecosystem | Pre-1.0, focused scope | Broad real-world mileage | Minimal dependencies |

## Installation

Install the core package (requires Python 3.13+, `aiohttp>=3.14.0`, `aiosqlite>=0.22.0`, and `ical>=14.6.0`):

```bash
uv add icaldav
```

Or with pip:

```bash
pip install icaldav
```

To enable optional RFC 6764 DNS SRV/TXT discovery via `icaldav.client.srv`, install the `dns` extra (adds `dnspython>=2.6.0`):

```bash
uv add "icaldav[dns]"
```

## Quickstarts

### Sync a remote calendar locally

`icaldav/__init__.py` is intentionally minimal. Import client, server, and store types from their subpackages (`icaldav.client`, `icaldav.client.auth`, `icaldav.server`, `icaldav.store`).

```python
import asyncio

from icaldav.client import CalDavClient, CalDavSyncManager
from icaldav.client.auth import BasicAuth
from icaldav.store import SQLiteSyncCache


async def main() -> None:
    cache = SQLiteSyncCache("calendar_cache.db")
    try:
        async with CalDavClient(auth=BasicAuth("user", "password")) as client:
            sync_manager = CalDavSyncManager(
                client=client,
                collection_url="https://caldav.example.com/calendars/user/work/",
                store=cache,
            )
            result = await sync_manager.sync()
            print(
                f"Synced via {result.path_used.value}: "
                f"+{result.added} ~{result.updated} -{result.deleted} "
                f"({len(result.errors)} errors)"
            )

            calendar = await sync_manager.get_calendar()
            for event in calendar.timeline.today():
                print(f"{event.start}: {event.summary}")
    finally:
        await cache.close()


asyncio.run(main())
```

`CalDavSyncManager` is pull-only today. To create, update, or delete events on the remote server, call `client.put_resource(...)` and `client.delete_resource(...)` (see [#375](https://github.com/allenporter/icaldav/issues/375) for planned write-through sync).

### Embed a CalDAV server in `aiohttp`

`MemoryStore` and `SQLiteStore` both implement `AclStore`, so `create_app` requires either `default_user` (single-user development mode) or `auth=HttpAuthConfig(...)` (authenticated or explicit anonymous access). Otherwise it raises `ValueError` at startup instead of failing every request closed with `403`.

```python
from aiohttp import web

from icaldav.server import create_app
from icaldav.store import SQLiteStore

store = SQLiteStore("calendar.db")
# Single-user dev mode; pass auth=HttpAuthConfig(...) for authenticated access.
app = create_app(store, default_user="user")

# Shuts down and closes the store automatically when the aiohttp app exits.
web.run_app(app, host="127.0.0.1", port=8080)
```

To mount under a URL prefix such as `/dav`, pass `base_path="/dav"` to `create_app` and mount with `parent.add_subapp("/dav", app)`. See [Embeddable Server & CLI](guides/server.md) for authentication, `SQLitePrincipalStore`, and ACL configuration.

## Companion CLI

The package installs the `icaldav` command-line tool:

```bash
# Run an authenticated server backed by SQLite
ICALDAV_PASSWORD=secret icaldav serve --store sqlite --db calendar.db --user alice

# Discover what authentication methods a server advertises
icaldav auth probe https://caldav.fastmail.com/dav/

# List resources at the server root
icaldav client propfind http://127.0.0.1:8080/ --depth 1 -u alice -p secret
```

`icaldav serve` defaults to an unauthenticated in-memory server bound to `127.0.0.1:8080` with `default_user="user"`. Pass `--store sqlite --db <path>` for persistence and `--user` with `ICALDAV_PASSWORD` for HTTP Basic Auth.

## Documentation

| Page | Audience & contents |
| :--- | :--- |
| [Guides Index](guides/index.md) | Overview of all task-oriented guides |
| [Client & Local-First Sync](guides/client-sync.md) | Autodiscovery, auth providers, `CalDavSyncManager`, `result.errors`, local `ical` queries, and writes |
| [Embeddable Server & CLI](guides/server.md) | `CalDavRouter` / `create_app`, `HttpAuthConfig`, `SQLitePrincipalStore`, ACL defaults, store lifecycle, and `icaldav serve` |
| [Server Compatibility](guides/compatibility.md) | RFC 6578 vs. ETag diff fallback, real-world provider matrix, and server quirks |
| [Architecture](ARCHITECTURE.md) | Layer DAG, `icaldav.webdav` composition, storage protocols, and compliance commands |
| [Contributor Rules](AGENTS.md) | Engineering hygiene, RFC grounding rules, and test conventions |
| [Spec Verification](tests/spec/README.md) | Clean-room RFC invariants, predicates, reference oracles, and ratchets |
| [Live Interop Tests](tests/integration/README.md) | Running interop suites against Radicale and Baïkal |

For exact signatures, types, and module docstrings, browse the [generated API reference](https://allenporter.github.io/icaldav/).

## License

Apache-2.0
