# icaldav

[![CI](https://github.com/allenporter/icaldav/actions/workflows/test.yaml/badge.svg)](https://github.com/allenporter/icaldav/actions)
[![PyPI version](https://img.shields.io/pypi/v/icaldav.svg)](https://pypi.org/project/icaldav/)
[![Documentation](https://img.shields.io/badge/docs-allenporter.github.io%2Ficaldav-blue)](https://allenporter.github.io/icaldav/)

An async Python library for syncing with CalDAV servers and embedding a CalDAV server in your own Python app, built on `aiohttp`, `aiosqlite`, and [`ical`](https://github.com/allenporter/ical).

| Component | What it does | Guide |
| :--- | :--- | :--- |
| **CalDAV Client & Sync** | Incremental local-first sync into SQLite, offline `ical` recurrence queries, and conflict-safe typed writes (or stateless requests). | [Client & Local-First Sync](guides/client-sync.md) |
| **Embeddable CalDAV Server** | Mount a CalDAV server inside `aiohttp` or ASGI 3.0 (FastAPI, Starlette) with SQLite, filesystem, or in-memory storage and fail-closed ACLs. | [Embeddable Server & CLI](guides/server.md) |
| **Standalone WebDAV** | Async WebDAV client and extensible server stack (`icaldav.webdav`) with zero `ical` dependency. | [Embeddable WebDAV Server](guides/webdav-server.md) |
| **Companion CLI** | Run a local server, probe server auth methods, and issue DAV requests from the terminal. | [Companion CLI](#companion-cli) |

## Installation

Install the core package (requires Python 3.12+, `aiohttp`, `aiosqlite`, and `ical`):

```bash
uv add icaldav
```

Or with pip:

```bash
pip install icaldav
```

To enable optional RFC 6764 DNS SRV/TXT discovery via `icaldav.client.srv`, install the `dns` extra (adds `dnspython`):

```bash
uv add "icaldav[dns]"
```

## Quickstarts

### Sync a remote calendar locally

Import client, server, and store types from their subpackages (`icaldav.client`, `icaldav.webdav.client.auth`, `icaldav.server`, `icaldav.store`).

```python
import asyncio

from icaldav.client import CalDavClient, SyncedCalDavCalendar
from icaldav.store import SQLiteSyncCache
from icaldav.webdav.client.auth import BasicAuth


async def main() -> None:
    async with (
        SQLiteSyncCache("calendar_cache.db") as cache,
        CalDavClient(auth=BasicAuth("user", "password")) as client,
    ):
        cal = SyncedCalDavCalendar(
            client,
            "https://caldav.example.com/calendars/user/work/",
            cache,
        )
        result = await cal.sync()
        print(
            f"Synced via {result.path_used}: "
            f"+{result.added} ~{result.updated} -{result.deleted} "
            f"({len(result.errors)} errors)"
        )

        calendar = await cal.get_calendar()
        for event in calendar.timeline.today():
            print(f"{event.start}: {event.summary}")


asyncio.run(main())
```

Use `cal.add_event(...)`, `cal.edit_event(...)`, and `cal.delete_event(...)` (plus `*_todo` / `*_journal`) for conflict-safe write-through updates (strong `If-Match` ETags raise `CalDavPreconditionError` on HTTP `412`), `client.discover_calendars(url)` to locate calendar URLs automatically, or `CalDavCalendar` / `CalDavClient` for stateless live requests. See [Client & Local-First Sync](guides/client-sync.md) for OAuth/Digest auth, `412` conflict recovery, and stateless usage.

### Embed a CalDAV server in `aiohttp`

Built-in stores (`MemoryStore`, `SQLiteStore`, `FilesystemStore`) enforce ACLs by default, so `create_app` requires either `default_user` (single-user development mode) or `auth=HttpAuthConfig(...)` (authenticated or explicit anonymous access). Otherwise it raises `ValueError` at startup instead of failing every request closed with `403`.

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

See [Embeddable Server & CLI](guides/server.md) for mounting under a URL prefix (`base_path`), ASGI 3.0 (`CalDavRouter(...).create_asgi_app()`), `FilesystemStore`/`MemoryStore`, authentication, `SQLitePrincipalStore`, ACLs, and `MutationObserver` hooks.

## Companion CLI

The package installs the `icaldav` command-line tool:

```bash
# Run an authenticated server backed by SQLite
ICALDAV_PASSWORD=secret icaldav serve --store sqlite --db calendar.db --user alice

# Discover what authentication methods a server advertises
icaldav auth probe https://caldav.fastmail.com/dav/

# List resources at an HTTPS server root
ICALDAV_USERNAME=alice ICALDAV_PASSWORD=secret \
  icaldav client propfind https://caldav.example.com/dav/ --depth 1
```

`icaldav serve` defaults to an unauthenticated in-memory server bound to `127.0.0.1:8080` with `default_user="user"`. Pass `--store sqlite --db <path>` for persistence and `--user` with `ICALDAV_PASSWORD` for HTTP Basic Auth.

## Trade-offs & Comparison

Synced clients trade modest local SQLite disk space for predictable offline queries and recurrence expansion in Python via `ical` rather than relying on inconsistent server-side filtering. `icaldav` enforces strict RFC compliance on its server while absorbing real-world provider quirks on its client. Web UIs, user-admin panels, TLS termination, synchronous wrapper APIs, and RFC 6638 scheduling/invites are explicit non-goals; see [Project Principles](docs/PRINCIPLES.md) for details.

| Capability | `icaldav` | `python-caldav` | Raw WebDAV clients |
| :--- | :--- | :--- | :--- |
| Concurrency | Async-native (`aiohttp`) | Sync-first with async wrappers | Varies (often sync-only) |
| Data model | `ical` (Pydantic v2) | `icalendar` / `vobject` | Raw XML and strings |
| Recurrence queries | Local via `ical` `Timeline` | Client-side or server-side | Manual |
| Incremental sync | RFC 6578 with ETag diff fallback | Optional sync helpers | Manual |
| Embeddable server | `CalDavRouter` (`aiohttp` / ASGI 3.0) | Client only | Client only |
| Typing | Strict `py.typed` | Partial | None |
| Maturity & ecosystem | Pre-1.0, focused scope | Broad real-world mileage | Minimal dependencies |

## Documentation

| Page | Audience & contents |
| :--- | :--- |
| [Guides Index](guides/index.md) | Overview of all task-oriented guides |
| [Client & Local-First Sync](guides/client-sync.md) | Autodiscovery, auth providers, `CalDavSyncManager`, `result.errors`, local `ical` queries, and writes |
| [Embeddable Server & CLI](guides/server.md) | `CalDavRouter` / `create_app`, ASGI 3.0 mounting, `HttpAuthConfig`, `SQLiteStore`/`FilesystemStore`, ACLs, `MutationObserver`, and `icaldav serve` |
| [Embeddable WebDAV Server](guides/webdav-server.md) | Standalone `WebDavRouter`, `SQLiteStore`/`MemoryStore`/`DirectoryStore`, `WebDavStorage` sidecars, `WebDavPolicy`, and custom `WebDavStore` |
| [Server Compatibility](guides/compatibility.md) | RFC 6578 vs. ETag diff fallback, auth probing, real-world provider matrix, and server quirks |
| [Project Principles](docs/PRINCIPLES.md) | Design trade-offs, strict-server/tolerant-client tie-breaker, and explicit non-goals |
| [Architecture](ARCHITECTURE.md) | Layer DAG, `icaldav.webdav` composition, storage protocols, and compliance commands |
| [Contributing](CONTRIBUTING.md) | End-to-end developer workflows for onboarding, RFC verification, interop, and releases |
| [Contributor Rules](AGENTS.md) | Engineering hygiene, RFC grounding rules, and test conventions |
| [Spec Verification](tests/spec/README.md) | Clean-room RFC invariants, predicates, reference oracles, and ratchets |
| [Live Interop Tests](tests/integration/README.md) | Running interop suites against Radicale and Baïkal |

For exact signatures, types, and module docstrings, browse the [generated API reference](https://allenporter.github.io/icaldav/).

## License

Apache-2.0
