# icaldav

[![CI](https://github.com/allenporter/icaldav/actions/workflows/test.yaml/badge.svg)](https://github.com/allenporter/icaldav/actions)
[![PyPI version](https://img.shields.io/pypi/v/icaldav.svg)](https://pypi.org/project/icaldav/)
[![Documentation](https://img.shields.io/badge/docs-allenporter.github.io%2Ficaldav-blue)](https://allenporter.github.io/icaldav/)

A modern, local-first CalDAV client engine and embeddable `aiohttp` server for Python, powered by [`ical`](https://github.com/allenporter/ical).

`icaldav` transforms CalDAV from a notoriously brittle network protocol into a fast, reliable local synchronization pipeline. By pairing `ical`'s type-safe data processing and recurrence engine with an `asyncio`-native sync engine and embeddable server router, `icaldav` completes the Python calendar ecosystem.

For a detailed breakdown of the local-first synchronization model, dual-path sync engine, and server scope, see the [Design Document](DESIGN.md).

---

## Why `icaldav`?

Interacting with CalDAV servers in Python has historically meant navigating fragmented RFC support, heavy server-side search bugs, and complex XML queries. `icaldav` redefines CalDAV integration by adopting a **local-first synchronization architecture**:

Rather than relying on distant servers to perform complex date filtering or recurrence expansions, `icaldav` efficiently streams raw `.ics` payloads into local storage and delegates data modeling, validation, and timeline generation to `ical`.

| Feature | `icaldav` | `python-caldav` | Raw WebDAV Tools |
| :--- | :--- | :--- | :--- |
| **Async Native (`asyncio`)** | ✅ First-class (`aiohttp`) | ⚠️ Partial wrapper module | ❌ Sync only |
| **Data Engine** | ✅ `ical` (Pydantic v2) | ❌ `icalendar` / `vobject` | ❌ None (raw XML/strings) |
| **Recurrence Handling** | ✅ Local & exact (`Timeline`) | ⚠️ Relies on client (`icalendar`) | ❌ None |
| **Incremental Sync** | ✅ RFC 6578 + ETag Fallback | ⚠️ Experimental | ❌ Manual |
| **Embeddable Server** | ✅ `aiohttp` Router included | ❌ Client only | ❌ Client only |
| **Type Safety** | ✅ Strict `py.typed` | ⚠️ In progress | ❌ None |

---

## Key Features

- **⚡ Async Client (`CalDavClient`):** Built with `asyncio` and `aiohttp` for high-performance HTTP communication and type-safe `ical` Pydantic models.
- **🔄 Resilient Sync Engine (`CalDavSyncManager`):** Supports **RFC 6578 (WebDAV Collection Synchronization)** for single-request delta fetches, with automatic **ETag fallback** for non-RFC 6578 servers (e.g. Radicale, iCloud).
- **🧩 Local-First Recurrence & Queries:** Performs time-range slicing and recurrence expansions locally via `ical`'s `Timeline`, avoiding server-side `calendar-query` bugs.
- **🚀 Embeddable Server Router (`CalDavRouter`):** Mount a standards-compliant CalDAV server into `aiohttp` applications to expose calendars to native iOS, macOS, DAVx⁵, or Thunderbird clients.

---

## Installation

```bash
uv add icaldav
```

Or with pip:

```bash
pip install icaldav
```

Requires Python 3.13+.

---

## Quickstart

### Syncing a Remote Calendar Down to Local Storage

```python
import asyncio
from icaldav.client.auth import AuthProfile
from icaldav.client.client import CalDavClient
from icaldav.client.sync import CalDavSyncManager
from icaldav.store.sqlite import SQLiteStore


async def main() -> None:
    profile = AuthProfile(
        server_url="https://caldav.example.com",
        username="user",
        password="password",
    )
    store = SQLiteStore("calendar_cache.db")
    try:
        async with CalDavClient(auth_profile=profile) as client:
            sync_manager = CalDavSyncManager(
                client=client,
                collection_url="https://caldav.example.com/calendars/user/work/",
                store=store,
            )
            result = await sync_manager.sync()
            print(
                f"Synced via {result.path_used.value}: "
                f"+{result.added} ~{result.updated} -{result.deleted}"
            )

            # Query locally using `ical`'s timeline
            local_calendar = await sync_manager.get_calendar()
            for event in local_calendar.timeline.today():
                print(f"{event.start}: {event.summary}")
    finally:
        await store.close()


asyncio.run(main())
```

### Embedding a CalDAV Server Endpoint

```python
from aiohttp import web
from icaldav.server.router import create_app
from icaldav.store.sqlite import SQLiteStore

store = SQLiteStore("calendar.db")
app = create_app(store)

# Expose local calendars to native mobile & desktop clients
web.run_app(app, host="127.0.0.1", port=8080)
```

---

## License

Apache-2.0
