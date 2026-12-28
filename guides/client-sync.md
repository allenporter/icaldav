# Client & Local-First Sync

Use `icaldav.client` to discover remote calendars, authenticate with Basic, Digest, Bearer, or OAuth 2.0 credentials, sync collections into a local SQLite cache, and perform typed write-through edits with `CalDavCalendar` (or low-level requests with `CalDavClient`).

For server-specific auth quirks and RFC 6578 fallback triggers, see [Server Compatibility](compatibility.md). For layer boundaries and storage schemas, see [Architecture](../ARCHITECTURE.md).

## Authentication Providers

`CalDavClient` accepts any `AuthProvider` from `icaldav.webdav.client.auth` and attaches its `Authorization` header to every request. If you are unsure what a server expects, run `icaldav auth probe <URL>` or call `await probe_auth(url)` (see [Server Compatibility](compatibility.md) for a provider matrix).

| Provider | When to use |
| :--- | :--- |
| `BasicAuth` | Most common for CalDAV—used by iCloud, Fastmail, Nextcloud, Radicale, and Mailbox.org (typically with an app-specific password over HTTPS). |
| `OAuthAuth` | Required by Google Calendar and Microsoft 365; refreshes expiring tokens automatically when backed by `AuthStore`. |
| `DigestAuth` | Challenge-response auth (RFC 7616 `qop="auth"`) that hashes credentials with a server nonce instead of sending passwords in cleartext; default on fresh Baïkal and SabreDAV installs (still prefer HTTPS). |
| `BearerAuth` | Static bearer tokens or OAuth tokens already managed by your host application. |

```python
from icaldav.webdav.client.auth import (
    AuthStore,
    BasicAuth,
    BearerAuth,
    DigestAuth,
    OAuthAuth,
    auth_from_profile,
    probe_auth,
)

basic = BasicAuth("alice", "app-specific-password")
digest = DigestAuth("alice", "password")  # RFC 7616 SHA-256 / MD5 (qop="auth")
bearer = BearerAuth("static-access-token")

# Load any saved profile (Basic, Bearer, or OAuth with auto-refresh).
store = AuthStore()
profile = store.get_profile("https://apidata.googleusercontent.com/caldav/v2/")
provider = auth_from_profile(profile, store=store) if profile is not None else None
# Or construct OAuthAuth(profile, store=store) directly for an OAuth profile.
oauth = OAuthAuth(profile, store=store) if profile is not None else None
```

`OAuthAuth` checks token expiry with a 5-minute safety margin, serializes concurrent refreshes behind an `asyncio.Lock`, and persists rotated access and refresh tokens back to `store` when provided. When given an existing `aiohttp.ClientSession`, token refresh reuses only its connector in an isolated session so your CalDAV headers and cookies are never sent to the token endpoint.

`AuthStore` writes profiles atomically to `$XDG_CONFIG_HOME/icaldav/auth.json` when `XDG_CONFIG_HOME` is an absolute path (defaulting to `~/.config/icaldav/auth.json`), with `0o600` file permissions on POSIX platforms. To inspect what a server advertises before choosing a provider, call `await probe_auth(url)` or run `icaldav auth probe <URL>`.

To complete an interactive OAuth 2.0 PKCE browser login and populate `AuthStore`:

```bash
icaldav auth oauth https://apidata.googleusercontent.com/caldav/v2/ \
  --client-id "$CLIENT_ID" \
  --client-secret "$CLIENT_SECRET"
```

Pass `--scope` (repeatable) to override discovered scopes, and `--port` (default `8088`) to change the local callback port. Google endpoints default to `https://www.googleapis.com/auth/calendar` when no scopes are passed or discovered.

## Autodiscovery

`CalDavClient` implements RFC 6764, RFC 5397, and RFC 4791 HTTP discovery:

1. Queries `/.well-known/caldav` (falling back to `/` on `404` or `405` when given a bare origin URL) for `DAV:current-user-principal`.
2. Reads `CALDAV:calendar-home-set` from the principal URL.
3. Lists calendar collections at `Depth: 1` and returns deduplicated `CalendarInfo(url, displayname, description)` entries.

```python
import asyncio

from icaldav.client import CalDavClient
from icaldav.webdav.client.auth import BasicAuth


async def main() -> None:
    async with CalDavClient(auth=BasicAuth("alice", "secret")) as client:
        calendars = await client.discover_calendars("https://caldav.example.com/")
        for cal in calendars:
            print(cal.url, cal.displayname, cal.description)


asyncio.run(main())
```

Discovery preserves `PROPFIND` across `301`, `302`, `303`, `307`, and `308` redirects (up to 10 hops), refuses HTTPS-to-HTTP downgrades, and stops sending `Authorization` headers if a redirect moves to a different origin. You can also call the individual steps directly: `client.discover_principal(url)`, `client.discover_calendar_homes(principal_url)`, and `client.list_calendars(calendar_home_url)`.

If you have only a domain name and need RFC 6764 DNS SRV/TXT lookups (`_caldavs._tcp` / `_caldav._tcp`), install `icaldav[dns]` and use `icaldav.client.srv`.

## Local-First Sync with `CalDavCalendar` & `CalDavSyncManager`

`CalDavCalendar(client, collection_url, store=cache)` is the primary entry point for a synced calendar: its `sync()` and `get_calendar()` methods delegate to an internal `CalDavSyncManager` (which you can also instantiate directly if you only want pull-only sync):

- Use `SQLiteSyncCache("calendar_cache.db")` for persistent caching across restarts.
- Use `MemorySyncCache()` (SQLite `:memory:`) for tests and short-lived processes.

On each `sync()` call, `CalDavSyncManager` tries RFC 6578 `sync-collection` first (with `auto_paginate=True`). If the server rejects or does not support RFC 6578, it falls back automatically to `PROPFIND` (`Depth: 1`) ETag diffing plus batched `calendar-multiget` fetches. Auth errors, response-size errors, non-sync precondition errors, and `5xx` HTTP errors propagate instead of falling back; see [Server Compatibility](compatibility.md) for the exact matrix. Pass `force_full_sync=True` to bypass any stored token and force the ETag diff path.

```python
import asyncio

from icaldav.client import CalDavCalendar, CalDavClient
from icaldav.store import SQLiteSyncCache
from icaldav.webdav.client.auth import BasicAuth


async def main() -> None:
    async with (
        SQLiteSyncCache("calendar_cache.db") as cache,
        CalDavClient(auth=BasicAuth("alice", "secret")) as client,
    ):
        cal = CalDavCalendar(
            client,
            "https://caldav.example.com/calendars/alice/work/",
            store=cache,
        )
        result = await cal.sync()
        print(
            f"path={result.path_used} "
            f"+{result.added} ~{result.updated} -{result.deleted} "
            f"={result.unmodified}"
        )
        for item_err in result.errors:
            print(f"skipped {item_err.href} ({item_err.etag}): {item_err.reason}")


asyncio.run(main())
```

### Handling `SyncResult` and `result.errors`

`SyncResult` reports `path_used` (`SyncPath.RFC_6578` or `SyncPath.ETAG_DIFF`), `added`, `updated`, `deleted`, `unmodified`, `sync_token` (`None` after ETag diffing), and `errors: tuple[SyncItemError, ...]` (`SyncPath` and `SyncItemError` are exported from `icaldav.client`).

Each `SyncItemError` has `href`, `etag`, and `reason`. Malformed or non-`VCALENDAR` payloads are logged and recorded in `result.errors` without aborting valid items or preventing RFC 6578 sync-token advancement. On the same `CalDavSyncManager` instance, failed items with non-empty ETags are skipped on later syncs until their remote ETag changes, reverts to the cached valid copy, or disappears from the server. Creating a new `CalDavSyncManager` instance (for example after a process restart) re-evaluates them.

If a cache write or delete raises during `sync()`, the manager clears the stored sync token best-effort before re-raising so the next sync recovers cleanly.

### Querying Locally with `ical`

`cal.get_calendar()` merges all valid cached resources into a single `ical.calendar.Calendar` (skipping any malformed cached entries). Call it while `cache` is still open:

```python
calendar = await cal.get_calendar()
for event in calendar.timeline.today():
    print(f"{event.start}: {event.summary}")

for event in calendar.events:
    print(event.uid, event.summary)
```

Local `timeline` iteration expands recurrences (`RRULE`/`EXDATE`) in Python using `ical`. Note that parsed `VEVENT`s missing `DTSTART` remain on `calendar.events` (matching `ical` behavior) and can raise `AttributeError` when iterating `calendar.timeline`.

## Writing Resources

Use `CalDavCalendar` for typed write-through mutations backed by `ical` `Event`, `Todo`, and `Journal` models. When initialized with `store=cache`, `add_*`, `edit_*`, and `delete_*` read baselines from `cache`, enforce strong ETags, translate bare HTTP 412 responses into `CalDavPreconditionError`, and persist updates write-through to `cache`:

```python
from datetime import UTC, datetime
from ical.event import Event

created = await cal.add_event(
    Event(
        summary="Daily Standup",
        start=datetime(2026, 7, 2, 9, 0, tzinfo=UTC),
        end=datetime(2026, 7, 2, 9, 30, tzinfo=UTC),
    )
)
updated = await cal.edit_event(created.item.uid, Event(summary="Team Standup"))
await cal.delete_event(updated.item.uid)
```

### Handling Concurrent Edit Conflicts (`CalDavPreconditionError`)

When another client modifies an event between your last sync and your edit, the server rejects the conditional `If-Match` write with HTTP `412`. `CalDavCalendar` raises `CalDavPreconditionError` without mutating the local cache; sync to pull the latest remote version before retrying or surfacing the conflict:

```python
from ical.event import Event
from icaldav.client.exceptions import CalDavPreconditionError

try:
    await cal.edit_event(uid, Event(summary="Updated Summary"))
except CalDavPreconditionError:
    await cal.sync()
    latest = await cal.get_event(uid)
    # Inspect `latest` and either retry or report the conflict to the caller.
```

### Stateless Mode (`store=None`)

For one-off scripts or stateless services that do not need a local SQLite cache, omit `store` when constructing `CalDavCalendar`. `list_*`, `get_*`, `add_*`, `edit_*`, and `delete_*` then issue live CalDAV requests directly:

```python
cal = CalDavCalendar(client, "https://caldav.example.com/calendars/alice/work/")
events = await cal.list_events()
```

For raw iCalendar strings or low-level WebDAV/CalDAV operations, `CalDavClient` also exposes `put_resource`, `delete_resource`, `mkcalendar`, `propfind`, `get_resource`, `copy_resource`, `move_resource`, `proppatch`, `calendar_query`, `calendar_multiget`, `free_busy_query`, `principal_property_search`, `sync_collection`, and `options`.

## Client Timeouts, Retries, and Limits

`CalDavClient` defaults to a 30-second total timeout on sessions it creates, a 32 MiB decompressed XML response limit (`max_xml_response_bytes`), and no automatic retries (`retry_policy=None`). Pass `timeout`, `max_xml_response_bytes`, `ssl`, or `retry_policy` (using `RetryPolicy` from `icaldav.webdav.client`) to the `CalDavClient` constructor to override these defaults. Caller-owned `aiohttp.ClientSession` instances keep their own timeout and are never closed by `CalDavClient.close()`.

## Next Steps

- [Server Compatibility](compatibility.md): RFC 6578 fallback triggers, provider URLs, and auth quirks.
- [Embeddable Server & CLI](server.md): Host a local or embedded CalDAV server with `CalDavRouter`.
- [Guides Index](index.md): Return to the guides overview.
