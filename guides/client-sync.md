# Client & Local-First Sync

Use `icaldav.client` to discover remote calendars, authenticate with Basic, Digest, Bearer, or OAuth 2.0 credentials, sync collections into a local SQLite cache with `SyncedCalDavCalendar`, or issue stateless live requests with `CalDavCalendar` and `CalDavClient`.

For server-specific auth quirks and RFC 6578 fallback triggers, see [Server Compatibility](compatibility.md). For layer boundaries and storage schemas, see [Architecture](../ARCHITECTURE.md).

## Authentication Providers

`CalDavClient` accepts any `AuthProvider` from `icaldav.webdav.client.auth` (`BasicAuth`, `BearerAuth`, and `OAuthAuth` attach an `Authorization` header; `DigestAuth` negotiates RFC 7616 challenge-response on `401`). If you are unsure what a server expects, run `icaldav auth probe <URL>` or call `await probe_auth(url)` (see [Server Compatibility](compatibility.md) for a provider matrix).

| Provider | When to use |
| :--- | :--- |
| `BasicAuth` | Most common for CalDAV—used by iCloud, Fastmail, Nextcloud, Radicale, and Mailbox.org (typically with an app-specific password over HTTPS). Defaults to `require_tls=True` and refuses `http://` URLs with `CalDavAuthError`; pass `require_tls=False` only for local loopback dev/tests. |
| `OAuthAuth` | Required by Google Calendar and Microsoft 365; refreshes expiring tokens automatically when backed by `AuthStore`. |
| `DigestAuth` | Challenge-response auth (RFC 7616 `qop="auth"`) that hashes credentials with a server nonce instead of sending passwords in cleartext; default on fresh Baïkal and SabreDAV installs (still prefer HTTPS). |
| `BearerAuth` | Static bearer tokens or OAuth tokens already managed by your host application. |

```python
from icaldav.webdav.client.auth import (
    AuthStore,
    BasicAuth,
    BearerAuth,
    DigestAuth,
    auth_from_profile,
)

basic = BasicAuth("alice", "app-specific-password")
local_dev = BasicAuth("alice", "secret", require_tls=False)  # loopback HTTP only
digest = DigestAuth("alice", "password")
bearer = BearerAuth("static-access-token")

# For CLI or desktop apps, load any saved profile (Basic, Bearer, or OAuth with auto-refresh).
store = AuthStore()
profile = store.get_profile("https://apidata.googleusercontent.com/caldav/v2/")
provider = auth_from_profile(profile, store=store) if profile is not None else None
```

Use `AuthStore` for CLI or desktop apps; in web apps or integrations where your host already manages OAuth tokens, pass `BearerAuth` or a custom `AuthProvider`. `OAuthAuth` checks token expiry with a 5-minute safety margin, serializes concurrent refreshes behind an `asyncio.Lock`, and persists rotated tokens back to `store` when provided. `AuthStore` writes profiles atomically to `$XDG_CONFIG_HOME/icaldav/auth.json` (defaulting to `~/.config/icaldav/auth.json`) with `0o600` permissions on POSIX platforms.

To complete an interactive OAuth 2.0 PKCE browser login and populate `AuthStore`:

```bash
ICALDAV_CLIENT_SECRET="$CLIENT_SECRET" icaldav auth oauth \
  https://apidata.googleusercontent.com/caldav/v2/ \
  --client-id "$CLIENT_ID"
```

Pass `--scope` (repeatable) to override discovered scopes, and `--port` (default `8088`) to change the local callback port. Google endpoints default to `https://www.googleapis.com/auth/calendar` when no scopes are passed or discovered.

## Autodiscovery

`CalDavClient` implements RFC 6764, RFC 5397, and RFC 4791 HTTP discovery:

1. Queries `/.well-known/caldav` (falling back to `/` on `404` or `405` when given a bare origin URL) for `DAV:current-user-principal`. Passing a non-root base URL (such as `/dav/`, `/remote.php/dav/`, or `/dav.php/`) queries that path directly.
2. Reads `CALDAV:calendar-home-set` from the principal URL.
3. Lists calendar collections at `Depth: 1` and returns deduplicated `CalendarInfo(url, displayname, description)` entries.

```python
import asyncio

from icaldav.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError
from icaldav.webdav.client.auth import BasicAuth


async def main() -> None:
    async with CalDavClient(auth=BasicAuth("alice", "secret")) as client:
        try:
            calendars = await client.discover_calendars("https://caldav.example.com/")
        except CalDavAuthError:
            print("Invalid or expired credentials; re-authenticate.")
            return
        for cal in calendars:
            print(cal.url, cal.displayname, cal.description)


asyncio.run(main())
```

Discovery preserves `PROPFIND` across `301`, `302`, `303`, `307`, and `308` redirects (up to 10 hops), refuses HTTPS-to-HTTP downgrades, and stops sending `Authorization` headers if a redirect moves to a different origin. You can also call the individual steps directly: `client.discover_principal(url)`, `client.discover_calendar_homes(principal_url)`, and `client.list_calendars(calendar_home_url)`.

If you have only a domain name and need RFC 6764 DNS SRV/TXT lookups (`_caldavs._tcp` / `_caldav._tcp`), install `icaldav[dns]` and call `discover_srv_endpoints`:

```python
from icaldav.client.srv import discover_srv_endpoints

# Queries _caldavs._tcp by default (allow_insecure=False skips plaintext _caldav._tcp).
endpoints = await discover_srv_endpoints("example.com")
base_url = endpoints[0].url
```

## Local-First Sync with `SyncedCalDavCalendar` & `CalDavSyncManager`

Real-world CalDAV servers disagree on server-side `calendar-query` filtering and recurrence expansion. `SyncedCalDavCalendar(client, collection_url, cache)` trades modest local SQLite disk space to pull raw `.ics` objects incrementally, serve `get_calendar()`, `list_*()`, and `get_*()` locally without extra network round-trips, and evaluate timelines locally in Python via `ical` (delegating sync to an internal `CalDavSyncManager`, which you can also instantiate directly for pull-only sync):

- Use `SQLiteSyncCache("calendar_cache.db")` for persistent caching across restarts. When sharing one `SQLiteSyncCache` across multiple servers, scope each server with `cache.for_origin(url)` (or `SQLiteSyncCache("calendar_cache.db", origin=url)`) so identical remote paths like `/calendars/personal/` do not collide.
- Use `MemorySyncCache()` (SQLite `:memory:`) for tests and short-lived processes.

On each `sync()` call, `CalDavSyncManager` tries RFC 6578 `sync-collection` first (with `auto_paginate=True`). If the server rejects an expired `DAV:sync-token` (`DAV:valid-sync-token`), the manager automatically clears the stored token, retries once with an empty token, and prunes stale cached entries. If the server does not support RFC 6578, it falls back automatically to `PROPFIND` (`Depth: 1`) ETag diffing plus batched `calendar-multiget` fetches. Auth errors (`CalDavAuthError`), response-size errors, non-sync precondition errors, and `5xx` HTTP errors propagate instead of falling back; see [Server Compatibility](compatibility.md) for the exact matrix. Pass `force_full_sync=True` to bypass any stored token and force the ETag diff path.

```python
import asyncio

from icaldav.client import CalDavClient, SyncedCalDavCalendar
from icaldav.store import SQLiteSyncCache
from icaldav.webdav.client.auth import BasicAuth


async def main() -> None:
    async with (
        SQLiteSyncCache("calendar_cache.db") as cache,
        CalDavClient(auth=BasicAuth("alice", "secret")) as client,
    ):
        cal = SyncedCalDavCalendar(
            client,
            "https://caldav.example.com/calendars/alice/work/",
            cache,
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
from datetime import UTC, datetime

calendar = await cal.get_calendar()
for event in calendar.timeline.today():
    print(f"{event.start}: {event.summary}")

# Query a date window with local RRULE/EXDATE recurrence expansion
start = datetime(2026, 7, 1, tzinfo=UTC)
end = datetime(2026, 7, 8, tzinfo=UTC)
for event in calendar.timeline.overlapping(start, end):
    print(f"{event.start}: {event.summary}")
```

Non-recurring `VEVENT`s missing `DTSTART` remain on `calendar.events` and are omitted from `calendar.timeline`; recurring `VEVENT`s missing `DTSTART` raise `ical.exceptions.CalendarParseError`.

## Writing Resources

Use `SyncedCalDavCalendar` for typed write-through mutations backed by `ical` `Event`, `Todo`, and `Journal` models. `add_*`, `edit_*`, `get_*`, and `list_*` return `CalendarItem(href, etag, item)`.

`add_*`, `edit_*`, and `delete_*` read baselines from `cache` (call `sync()` first so existing items are cached; editing or deleting an uncached UID raises `CalDavError`), enforce strong ETags (issuing a follow-up `GET` when a server omits or returns a weak ETag on `PUT` per RFC 4791 §5.3.4), raise `CalDavPreconditionError` on HTTP `412`, and persist updates write-through to `cache`. `edit_*` takes a minimal patch model rather than a full replacement, and accepts `recurrence_id` / `recurrence_range=Range.THIS_AND_FUTURE` (from `ical.types`) for recurring series:

```python
from datetime import UTC, datetime

from ical.event import Event
from ical.types import Range

created = await cal.add_event(
    Event(
        summary="Daily Standup",
        start=datetime(2026, 7, 2, 9, 0, tzinfo=UTC),
        end=datetime(2026, 7, 2, 9, 30, tzinfo=UTC),
    )
)
updated = await cal.edit_event(created.item.uid, Event(summary="Team Standup"))
# Edit a single occurrence or this-and-future instances of a recurring event:
await cal.edit_event(
    uid,
    Event(summary="Moved Standup"),
    recurrence_id="20260709T090000Z",
    recurrence_range=Range.THIS_AND_FUTURE,
)
await cal.delete_event(updated.item.uid)
```

Invalid payloads or server precondition rejections raise `CalDavInvalidDataError`, `CalDavUidConflictError`, or `CalDavConstraintError` (all subclasses of `CalDavPreconditionError`) without mutating `cache`.

### Handling Concurrent Edit Conflicts (`CalDavPreconditionError`)

When another client modifies an event between your last sync and your edit, the server rejects the conditional `If-Match` write with HTTP `412`. `SyncedCalDavCalendar` raises `CalDavPreconditionError` without mutating the local cache; sync to pull the latest remote version before retrying or surfacing the conflict (`get_event` returns `None` if another client deleted the event):

```python
from ical.event import Event
from icaldav.client.exceptions import CalDavPreconditionError

try:
    await cal.edit_event(uid, Event(summary="Updated Summary"))
except CalDavPreconditionError:
    await cal.sync()
    latest = await cal.get_event(uid)  # Reads synced cache; None if deleted remotely.
    # Inspect `latest` and either retry or report the conflict to the caller.
```

### Stateless Mode (`CalDavCalendar`) and Low-Level `CalDavClient`

For one-off scripts or stateless services that do not need a local cache, use `CalDavCalendar(client, collection_url)` instead of `SyncedCalDavCalendar`. Every `list_*`, `get_*`, `add_*`, `edit_*`, and `delete_*` call operates directly against the remote server (still translating HTTP `412` conflicts into `CalDavPreconditionError`):

```python
from datetime import UTC, datetime

cal = CalDavCalendar(client, "https://caldav.example.com/calendars/alice/work/")
events = await cal.list_events()

# Low-level CalDavClient operations (raw .ics, collection creation, free/busy):
await client.mkcalendar("https://caldav.example.com/calendars/alice/trips/", displayname="Trips")
etag = await client.put_resource(
    "https://caldav.example.com/calendars/alice/trips/flight.ics",
    raw_ics_text,
    if_none_match="*",
)
ics_text, current_etag = await client.get_resource(
    "https://caldav.example.com/calendars/alice/trips/flight.ics"
)
vfreebusy_ics = await client.free_busy_query(
    "https://caldav.example.com/calendars/alice/work/",
    datetime(2026, 7, 2, 0, 0, tzinfo=UTC),
    datetime(2026, 7, 3, 0, 0, tzinfo=UTC),
)
```

See the `icaldav.client` API reference for additional low-level methods (`delete_resource`, `propfind`, `proppatch`, `copy_resource`, `move_resource`, `calendar_query`, `calendar_multiget`, `principal_property_search`, `sync_collection`, and `options`).

## Reusing a Session, Timeouts, Retries, and Limits

`CalDavClient` defaults to a 30-second total timeout on sessions it creates, a 32 MiB decompressed response limit (`max_xml_response_bytes`, which also bounds `get_resource` and `free_busy_query` text responses with `CalDavResponseTooLargeError`), and no automatic retries (`retry_policy=None`). Passing `RetryPolicy()` enables exponential backoff with `max_retries=3` by default (pass `max_retries=0` to disable).

Long-running services (such as Home Assistant or FastAPI workers) can share an existing `aiohttp.ClientSession`; caller-owned sessions keep their own timeout and are never closed by `CalDavClient.close()`. When `auth` is set, each client keeps its own cookies instead of using those of the session, so clients for different accounts can share one session. Keep one client per account rather than creating one per request, because servers such as Nextcloud answer faster once they recognize the login cookie:

```python
from icaldav.client import CalDavClient, RetryPolicy
from icaldav.webdav.client.auth import BasicAuth

client = CalDavClient(
    auth=BasicAuth("alice", "secret"),
    session=shared_aiohttp_session,
    retry_policy=RetryPolicy(max_retries=3),
)
```

## Next Steps

- [Server Compatibility](compatibility.md): RFC 6578 fallback triggers, provider URLs, and auth quirks.
- [Embeddable Server & CLI](server.md): Host a local or embedded CalDAV server with `CalDavRouter`.
- [Guides Index](index.md): Return to the guides overview.
