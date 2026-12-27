# Client & Local-First Sync

Use `icaldav.client` to discover remote calendars, authenticate with Basic, Bearer, or OAuth 2.0 credentials, pull raw `.ics` collections into a local SQLite cache with `CalDavSyncManager`, and write changes back with `CalDavClient`.

For server-specific auth quirks and RFC 6578 fallback triggers, see [Server Compatibility](compatibility.md). For layer boundaries and storage schemas, see [Architecture](../ARCHITECTURE.md).

## Authentication Providers

`CalDavClient` accepts any `AuthProvider` from `icaldav.webdav.client.auth` and attaches its `Authorization` header to every request.

```python
from icaldav.webdav.client.auth import (
    AuthStore,
    BasicAuth,
    BearerAuth,
    OAuthAuth,
    auth_from_profile,
    probe_auth,
)

basic = BasicAuth("alice", "app-specific-password")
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

## Local-First Sync with `CalDavSyncManager`

`CalDavSyncManager` is a pull-only sync engine linking a `CalDavClient`, a remote `collection_url`, and a client `SyncCache`:

- Use `SQLiteSyncCache("calendar_cache.db")` for persistent caching across restarts.
- Use `MemorySyncCache()` (SQLite `:memory:`) for tests and short-lived processes.

On each `sync()` call, `CalDavSyncManager` tries RFC 6578 `sync-collection` first (with `auto_paginate=True`). If the server rejects or does not support RFC 6578, it falls back automatically to `PROPFIND` (`Depth: 1`) ETag diffing plus batched `calendar-multiget` fetches. Auth errors, response-size errors, non-sync precondition errors, and `5xx` HTTP errors propagate instead of falling back; see [Server Compatibility](compatibility.md) for the exact matrix. Pass `force_full_sync=True` to bypass any stored token and force the ETag diff path.

```python
import asyncio

from icaldav.client import CalDavClient, CalDavSyncManager
from icaldav.store import SQLiteSyncCache
from icaldav.webdav.client.auth import BasicAuth


async def main() -> None:
    cache = SQLiteSyncCache("calendar_cache.db")
    try:
        async with CalDavClient(auth=BasicAuth("alice", "secret")) as client:
            sync_mgr = CalDavSyncManager(
                client=client,
                collection_url="https://caldav.example.com/calendars/alice/work/",
                store=cache,
            )
            result = await sync_mgr.sync()
            print(
                f"path={result.path_used.value} "
                f"+{result.added} ~{result.updated} -{result.deleted} "
                f"={result.unmodified}"
            )
            for item_err in result.errors:
                print(f"skipped {item_err.href} ({item_err.etag}): {item_err.reason}")
    finally:
        await cache.close()


asyncio.run(main())
```

### Handling `SyncResult` and `result.errors`

`SyncResult` reports `path_used` (`SyncPath.RFC_6578` or `SyncPath.ETAG_DIFF`), `added`, `updated`, `deleted`, `unmodified`, `sync_token` (`None` after ETag diffing), and `errors: tuple[SyncItemError, ...]` (import `SyncPath` and `SyncItemError` from `icaldav.client.sync`).

Each `SyncItemError` has `href`, `etag`, and `reason`. Malformed or non-`VCALENDAR` payloads are logged and recorded in `result.errors` without aborting valid items or preventing RFC 6578 sync-token advancement. On the same `CalDavSyncManager` instance, failed items with non-empty ETags are skipped on later syncs until their remote ETag changes, reverts to the cached valid copy, or disappears from the server. Creating a new `CalDavSyncManager` instance (for example after a process restart) re-evaluates them.

If a cache write or delete raises during `sync()`, the manager clears the stored sync token best-effort before re-raising so the next sync recovers cleanly.

### Querying Locally with `ical`

`get_calendar()` merges all valid cached resources into a single `ical.calendar.Calendar` (skipping any malformed cached entries). Call it while `cache` is still open (before `await cache.close()`):

```python
calendar = await sync_mgr.get_calendar()
for event in calendar.timeline.today():
    print(f"{event.start}: {event.summary}")

for event in calendar.events:
    print(event.uid, event.summary)
```

Local `timeline` iteration expands recurrences (`RRULE`/`EXDATE`) in Python using `ical`. Note that parsed `VEVENT`s missing `DTSTART` remain on `calendar.events` (matching `ical` behavior) and can raise `AttributeError` when iterating `calendar.timeline`.

## Writing Resources

`CalDavSyncManager` does not push local edits to the server. Write-through sync with conflict handling is tracked in [#375](https://github.com/allenporter/icaldav/issues/375). Today, send writes directly through an open `CalDavClient` (continuing inside the `async with CalDavClient(...) as client:` block above):

```python
event_ics = "\r\n".join(
    [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Example//App//EN",
        "BEGIN:VEVENT",
        "UID:standup-1@example.com",
        "DTSTAMP:20260701T000000Z",
        "DTSTART:20260702T090000Z",
        "DTEND:20260702T093000Z",
        "SUMMARY:Daily Standup",
        "END:VEVENT",
        "END:VCALENDAR",
        "",
    ]
)

event_url = "https://caldav.example.com/calendars/alice/work/standup-1.ics"

# Create only if absent (sends If-None-Match: *).
etag = await client.put_resource(event_url, event_ics, if_none_match="*")

# Update conditionally (sends If-Match with the previous ETag).
updated_etag = await client.put_resource(
    event_url,
    event_ics.replace("Daily Standup", "Team Standup"),
    etag=etag,
)

# Delete conditionally (omit etag to delete unconditionally).
await client.delete_resource(event_url, etag=updated_etag)
```

Call `await sync_mgr.sync()` afterward to update your local `SyncCache` with the remote changes.

For collection management and low-level WebDAV/CalDAV calls, `CalDavClient` also exposes `mkcalendar`, `propfind`, `get_resource`, `copy_resource`, `move_resource`, `proppatch`, `calendar_query`, `calendar_multiget`, `free_busy_query`, `principal_property_search`, `sync_collection`, and `options`.

## Client Timeouts, Retries, and Limits

`CalDavClient` defaults to a 30-second total timeout on sessions it creates, a 32 MiB decompressed XML response limit (`max_xml_response_bytes`), and no automatic retries (`retry_policy=None`). Pass `timeout`, `max_xml_response_bytes`, `ssl`, or `retry_policy` (using `RetryPolicy` from `icaldav.webdav.client`) to the `CalDavClient` constructor to override these defaults. Caller-owned `aiohttp.ClientSession` instances keep their own timeout and are never closed by `CalDavClient.close()`.

## Next Steps

- [Server Compatibility](compatibility.md): RFC 6578 fallback triggers, provider URLs, and auth quirks.
- [Embeddable Server & CLI](server.md): Host a local or embedded CalDAV server with `CalDavRouter`.
- [Guides Index](index.md): Return to the guides overview.
