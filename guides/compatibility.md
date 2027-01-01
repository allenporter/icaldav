# Server Compatibility

This guide covers how `icaldav` negotiates authentication and chooses between RFC 6578 incremental sync and ETag diff fallback, along with real-world CalDAV provider behavior and quirks.

For client setup examples, see [Client & Local-First Sync](client-sync.md). To run automated interop suites against Radicale or Baïkal, see [`tests/integration/README.md`](../tests/integration/README.md).

## RFC 6578 `sync-collection` vs. ETag Diff Fallback

`CalDavSyncManager.sync()` supports two sync paths and picks automatically on each run unless you pass `force_full_sync=True`:

1. RFC 6578 delta sync (`SyncPath.RFC_6578`): Sends a `sync-collection` `REPORT` with the stored `DAV:sync-token` (or an empty token on first sync) and `auto_paginate=True`. If the server rejects a stale token with `DAV:valid-sync-token`, the manager clears the stored token and retries once with an empty token, pruning cached entries absent from the full listing.
2. ETag diff fallback (`SyncPath.ETAG_DIFF`): Sends `PROPFIND` (`Depth: 1`) requesting `DAV:getetag` and `DAV:resourcetype`, diffs remote ETags against `SyncCache`, fetches new or changed items via `calendar-multiget`, removes missing local entries, and clears any stored sync token.

| Condition on `sync-collection` | Behavior in `CalDavSyncManager` |
| :--- | :--- |
| `CalDavPreconditionError` with `DAV:valid-sync-token` | When a non-empty `stored_token` was sent, clears it and retries once with `""` (falls back to ETag diff if retry fails). On an initial empty-token sync, falls straight back to ETag diff. |
| `CalDavPreconditionError` with `DAV:supported-report` | Falls back immediately to ETag diff |
| Other `CalDavPreconditionError` (including `CalDavNeedPrivilegesError`, `CalDavLockError`, `CalDavUidConflictError`, `CalDavInvalidDataError`, `CalDavConstraintError`) | Propagates to caller (never falls back) |
| HTTP `400`, `404`, `405`, `409`, `412`, or `501` without a non-sync `<DAV:error>` precondition body | Falls back immediately to ETag diff |
| Other non-precondition `CalDavError` | Falls back immediately to ETag diff |
| `CalDavAuthError` or `CalDavResponseTooLargeError` | Propagates to caller (never falls back) |
| Other HTTP errors (for example `500` or `503`) | Propagates to caller (never falls back) |
| `force_full_sync=True` | Skips RFC 6578 and runs ETag diff directly |

Using `ETAG_DIFF` works on servers without RFC 6578 support, at the cost of listing every ETag in the collection on each sync (plus one or more batched `calendar-multiget` calls when resources changed). On `CalDavRouter` and servers that implement RFC 6578 cleanly, `RFC_6578` transfers only changed items and tombstones.

## Auth Probing (`probe_auth` and `icaldav auth probe`)

`probe_auth(url)` sends an unauthenticated `PROPFIND` (`Depth: 0`) asking for `DAV:resourcetype` and returns `list[AuthMethod]`:

1. HTTP `2xx` returns `[AuthMethod(scheme=AuthScheme.NONE)]`.
2. HTTP `401` parses all `WWW-Authenticate` headers with `parse_www_authenticate()` (RFC 9110 §11.6.1). `Basic` and `Digest` map to `AuthScheme.BASIC` and `AuthScheme.DIGEST`; unrecognized schemes (such as iCloud's `X-MobileMe-AuthToken`) map to `AuthScheme.UNKNOWN`.
3. For a `Bearer` challenge (or a missing/unparsable header on a host in `KNOWN_OAUTH_ISSUERS`), `probe_auth` runs OpenID Connect discovery against the mapped issuer (or `{scheme}://{host}` for unknown hosts) unless the host maps to `""` to opt out of OIDC discovery.
4. Successful OIDC discovery returns `AuthScheme.OAUTH` with `oauth_config`; failed or skipped discovery returns `AuthScheme.BEARER`.
5. On a bare `401` with a missing or empty `WWW-Authenticate` header (including whitespace- or comma-only values), `missing_challenge=True` is set on the returned `AuthMethod`: hosts in `KNOWN_OAUTH_ISSUERS` fall back to `Bearer`/`OAuth`, hosts in `KNOWN_BASIC_HOSTS` fall back to `AuthScheme.BASIC`, and unknown hosts return `[AuthMethod(scheme=AuthScheme.UNKNOWN, missing_challenge=True)]` rather than guessing credentials.
6. Non-`2xx`/non-`401` responses, unrecognized schemes on any host, and malformed headers on `KNOWN_BASIC_HOSTS` or unknown hosts return `AuthScheme.UNKNOWN` with `missing_challenge=False`. (`KNOWN_OAUTH_ISSUERS` still falls back on unparsable headers, with `missing_challenge=False`.)

Run it from the command line against any endpoint URL:

```bash
icaldav auth probe https://caldav.fastmail.com/dav/
```

Example output:

```text
Probing https://caldav.fastmail.com/dav/ ...
Discovered 2 authentication method(s):
  - basic (realm: caldav.fastmail.com)
  - bearer (realm: N/A)
```

## Real-World Provider Matrix

Entries below combine live recon notes, `KNOWN_OAUTH_ISSUERS` in `icaldav/webdav/client/auth/negotiator.py`, and CI interop configuration in `.github/workflows/live-interop.yaml`.

| Provider | CalDAV Endpoint | Auth Schemes | `401` / Challenge Details | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Google Calendar | `https://apidata.googleusercontent.com/caldav/v2/` | `oauth` | Omits `WWW-Authenticate` header on `401` | Mapped to `https://accounts.google.com` in `KNOWN_OAUTH_ISSUERS`; discovers OAuth URIs via OIDC |
| Apple iCloud | `https://caldav.icloud.com/` | `basic` | `Basic realm="MMCalDav"`, `X-MobileMe-AuthToken realm="MMCalDav"` | Use app-specific passwords; `caldav.icloud.com` and `p01`–`p03-caldav.icloud.com` skip OIDC discovery |
| Fastmail | `https://caldav.fastmail.com/dav/` | `basic`, `bearer` | `Basic realm="caldav.fastmail.com", Bearer` | Root `/` returns `404` (use `/dav/`); skips OIDC discovery |
| Mailbox.org | `https://dav.mailbox.org/caldav/` | `basic` | `Basic realm="OX WebDAV", encoding="UTF-8"` | Powered by Open-Xchange (OX WebDAV) |
| Microsoft 365 | `https://outlook.office365.com/` | `oauth` | `Bearer authorization_uri="https://login.windows.net/..."` | Mapped to `https://login.microsoftonline.com/common/v2.0` in `KNOWN_OAUTH_ISSUERS` |
| Yahoo Calendar | `https://caldav.calendar.yahoo.com/` | `basic` | Omits `WWW-Authenticate` header on `401` | Listed in `KNOWN_BASIC_HOSTS`; `probe_auth` falls back to `basic` with `missing_challenge=True` |
| Nextcloud | `https://<domain>/remote.php/dav/` | `basic`, `bearer` | `Basic realm="Nextcloud"`, `Bearer` | Supports RFC 6578 `sync-collection` (except for calendars generated by apps such as Deck) and app passwords |
| Baïkal | `http://<host>:<port>/dav.php/` | `basic`, `digest` (Digest by default in fresh installs) | `Digest` or `Basic` challenge depending on `dav_auth_type` | Full calendar home URL is `/dav.php/calendars/<user>/` (CI configures Basic auth and passes `--home-path /calendars/<user>/` relative to `--url http://127.0.0.1:8080/dav.php`); tested against `ckulka/baikal:0.10.1-nginx` |
| Radicale | `http://<host>:<port>/` | `basic`, `none` | `Basic realm="Radicale"` | Default `auth-type none` accepts any credentials; tested in CI via `uvx radicale` |

## Known Server Quirks

Google CalDAV returns `HTTP 401` with an XML body (`application/vnd.google.gdata.error+xml`) and no `WWW-Authenticate` header. `probe_auth` falls back to a synthetic `Bearer` challenge for hosts in `KNOWN_OAUTH_ISSUERS` so OIDC discovery still finds Google's OAuth endpoints, and sets `missing_challenge=True`.

Yahoo Calendar similarly returns a bare `HTTP 401` without `WWW-Authenticate` even though HTTP Basic authentication works when credentials are supplied. `probe_auth` falls back to `AuthScheme.BASIC` with `missing_challenge=True` for hosts in `KNOWN_BASIC_HOSTS`, while leaving unknown bare-`401` hosts as `AuthScheme.UNKNOWN` with `missing_challenge=True` so callers never guess credentials against arbitrary servers.

Fastmail combines multiple challenge schemes in one `WWW-Authenticate` header (`Basic realm="caldav.fastmail.com", Bearer`). `parse_www_authenticate()` handles both combined and repeated headers while respecting quoted strings, escapes, and case-insensitive scheme names.

Fastmail, Nextcloud, and Baïkal do not serve CalDAV directly at `/`: pass `/dav/`, `/remote.php/dav/`, or `/dav.php/` respectively when calling `icaldav auth probe` (or rely on RFC 6764 `/.well-known/caldav` discovery in `CalDavClient.discover_calendars`).

Baïkal's interactive setup defaults to HTTP Digest authentication (`qop="auth"`). Use `DigestAuth(username, password)` from `icaldav.webdav.client.auth` against default Baïkal installs, or configure `dav_auth_type: 'Basic'` in `config/baikal.yaml` if you prefer HTTP Basic Auth (see `.github/workflows/live-interop.yaml` for a headless SQLite + Basic Auth setup).

## Live Interop Verification

GitHub Actions runs `tests/integration/test_caldav_interop.py` continuously against both Radicale and Baïkal (`ckulka/baikal:0.10.1-nginx`) via `./script/check-live-server`. That suite exercises `PROPFIND`, `PUT`, `GET`, `DELETE`, `calendar-query`, `calendar-multiget`, and `CalDavSyncManager` on both the default sync path (checking outcomes without pinning `SyncPath.RFC_6578` vs. `SyncPath.ETAG_DIFF`) and `force_full_sync=True` (asserting `SyncPath.ETAG_DIFF`). See [`tests/integration/README.md`](../tests/integration/README.md) for local commands.

## Next Steps

- [Client & Local-First Sync](client-sync.md): Configure authentication, autodiscovery, and `CalDavSyncManager`.
- [Embeddable Server & CLI](server.md): Run `CalDavRouter` with SQLite storage and Basic Auth.
- [Architecture](../ARCHITECTURE.md): Review the layer DAG, `icaldav.webdav` composition, and RFC compliance commands.
- [Guides Index](index.md): Return to the guides overview.
