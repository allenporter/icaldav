# Guides

Documentation for integrating `icaldav` in Python applications and understanding its CalDAV and WebDAV architecture.

## Using `icaldav`

- [Client & Local-First Sync](client-sync.md): Discover calendars, configure authentication, run `CalDavSyncManager`, handle `result.errors`, query locally with `ical`, and write resources with `CalDavClient`.
- [Embeddable Server & CLI](server.md): Embed `create_app` or `CalDavRouter` in `aiohttp`, configure `HttpAuthConfig` and `SQLitePrincipalStore`, understand fail-closed RFC 3744 ACLs and store shutdown, and run `icaldav serve`.
- [Embeddable WebDAV Server](webdav-server.md): Mount standalone `WebDavRouter` in `aiohttp` without CalDAV, use `SQLiteStore`/`MemoryStore`/`DirectoryStore`, compose `WebDavStorage` sidecars, and customize `WebDavPolicy`.
- [Server Compatibility](compatibility.md): Understand RFC 6578 `sync-collection` vs. ETag diff fallback, auth probing, real-world provider quirks, and live interop tests.

## Architecture & Contributors

- [Architecture](../ARCHITECTURE.md): Acyclic layer DAG, `icaldav.webdav` composition, `CalendarStore` vs. `SyncCache`, and compliance verification commands.
- [Contributor Rules](../AGENTS.md): Engineering hygiene, RFC grounding, layer boundaries, and test conventions.
- [Spec Verification](../tests/spec/README.md): Clean-room RFC invariants, predicates, reference oracles, and ratchets.
- [Live Interop Tests](../tests/integration/README.md): Running client interop and compliance checks against Radicale and Baïkal.
