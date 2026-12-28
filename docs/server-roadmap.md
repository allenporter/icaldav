# Server Roadmap & Spec Compliance Status

Feature status and specification compliance tracking for `CalDavRouter` (and its underlying `WebDavRouter`). See [AGENT_HANDOFF.md](AGENT_HANDOFF.md) for session quickstart, [../ARCHITECTURE.md](../ARCHITECTURE.md) for the layer map, [architecture-roadmap.md](architecture-roadmap.md) for the IR engine refactor, and [rfcs/RUBRIC.md](rfcs/RUBRIC.md) for the `production_grade` maturity rubric.

Run `./script/check-rfc-coverage --details` for live counts of `production_grade`, `prototype`, and `not_implemented` (`Pending`) requirements. Planned, blocked, and out-of-scope specifications are tracked in [rfcs/status/index.yaml](rfcs/status/index.yaml).

## Specification Compliance Matrix

| Specification | Source of Truth | Current State |
|---|---|---|
| CalDAV Core (RFC 4791) | [rfcs/status/rfc4791.yaml](rfcs/status/rfc4791.yaml) | Implemented except optional collection constraint properties (§5.2.6–§5.2.9). Core properties (`calendar-description`, `calendar-timezone`, `supported-calendar-component-set`, `supported-calendar-data`, `max-resource-size`), `free-busy-query`, `<CALDAV:timezone>`, text collations, component/property partial retrieval, recurrence expansion/set limiters (§9.6.5–§9.6.7), and `time-range` overlap evaluation are `production_grade`. `MKCALENDAR`, `calendar-query`, `calendar-multiget`, `PUT`/`COPY`/`MOVE` preconditions (§5.3.2.1), RFC 3744 adherence (§6.1), and the `calendar-access` advertisement remain `prototype`. |
| WebDAV Core (RFC 4918) | [rfcs/status/rfc4918.yaml](rfcs/status/rfc4918.yaml) | `PROPFIND`, `PROPPATCH`, `MKCOL`, `GET`/`HEAD`, `DELETE`, `PUT`, resource and collection `COPY`/`MOVE`, `LOCK`/`UNLOCK`, `If` headers, and lock discovery properties are implemented; only `POST` (§9.5) is `not_implemented`. `207` propstat grouping (§9.1, §9.1.2), `DAV:propname` and `DAV:allprop` + `DAV:include` (§9.1, §14.8, §14.21), `MKCOL` (§9.3), `GET`/`HEAD` (§9.4), and core live properties (`DAV:displayname` §15.2, `DAV:getetag` §15.6, `DAV:resourcetype` §15.9) are `production_grade`; remaining items stay `prototype` pending RFC edge cases and compliance-suite parity. |
| WebDAV Sync (RFC 6578) | [rfcs/status/rfc6578.yaml](rfcs/status/rfc6578.yaml) | All tracked requirements are `production_grade`, including `DAV:sync-token` (§4), `sync-collection` REPORT with 404 tombstones, 507 truncation/pagination (§3.6) with `<DAV:limit><DAV:nresults>` (§3.7), client tombstone/fallback handling, and `DAV:sync-token` in `If` headers (§5). |
| WebDAV ACL (RFC 3744) | [rfcs/status/rfc3744.yaml](rfcs/status/rfc3744.yaml) | All tracked requirements are implemented (no `not_implemented` items). Principal URL and group properties (§4.1–§4.4), owner/group/privilege/ACL discovery properties (§5.1–§5.4, §5.6–§5.8), and all five REPORTs (§9.1–§9.5) are `production_grade`. Default principal `displayname` (§2), privilege hierarchy and `OPTIONS` `DAV:read` (§3), null-resource ACL exclusion (§5), per-resource ACEs (§5.5), ACL evaluation (§6), `COPY`/`MOVE` ACL handling (§7.3–§7.4), the `ACL` method (§8.1), and the `access-control` advertisement (§7.2) remain `prototype`. |
| Current Principal (RFC 5397) | [rfcs/status/rfc5397.yaml](rfcs/status/rfc5397.yaml) | All tracked requirements are `production_grade` (`DAV:current-user-principal` and `<DAV:unauthenticated/>` handling). |
| Autodiscovery (RFC 6764) | [rfcs/status/rfc6764.yaml](rfcs/status/rfc6764.yaml) | All tracked requirements are `production_grade` (`/.well-known/caldav` 301 redirect, client redirect handling, bootstrap properties, and forced 401 on `PROPFIND` requesting `DAV:current-user-principal`). Optional DNS SRV/TXT client lookup lives in `icaldav.client.srv`. |
| Time Zones by Reference (RFC 7809) | [rfcs/status/rfc7809.yaml](rfcs/status/rfc7809.yaml) | `CALDAV:calendar-timezone-id` (§3.1.5, §5.2) and `CALDAV:timezone-id` in `calendar-query` (§3.1.6, §6.1–§6.2) are `production_grade` (4/13 requirements); `CalDAV-Timezones` header, omitted `VTIMEZONE`s, `CALDAV:timezone-service-set`, `OPTIONS` `calendar-no-timezone`, and client support remain `not_implemented`. |
| Planned, blocked, and out-of-scope specs | [rfcs/status/index.yaml](rfcs/status/index.yaml) | Tracks planned CalDAV/WebDAV extensions (RFCs 8144, 5689, 5995, 7616, 4331), JMAP/JSON roadmap specs, and out-of-scope extensions (such as RFC 6638 scheduling and RFC 7808 TZDIST). |

## Implemented Capabilities

### Discovery, Auth, and Principals
- `OPTIONS` always advertises `DAV: 1`, adds `2` when the store implements `LockStore` and `access-control` when it implements `AclStore`, and `CalDavRouter` adds `calendar-access` via `WebDavExtensions.dav_capabilities`.
- `/.well-known/caldav` returns HTTP 301 to `<base_path>/` (`/` by default; RFC 6764 §5), and `CalDavClient` follows redirects across discovery requests while stripping `Authorization` cross-origin.
- Optional HTTP Basic and Bearer authentication middleware lives in `icaldav.server.auth` / `icaldav.webdav.server.auth` (`HttpAuthConfig`), enforcing 401 on unauthenticated `PROPFIND` requests for `DAV:current-user-principal` (RFC 6764 §7).
- `PrincipalStore` (`InMemoryPrincipalStore` and `SQLitePrincipalStore`) backs `/principals/` routes, `DAV:current-user-principal` (RFC 5397 §3), `DAV:principal-URL` (RFC 3744 §4.2), `CALDAV:calendar-home-set` (RFC 4791 §6.2.1), `CALDAV:calendar-user-address-set`, `DAV:alternate-URI-set` (§4.1), `DAV:group-member-set` (§4.3), and cycle-safe recursive `DAV:group-membership` (§4.4).
- Optional DNS SRV/TXT client discovery is implemented in `icaldav.client.srv` (server DNS provisioning is deployment-level).

### Calendar and WebDAV Methods
- `MKCOL` (RFC 4918 §9.3) and `MKCALENDAR` (RFC 4791 §5.3.1) create ordinary and calendar collections with trailing-slash route normalization and optional `base_path` mount prefixes.
- `GET`/`HEAD` return raw `.ics` bytes with `ETag`, `Last-Modified`, and `Cache-Control` headers (`If-Match`/`If-None-Match` and `304 Not Modified`); `PUT` validates iCalendar payloads, emits strong SHA-256 `ETag`s, and checks `If-Match`/`If-None-Match`; `DELETE` removes resources and collections with precondition checks (RFC 4791 §5.3.2–§5.3.4, RFC 4918 §9.4, §9.6, §9.7).
- `PROPFIND` supports `allprop`, `allprop` + `include`, `propname`, and explicit `prop` with grouped 200/403/404 `propstat` blocks (RFC 4918 §9.1).
- `PROPPATCH` sets and removes dead properties atomically while protecting live properties (RFC 4918 §9.2).
- `COPY` and `MOVE` support both non-collection resources and top-level calendar/ordinary collections with `Destination` and `Overwrite` handling (RFC 4918 §9.8, §9.9, §10.3, §10.6).
- `LOCK` and `UNLOCK` support exclusive/shared locks, timeouts, refresh, unmapped-URL locking in ordinary collections, collection depth locks, and `If` header evaluation (RFC 4918 §6–§7, §9.10, §9.11, §10.4).
- `ACL` modifies non-protected, non-inherited per-resource ACEs atomically (RFC 3744 §5.5, §8.1).

### Live Properties and REPORTs
- Core WebDAV and CalDAV properties include `DAV:displayname` (RFC 4918 §15.2), `DAV:getetag` (§15.6), `DAV:resourcetype` (§15.9), `DAV:creationdate`/`getcontentlength`/`getcontenttype`/`getlastmodified` (§15.1, §15.4, §15.5, §15.7), `DAV:supportedlock` (§15.10), `DAV:lockdiscovery` (§15.8), `<CS:getctag>`, `CALDAV:calendar-description` (RFC 4791 §5.2.1), `CALDAV:calendar-timezone` (§5.2.2), `CALDAV:supported-calendar-component-set` (§5.2.3), `CALDAV:supported-calendar-data` (§5.2.4), `CALDAV:max-resource-size` (default 10 MiB, §5.2.5), and `CALDAV:supported-collation-set` (§7.5.1).
- ACL properties include `DAV:owner` (RFC 3744 §5.1), `DAV:group` (§5.2), `DAV:supported-privilege-set` (§5.3, including `CALDAV:read-free-busy`), `DAV:current-user-privilege-set` (§5.4), `DAV:acl` (§5.5), `DAV:acl-restrictions` (§5.6), `DAV:inherited-acl-set` (§5.7), and `DAV:principal-collection-set` (§5.8).
- Calendar collections advertise all nine supported REPORTs in `DAV:supported-report-set`: `CALDAV:calendar-query` (RFC 4791 §7.8), `CALDAV:calendar-multiget` (§7.9), `CALDAV:free-busy-query` (§7.10), `DAV:sync-collection` (RFC 6578 §3.2, with 507 pagination per §3.6, `<DAV:limit><DAV:nresults>` per §3.7, and `CalDavClient.sync_collection()`), `DAV:expand-property` (RFC 3744 §9.1 / RFC 3253 §3.8), `DAV:acl-principal-prop-set` (§9.2), `DAV:principal-match` (§9.3), `DAV:principal-property-search` (§9.4, with `CalDavClient.principal_property_search()`), and `DAV:principal-search-property-set` (§9.5). Ordinary collections and `/` advertise six, calendar object resources advertise four, and principals advertise three (see `icaldav/server/extensions.py`).

## Known Gaps and Remaining Work

Treat `./script/check-rfc-coverage --details`, the YAML files in [rfcs/status/](rfcs/status/), and open GitHub issues as the live backlog.

| Area | Remaining Work |
|---|---|
| Not implemented | Optional RFC 4791 §5.2.6–§5.2.9 collection constraint properties (`min-date-time`, `max-date-time`, `max-instances`, `max-attendees-per-instance`) and RFC 4918 §9.5 `POST`. |
| RFC 4791 `prototype` | Clark-notation namespace matching in `calendar-query`/`calendar-multiget`, `DAV:allprop`/`DAV:propname` and content-type/version checks in REPORTs, nested non-`VTIMEZONE` component validation, a dedicated `MKCALENDAR` spec invariant, `PUT`/`COPY`/`MOVE` preconditions (§5.3.2.1), RFC 3744 adherence (§6.1), and gating `DAV: calendar-access` once all MUST requirements reach `production_grade`. |
| RFC 3744 `prototype` | Preventing submitted deny ACEs from shadowing protected grants (§5.5.3), `DAV:no-protected-ace-conflict` (§8.1.1), ignoring unknown ACE extension elements (§10), `DAV:read` enforcement on `OPTIONS` (§3.1), non-empty default principal `displayname` (§2), null-resource ACL exclusion (§5), and `COPY`/`MOVE` on root/principals/well-known paths (§7.3–§7.4). |
| RFC 4918 `prototype` | XML/header/error-precedence edge cases (such as `Cache-Control` on `PROPPATCH`/single-resource `COPY`/`MOVE`, unexpected request bodies, `Depth` on leaf resources, and `LOCK Depth: infinity` descendant ACL checks) plus `litmus`/`CalDAVTester` parity before upgrading to `production_grade`. |
| Authentication | Basic and Bearer auth are implemented; HTTP Digest auth (RFC 4918 §20.1) is not implemented, and TLS termination for Basic auth is left to reverse proxies. |
| Compliance baselines | `litmus`, Apple/Cyrus `CalDAVTester`, and `python-caldav/caldav-server-tester` run in CI against recorded baselines. Track remaining failures in [litmus-baseline.md](litmus-baseline.md), [caldavtester-baseline.md](caldavtester-baseline.md), and [caldav-server-tester-baseline.md](caldav-server-tester-baseline.md). |
