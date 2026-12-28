# CalDAVTester Baseline Report

Baseline results for Apple/Cyrus [`CalDAVTester`](https://github.com/cyrusimap/CalDAVTester) run against a local `CalDavRouter` instance using [`script/check-caldavtester`](../script/check-caldavtester).

## Reproducible Setup

- **Upstream repository**: `https://github.com/cyrusimap/CalDAVTester.git`
- **Pinned commit**: `f051e7663a6d378fd2bf0f063bcb0f22485ced2f`
- **Python 3 conversion**: Upstream `CalDAVTester` targets Python 2.7 only (as do `apple/ccs-caldavtester` and `CalConnect/caldavtester`). The runner copies the suite into a fresh temporary directory, applies `fissix==26.10.29`, and applies explicit surgical Python 3 compatibility patches (asserted to match so upstream drift fails loudly):
  - `src/manager.py`: explicit package import for observers (`src.observers.<name>`).
  - `src/httpshandler.py`: include `ssl.PROTOCOL_TLS_CLIENT` in protocol discovery.
  - `src/caldavtest.py`: replace `rfc822` with `email.utils`, decode HTTP request/response bytes for logging and XML parsing, and encode outgoing `str` bodies with `utf-8`/`surrogateescape` so raw invalid UTF-8 test fixtures stay intact on the wire.
  - `src/request.py`: encode Basic auth credentials as UTF-8 bytes before `base64.encodebytes` and read fixture files with `utf-8`/`surrogateescape`.
  - `src/serverinfo.py`: allow empty `<value></value>` substitutions when parsing `serverinfo.xml`.
  - `verifiers/propfindItems.py`: serialize XML elements with `encoding="unicode"` (both `tostring(tree.getroot(), ...)` and `tostring(p, ...)`) and safely handle `bytes`.
  - Common transforms across `src/` and `verifiers/`: integer status division (`// 100`), `response.msg.get_all(..., [])`, removing Python 2 `.encode("utf-8")` calls that produced `bytes`, and replacing removed `Element.getchildren()` / `Element.getiterator()`.
- **Server fixture**: Each suite runs against a fresh in-process `CalDavRouter` bound to an ephemeral `127.0.0.1` port with:
  - `MemoryStore` pre-seeded with `/calendars`, `/calendars/users` (no explicit ACL, so they fall back to `owner_href="/principals/users/user01/"`), and per-user home collections `/calendars/users/<id>/` containing `calendar` and `tasks` child collections, each with a protected owner ACE granting `DAV:all` to that user, plus a `MutationObserver` initializing the same protected owner ACE on newly created collections and resources under `/calendars/users/<id>/` (preserving transferred ACLs on `MOVE` when an ACL already exists).
  - `InMemoryPrincipalStore` seeded with `user01`, `user02`, `user03`, and `testadmin` under `/principals/users/<id>/`.
  - `HttpAuthConfig` using HTTP Basic Auth with `allow_anonymous=False` and `owner_href="/principals/users/user01/"`.
- **`serverinfo.xml` adaptation**: Rendered dynamically from upstream `scripts/server/serverinfo-template.xml`:
  - Enabled features: `COPY Method`, `MOVE Method`, `ACL Method`, `principal-property-search REPORT`, `ctag`, `current-user-principal`, `sync-report`, `sync-report-limit`, `well-known`, `caldav`.
  - Disabled unsupported features including `Extended MKCOL` (RFC 5689), `sync-report-home`, scheduling, and sharing.
  - Substitutions: `$calendarhome%d:` is mapped to `$calendars_users:$userid%d:` (matching `$calendarhomealt%d:`) and `$principaluri%d:` is mapped to `$principals_users:$userid%d:/`.
  - Wait tuning: `waitcount=5`, `waitdelay=0.1`, `waitsuccess=2`.
- **Excluded suite**: `CalDAV/bad-ical.xml` is excluded because upstream `cyrusimap/CalDAVTester` does not include the `Resource/CalDAV/bad-ical/` fixture directory referenced by that file.

## Running Locally & Regression Gate

```bash
# Run all 21 core suites (auto-clones the pinned commit into ~/.cache/icaldav/)
uv run ./script/check-caldavtester

# Enforce the recorded baseline (used by .github/workflows/caldavtester.yaml)
uv run ./script/check-caldavtester --check-baseline

# Run against a local checkout and print HTTP details on failure
uv run ./script/check-caldavtester --caldavtester-dir /path/to/CalDAVTester --print-details-onfail CalDAV/options.xml

# Refresh tests/caldavtester_baseline.json after intentional improvements
uv run ./script/check-caldavtester --update-baseline
```

The machine-readable baseline lives in [`tests/caldavtester_baseline.json`](../tests/caldavtester_baseline.json). `--check-baseline` fails if the commit SHA mismatches, any baseline suite is missing, `ok` decreases, or `failed` or `error` increases. When counts improve, it prints a hint to ratchet the baseline upward with `--update-baseline`.

## Baseline Counts (21 Core Suites)

| Suite | OK | Failed | Error | Ignored | Notes |
|---|---:|---:|---:|---:|---|
| `CalDAV/options.xml` | 4 | 0 | 0 | 0 | Clean pass. |
| `CalDAV/delete.xml` | 3 | 0 | 0 | 0 | Clean pass. |
| `CalDAV/ical-client.xml` | 6 | 0 | 0 | 0 | Clean pass with `allow_anonymous=False`. |
| `CalDAV/proppatch.xml` | 7 | 1 | 0 | 0 | Server emits valid XML 1.0 `<d:details xml:lang="en">My Name</d:details>`; upstream checks literal single-quoted `"details xml:lang='en'"`. |
| `CalDAV/copymove.xml` | 15 | 1 | 0 | 1 | `MOVE` test 5 expects Apple's `403` on `Overwrite: T` same-UID replace (RFC 4918 §9.9.4 mandates `204`). |
| `CalDAV/ctag.xml` | 18 | 5 | 0 | 0 | Cross-user/scheduling CTag checks. |
| `CalDAV/mkcalendar.xml` | 15 | 4 | 0 | 2 | Duplicate-collection `403 <DAV:resource-must-be-null/>` checks now pass; remaining 4 failures cover `read-free-busy` and component-set error cases. |
| `CalDAV/propfind.xml` | 18 | 8 | 0 | 1 | Apple `getcontentlength` expectation on collections, missing `/calendars/__uids__/`, and omitted `Depth` policy. |
| `CalDAV/errors.xml` | 34 | 12 | 0 | 29 | Validation error bodies, `calendar-data`, `valid-filter` cases, and 1 pre-RFC 7809 missing-`VTIMEZONE` check (RFC 7809 §3.1.4 now permits omitting standard IANA `VTIMEZONE`s). |
| `CalDAV/put.xml` | 19 | 18 | 0 | 7 | Audited: 0 RFC 4918 §9.7 bugs (13 RFC 5545 `DTSTART`/`DTEND`/`DUE` mismatch 403s, 1 `text/calendar; charset=utf-8` OWS difference, 4 relaxed parsing / `X-` `VALUE` / RFC 6868 caret encoding). |
| `CalDAV/conditional.xml` | 1 | 2 | 0 | 0 | Expects `Last-Modified` / `304` on `PROPFIND` (Apple extension; not required by RFC 4918 §8.8/§15.7 or RFC 9110 §13.1.3). |
| `CalDAV/current-user-principal.xml` | 2 | 1 | 0 | 1 | `/principals/users/` now returns `207` for `user01`; `user02` still gets `403` (no seeded read ACL). |
| `CalDAV/encodedURIs.xml` | 7 | 13 | 0 | 1 | Raw-space `Destination` / `Location`, cascading `MOVE`, omitted `Depth`, and home-collection `calendar-multiget` policy. |
| `CalDAV/nonascii.xml` | 2 | 10 | 0 | 4 | Non-UTF-8 and UTF-8 fixture handling (raw bytes preserved). |
| `CalDAV/sync-report.xml` | 6 | 25 | 0 | 32 | Pre-RFC-6578 `Depth: 1` requests and collection href expectations. |
| `CalDAV/aclreports.xml` | 3 | 5 | 0 | 5 | `testadmin` gets `403` on `REPORT` tests 3–6; `supported-report-set` test 2 now returns `207` for `user01` and omits `calendar-query`/`calendar-multiget` (`OrdinaryCollectionReportMode.REJECT_UNSUPPORTED`). |
| `CalDAV/get.xml` | 1 | 0 | 0 | 3 | Clean pass. |
| `CalDAV/vtodos.xml` | 0 | 1 | 0 | 0 | `VTODO` fixture rejected with `403`. |
| `CalDAV/well-known.xml` | 0 | 10 | 0 | 0 | `/.well-known/caldav/` already returns `301` to `/`; failures come from `/.well-known/` (`405`/`401`) and relative `Location: /` vs `$hostssl:/`. |
| `CalDAV/acl.xml` | 24 | 13 | 0 | 11 | Runs end-to-end (0 aborted); remaining 13 failures reflect admin-bypass, scheduling, collection props, Apple-only 405/write-content/inheritance, and top-level `DAV:read-acl` enforcement. |
| `CalDAV/reports.xml` | 17 | 51 | 0 | 47 | Report evaluation edge cases (`calendar-query`/`free-busy-query`). |
| **TOTAL** | **203** | **179** | **0** | **144** | **All 21 suites run end-to-end with 0 aborted suites.** |

## Failure Breakdown

### 1. Real Protocol Bugs & Spec Gaps in `CalDavRouter`

- **`/.well-known/` discovery (`well-known.xml`)**: `GET`, `HEAD`, `OPTIONS`, and `PROPFIND` on both `/.well-known/caldav` and `/.well-known/caldav/` already return `301` with `Location: /` (not `405`). The 10 failures come from `/.well-known/` returning `405`/`401` and upstream asserting an absolute `$hostssl:/` `Location` header instead of a relative `Location: /` (RFC 9110 §10.2.2).
- **`PROPFIND` `Last-Modified` / `304` (`conditional.xml`)**: `CalDAV/conditional.xml` sends `PROPFIND` expecting a `Last-Modified` header and then `PROPFIND` with `If-Modified-Since` expecting `304 Not Modified`. Neither RFC 4918 §8.8/§9.1/§15.7 nor RFC 9110 §13.1.3 requires `Last-Modified` or `304` on `PROPFIND` (that is an Apple CalendarServer extension; RFC 9110 §13.1.3 restricts `If-Modified-Since` to `GET`/`HEAD`, and `PUT` is not required to return `Last-Modified`). `GET`/`HEAD` already emit `Last-Modified` matching `DAV:getlastmodified` and update it on representation change; evaluating RFC 9110 `If-Modified-Since` / `If-Unmodified-Since` on resource requests remains deferred follow-up work (RFC 4918 §12.1 only mandates `412` if evaluated).
- **`VFREEBUSY` PUT rejected (`reports.xml`)**: Start item #15 (`PUT /calendars/users/user01/calendar/15.ics`) fails with `403 <C:supported-calendar-component/>`, preventing all 115 tests in `reports.xml` from running.
- **Validation & precondition errors (`errors.xml`, `put.xml`, `vtodos.xml`, `proppatch.xml`)**:
  - `errors.xml`: several invalid payloads (`PUT` 13/16/17) are accepted with `201`, `REPORT/calendar-data` 1–4 return `207`, `REPORT/filter` 8 returns a different error element than `<C:valid-filter>`, and the pre-RFC 7809 missing-`VTIMEZONE` check now returns `201` because RFC 7809 §3.1.4 (`Updates: 4791`) permits omitting standard IANA `VTIMEZONE`s.
  - `put.xml` & `vtodos.xml`: none of the 18 `CalDAV/put.xml` failures are RFC 4918 §9.7 bugs — `Problem VEVENTs` #2–#10 (9) and `Problem VTODOs` #8/#10/#11/#12 (4) return `403` for RFC 5545 §3.8.2.2/§3.8.2.3 mismatched `DATE`/`DATE-TIME` or floating/aware `DTSTART`/`DTEND`/`DUE` combinations, `PUT with Content-Type parameters` #3 expects `text/calendar;charset=utf-8` without optional RFC 9110 §8.3.1 whitespace (`text/calendar; charset=utf-8`), `PUT with relaxed parsing` #1–#2 require relaxed non-conformant parsing, and the remaining 2 exercise `X-` `VALUE != TEXT` and RFC 6868 `^` parameter encoding.
  - `proppatch.xml`: test `prop patch property attributes` #1 emits RFC 4918 / XML 1.0 compliant `<d:details xml:lang="en">My Name</d:details>`, while upstream performs a raw substring check for single-quoted prefixless `"details xml:lang='en'"`.
- **`MOVE` test 5 (`copymove.xml`)**: `CalDAV/copymove.xml` MOVE test 5 (`no-duplicate-uids` excluded) sends `MOVE /calendar/3.ics` → `/calendar2/3.ics` with `Overwrite: T` where both resources carry the same UID and expects `403`. RFC 4918 §9.9.3/§9.9.4 mandates `204 No Content` when overwriting an already-mapped URL (and replacing a resource with the same UID leaves one resource with that UID under RFC 4791 §5.3.2.1).
- **`/principals/` discovery & `principal-property-search` (`current-user-principal.xml`, `aclreports.xml`)**: Virtual intermediate principal collections now return `207` on `PROPFIND /principals/users/` (raising `current-user-principal.xml` to `ok=2 fail=1`; test 3 still gets `403` because `user02` has no seeded read ACL on `/principals/users/`). In `aclreports.xml`, `supported-report-set` test 2 now returns `207` with all registered principal reports (still failing upstream's check for `calendar-query`/`calendar-multiget`, which `CalDavRouter` omits per `OrdinaryCollectionReportMode.REJECT_UNSUPPORTED`). Meanwhile, `principal-property-search` tests 3–6 run as `testadmin` and receive `403 <D:need-privileges>` for `DAV:read` on `/principals/users/` and `/calendars/users/user01/calendar/` because `CalDavRouter` has no admin role override.

### 2. Known Roadmap Gaps & Out-of-Scope Extensions

- **Non-RFC / Apple-specific expectations in `CalDAV/acl.xml`**: `script/check-caldavtester` now seeds `user03` and installs a `MutationObserver` giving newly created collections and resources under `/calendars/users/<id>/` a protected owner ACE (matching CalDAVTester's per-home ownership model without weakening `CalDavRouter` enforcement), so all 10 test suites in `CalDAV/acl.xml` run (`ok=24 fail=13 err=0 ign=11`). All 13 remaining failures are non-RFC-3744 gaps or already-tracked differences:
  - `Read ACLs` test 1 and `Principal Properties` test 1 (2 failures): `testadmin` gets `403` (no admin superuser bypass; same as `aclreports.xml`).
  - `Read ACLs` test 2 (1 failure): `user01` is `owner_href` on `/calendars/`, so `DAV:acl`/`DAV:owner`/`DAV:group` are returned alongside missing collection `getcontentlength`/`getetag`/`getcontenttype` (same as `propfind.xml`).
  - `Read ACLs` tests 3–4 and `Principal Properties` test 2 (3 failures): iTIP inbox/outbox (`404`) and `calendar-schedule` in `DAV:` header (RFC 6638 scheduling is out of scope).
  - `ACL method preconditions` test 1 and `ACL calendar home` tests 1 & 4 (3 failures): Apple returns `405` to prohibit `ACL` on calendar homes; `CalDavRouter` returns `403 <DAV:need-privileges>` when lacking `DAV:write-acl` (RFC 3744 §7.1.1/Appendix B) and `200` for the owner (RFC 3744 §8.1).
  - `COPY/MOVE interaction with ACL` tests 4 & 9 (2 failures): `13.xml` grants `user01` `DAV:read`, `DAV:bind`, and `DAV:unbind` (not `DAV:write-content`) on `writeabletouser01/`. Per RFC 3744 Appendix B, `COPY`/`MOVE` to an unmapped target only requires `DAV:bind` on the destination collection (plus `DAV:read`/`DAV:unbind` on source), so `201` is compliant (test 5 then passes with `403 <C:no-uid-conflict>` because test 4 succeeded).
  - `ACL calendar collection inheritance` tests 4 & 5 (2 failures): `19.xml` grants `DAV:read` and `DAV:read-current-user-privilege-set` without `DAV:read-acl`, while `1.xml` explicitly requests `<D:acl/>`. `CalDavRouter` enforces `DAV:read-acl` at the target level (`403 <DAV:need-privileges>`, compliant with RFC 3744 §3.6/§7.1.1/Appendix B), and test 5 also relies on Apple's parent-calendar ACE inheritance (explicitly left undefined by RFC 3744 §5.5.4).
- **Deferred `#301` ACL report feature flags**: `acl-principal-prop-set REPORT`, `principal-match REPORT`, and `principal-search-property-set REPORT` remain disabled in `ENABLED_FEATURES` for a separate follow-up PR.
- **Scheduling (RFC 6638) & Calendar Sharing**: Explicitly out of scope; inbox/outbox tests in `ctag.xml`, `sync-report.xml`, and `errors.xml` fail or are ignored accordingly.
- **Extended MKCOL (RFC 5689)**: Disabled in `serverinfo.xml` because `CalDavRouter` rejects non-empty `MKCOL` bodies with `415`.

### 3. Harness, Policy & Upstream Suite Differences

- **`getcontentlength` on collections (`propfind.xml`)**: `CalDAVTester` expects `DAV:getcontentlength` on `/calendars/users/user01/` and `/calendars/users/user01/calendar/`, so those properties return `404` propstats. RFC 4918 §15.4 only requires `DAV:getcontentlength` on resources that return a `Content-Length` header in response to `GET`, so omitting it on collections is RFC-compliant.
- **Raw spaces in `Destination`, Apple `Location`, omitted `Depth`, and ordinary-collection `calendar-multiget` (`encodedURIs.xml`)**: All 13 remaining failures are harness, policy, or upstream suite expectations rather than RFC 4918 §8.3 / §10.3 bugs:
  - Tests `4` and `5` in both suites (4 failures): `CalDAVTester` quotes `<ruri>` but sends literal unencoded spaces (`0x20`) in `Destination` headers (forbidden by RFC 3986 and RFC 4918 §8.3.1/§10.3, so `400 Bad Request` is compliant) and expects Apple CalendarServer's non-normative `Location` header containing raw spaces on `COPY`/`MOVE` (not required by RFC 4918 §9.8/§9.9).
  - Tests `6`, `7`, `9` in both suites plus `double-encoded/2` (7 failures): cascade from the rejected `MOVE` in test `5` leaving `2 a.ics` in `/calendar/` and never populating `/calendar 3/`. With percent-encoded `Destination` headers (`%20` and `%2520`), `COPY`, `MOVE`, `PROPFIND`, collection `calendar-multiget`, and leaf `calendar-multiget` all return `201`/`207` with exact canonical `<d:href>` values.
  - Test `9` in both suites: `calendar-query` also omits the `Depth` header; RFC 4791 §7.8 mandates assuming `Depth: 0` when omitted, so an empty `207` is compliant (sending `Depth: 1` returns both `2_3%20a.ics` and `3_3%2520a.ics`).
  - Test `8` in both suites (2 failures): `calendar-multiget` against the calendar home ordinary collection `/calendars/users/user01/` returns `403 <d:supported-report />`; RFC 4791 §7.2 makes ordinary-collection reports `MAY`, and `CalDavRouter` enforces `OrdinaryCollectionReportMode.REJECT_UNSUPPORTED`.
- **`PROPFIND` omitted `Depth` policy difference (`propfind.xml`)**: RFC 4918 §9.1.1 permits servers to reject `Depth: infinity` with `403 <DAV:propfind-finite-depth/>`, and `CalDavRouter` now does so on collections (matching `WebDavRouter`, passing all 4 explicit `Depth: infinity` tests in `propfind.xml`). For omitted `Depth` headers, RFC 4918 §9.1 uses `SHOULD` (not `MUST`) to treat omitted `Depth` as `infinity`; `CalDavRouter` defaults to finite depth (`0` on `/` and principals, `1` on collections) per `PropfindOmittedDepthMode.MAY_DEFAULT_FINITE`.

- **Missing optional `pycalendar` dependency (`put.xml`, `get.xml`)**: `verifiers/calendarDataMatch.py` requires Apple's legacy Python 2 `pycalendar` package and fails with `name 'Calendar' is not defined`. We leave the upstream verifier unmodified rather than masking wire mismatches with a custom comparator.
- **Pre-RFC-6578 `Depth: 1` in `sync-report.xml`**: RFC 6578 §3.2 mandates that `sync-collection` is only defined for `Depth: 0` and other values MUST return `400 (Bad Request)`. `CalDavRouter`'s `400` response on `Depth: 1` is RFC-compliant; those failures reflect draft-era expectations in `cyrusimap/CalDAVTester`.
- **Missing upstream fixture directory (`bad-ical.xml`)**: `Resource/CalDAV/bad-ical/` does not exist in `cyrusimap/CalDAVTester` at commit `f051e766`, so that suite is excluded from `DEFAULT_SUITES`.
