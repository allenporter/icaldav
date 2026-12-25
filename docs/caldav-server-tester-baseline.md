# caldav-server-tester Baseline Report

Baseline results for [`python-caldav/caldav-server-tester`](https://github.com/python-caldav/caldav-server-tester) run against a local `CalDavRouter` instance using [`script/check-caldav-server-tester`](../script/check-caldav-server-tester).

## Reproducible Setup

- **Pinned packages**: `caldav-server-tester==1.8.0` and `caldav==3.7.0`, invoked strictly as an external subprocess via `uvx` (the upstream tool is AGPL-3.0-or-later and is neither imported nor vendored).
- **Output format**: Runs with `--format hints --verbose` rather than `--format json` because `--format json` collapses sibling sub-features (`compact=True`), whereas `--format hints` emits the complete lossless feature map. The runner parses the output safely with `ast.literal_eval` and strips volatile metadata (such as timestamped `behaviour` notes) before comparing or saving JSON.
- **Server fixture**: Each run boots a fresh in-process `CalDavRouter` bound to `127.0.0.1` on an ephemeral port with:
  - `MemoryStore` pre-seeded with `/calendar`.
  - `InMemoryPrincipalStore` seeded with `user01` at `/principals/users/user01/` and `calendar_home_path="/"`.
  - `HttpAuthConfig` using HTTP Basic Auth with `allow_anonymous=False` and `owner_href="/principals/users/user01/"`.
- **Single-user scope**: Multi-user scheduling checks require additional `--config-section` accounts from `~/.config/caldav/calendar.conf`; RFC 6638 scheduling is out of scope for `CalDavRouter`, so only a single account is configured.

## Running Locally & Regression Gate

```bash
# Run all probes and print a summary
uv run ./script/check-caldav-server-tester

# Enforce the recorded baseline (used by .github/workflows/caldav-server-tester.yaml)
uv run ./script/check-caldav-server-tester --check-baseline

# Print full raw hints output and tester stderr logs
uv run ./script/check-caldav-server-tester --verbose

# Refresh tests/caldav_server_tester_baseline.json after an intentional improvement
uv run ./script/check-caldav-server-tester --update-baseline
```

The machine-readable baseline lives in [`tests/caldav_server_tester_baseline.json`](../tests/caldav_server_tester_baseline.json). `--check-baseline` fails if the `caldav-server-tester` or `caldav` version mismatches, any baseline feature disappears, any feature's support level regresses (`full` < `quirk` < `fragile` < `unsupported` < `ungraceful` < `broken` < `unknown`), or an observation value changes. Improvements and newly observed features pass and print a hint to ratchet the baseline upward with `--update-baseline`.

## Baseline Summary (`caldav-server-tester 1.8.0`, `caldav 3.7.0`)

| Level | Count |
| --- | ---: |
| `full` | 109 |
| `unsupported` | 8 |
| `ungraceful` | 3 |
| `unknown` | 5 |
| Observation (`get-current-user-principal.has-calendar: true`) | 1 |
| **Total** | **126** |

## Breakdown of Non-`full` Features

### 1. Real Protocol Bug in `CalDavRouter`

- **`delete.missing.if-match` (`unsupported`) — tracked in #359**: `DELETE` with `If-Match` targeting a missing resource returns `412 Precondition Failed: Resource does not exist` instead of `404 Not Found`. Per RFC 9110 §13.2.1, conditional request preconditions are ignored when the request would fail without them (unlike `PUT`, where a missing target would otherwise be created).

### 2. RFC-Compliant Rejections & Upstream Expectations

- **`search.time-range.alarm` (`unsupported`)**: `caldav 3.7.0` constructs `BEGIN:VALARM` with `ACTION:DISPLAY` and `TRIGGER:-PT15M` but omits `DESCRIPTION`, which RFC 5545 §3.6.6 requires once on display alarms. `CalDavRouter` rejects the `PUT` with `403 <c:valid-calendar-data/>`.
- **`save-load.event.timezone` (`unsupported`)**: The probe submits `DTSTART;TZID=America/Los_Angeles:...` without a `VTIMEZONE` component. Per RFC 4791 §4.1, a `VTIMEZONE` component MUST be specified for each unique `TZID` parameter value in a calendar object resource, so `403 <c:valid-calendar-object-resource/>` is compliant.
- **`principal-search`, `principal-search.by-name.self`, `principal-search.list-all` (`ungraceful`)**: `caldav 3.7.0` emits `<D:prop/>` followed by sibling property elements outside `<D:prop>` (and omits `<D:property-search>` for `list-all`), which violates the RFC 3744 §9.4 DTD `<!ELEMENT principal-property-search ((property-search+), prop?, apply-to-principal-collection-set?) >`. `CalDavRouter` rejects both requests with `400`.
- **`search.time-range.comp-type-optional` (`unsupported`)**: Rejects a `time-range` filter without an enclosing component type (compliant with RFC 4791 §9.9, as the semantic of `CALDAV:time-range` is undefined outside supported components).
- **`search.text.comp-type-optional` (`unsupported`)**: A `prop-filter` directly under `VCALENDAR` matches no component property (compliant with RFC 4791 §9.7.2).

### 3. Policy Decisions & Out-of-Scope Extensions

- **`url.encode-at.identity` (`unsupported`)**: `CalDavRouter` normalizes/aliases literal `@` and `%40` in paths rather than treating them as distinct resources under RFC 3986 §2.2 (matching `caldav-server-tester`'s default; see also #323 for percent-encoding follow-up).
- **`scheduling` (`unsupported`)**: RFC 6638 scheduling is out of scope.
- **`create-calendar.auto` (`unsupported`)**: `CalDavRouter` intentionally does not auto-create calendars on lookup.

### 4. Not Probed / Harness Limitations

- **`well-known` (`unknown`)**: `caldav-server-tester` skips RFC 6764 `/.well-known/caldav` checks when targeting `127.0.0.1` / `localhost`.
- **`url.encode-at.literal.principal` (`unknown`)**: The seeded `user01` principal path does not contain `@`.
- **`multiget.limit`, `propfind.limit`, `search.limit` (`unknown`)**: Skipped unless `CALDAV_SERVER_TESTER_LIMIT_OBJECTS` is set.
