# Wire Interoperability Fixtures

Curated HTTP/WebDAV wire-transcript fixtures replayed against an in-process
`CalDavRouter` over both `MemoryStore` and `SQLiteStore`.

> These JSON fixtures are **curated synthetic transcripts** modeled after
> documented protocol flows for Apple Calendar (`CalendarAgent`/CoreDAV),
> DAVx5 (`dav4jvm`), and Thunderbird (Lightning). They are not raw packet
> captures from live client binaries.

## Fixture Layout

Each `fixtures/*.json` file defines:

- `client`: Short client identifier used as the pytest case ID.
- `description`: Plain-English summary of the modeled client behavior.
- `source_note`: Provenance note explaining how the transcript was constructed
  and any deliberate RFC quirks exercised (such as client `Depth` on
  `calendar-multiget` or legacy `Prefer: return-minimal`).
- `default_headers`: Optional headers applied to every request unless overridden
  by the step's `headers`.
- `interactions`: Ordered list of HTTP request/expectation pairs:
  - `request`: `method`, `path`, optional `headers`, and optional `body` string.
    `{{name}}` placeholders are substituted in one pass from earlier captures;
    unresolved placeholders fail loudly.
  - `capture`: Optional map of placeholder name to `{"header": "<Name>"}` or
    `{"xml_text": "{namespace}local"}` (matched as a single direct child of
    the `<DAV:multistatus>` root). Capturing `ETag` verifies RFC 9110 quoting,
    capturing `{DAV:}sync-token` verifies a URI scheme (RFC 6578 §3.2), and
    re-capturing an existing name asserts the value changed.
  - `expect`:
    - `status`: Exact HTTP status code.
    - `headers`: Exact header value matches (case-insensitive header names).
    - `headers_contain_tokens`: Exact case-sensitive comma-separated tokens
      required in a header (for example `DAV: ["1", "calendar-access"]`).
    - `body_contains`: Exact substrings required in non-XML responses.
    - `xml_responses`: Map of exact `<DAV:href>` values to expected response
      assertions (`status`, `ok_props`, `ok_prop_texts`, `ok_prop_hrefs`,
      `missing_props`, `resourcetype_contains`, `calendar_data_contains`).
      XML tags use strict Clark notation (`{namespace}local`). The runner also
      enforces unique non-empty `<DAV:href>` elements (RFC 4918 §14.24),
      unique property tags and non-empty `<DAV:propstat>/<DAV:status>`
      (RFC 4918 §14.22), and mutual exclusivity between `<DAV:status>` and
      `<DAV:propstat>` (RFC 6578 §3.2).
    - `xml_response_count`: Exact number of `<DAV:response>` elements expected.

## Known Server Discrepancy

- `apple_calendar.json`'s `proppatch_apple_calendar_metadata` step currently
  expects `<DAV:href>/work</DAV:href>` on `PROPPATCH /work/` because
  `icaldav/webdav/server/handlers/proppatch.py` emits `target.canonical` instead
  of a trailing-slash collection href (RFC 4918 §5.2 `SHOULD`). A dedicated
  strict `xfail` test (`test_collection_proppatch_emits_trailing_slash_href`)
  pins the expected `"/work/"` form so fixing the server fails loudly on both.

## Running

```bash
./script/test -q tests/interop/
```
