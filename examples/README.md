# `icaldav` CLI Examples

Sample RFC 5545 `.ics` files and copy-paste workflows for testing the local sandbox server (`icaldav serve`) and CLI commands (`icaldav calendar` and `icaldav client`).

See [README](../README.md) for installation, [Embeddable Server & CLI](../guides/server.md) for SQLite persistence and HTTP Basic Auth flags, and [Client & Local-First Sync](../guides/client-sync.md) for Python client usage.

## Sample Files

- `examples/work_meeting.ics`: Single meeting event (`VEVENT`).
- `examples/recurring_sync.ics`: Weekly recurring standup (`VEVENT` with `RRULE`).
- `examples/todo_task.ics`: Action item task (`VTODO`).

## Launch the Local Server

In Terminal 1, start the sandbox server. By default `icaldav serve` runs an unauthenticated, ephemeral in-memory server on `127.0.0.1:8080` (`default_user="user"`; see [Embeddable Server & CLI](../guides/server.md) for `--store sqlite` and `--user`):

```bash
icaldav serve --port 8080
```

## Typed Calendar Workflow (`icaldav calendar`)

`icaldav calendar` validates and normalizes `.ics` payloads through `CalDavCalendar` (populating `DTSTAMP` / `UID` and enforcing `If-None-Match: *`), writing each item to a server-assigned `<uuid>.ics` URL.

In Terminal 2, create a `/work/` calendar collection (a fresh store starts with only `/`), upload the sample items, list events, and delete by UID:

```bash
icaldav client mkcalendar http://127.0.0.1:8080/work/

icaldav calendar add-event http://127.0.0.1:8080/work/ --file examples/work_meeting.ics
icaldav calendar add-event http://127.0.0.1:8080/work/ --file examples/recurring_sync.ics
icaldav calendar add-todo http://127.0.0.1:8080/work/ --file examples/todo_task.ics

icaldav calendar list-events http://127.0.0.1:8080/work/
icaldav calendar delete-event http://127.0.0.1:8080/work/ --uid work-meeting-2026-01@icaldav
```

## Wire-Level DAV Workflow (`icaldav client`)

`icaldav client` issues raw WebDAV/CalDAV requests (`put` sends file bytes as-is to the exact URL you choose without normalizing missing RFC 5545 fields). Using a separate `/raw/` collection avoids `403 CALDAV:no-uid-conflict` with items already uploaded to `/work/`:

```bash
icaldav client mkcalendar http://127.0.0.1:8080/raw/

# Inspect the empty collection (PROPFIND defaults to Depth: 1)
icaldav client propfind http://127.0.0.1:8080/raw/

# Upload raw .ics files to explicit resource URLs
icaldav client put http://127.0.0.1:8080/raw/meeting.ics examples/work_meeting.ics
icaldav client put http://127.0.0.1:8080/raw/recurring.ics examples/recurring_sync.ics
icaldav client put http://127.0.0.1:8080/raw/task.ics examples/todo_task.ics

# Fetch, list, and delete resources
icaldav client get http://127.0.0.1:8080/raw/meeting.ics
icaldav client propfind http://127.0.0.1:8080/raw/
icaldav client delete http://127.0.0.1:8080/raw/meeting.ics
```
