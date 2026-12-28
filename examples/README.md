# icaldav Examples

This directory contains sample `.ics` iCalendar files and example workflows for testing `icaldav` CLI commands and server synchronization.

---

## Example Files

* `examples/work_meeting.ics`: Standard single work meeting event (`VEVENT`).
* `examples/recurring_sync.ics`: Weekly recurring standup meeting (`VEVENT` with `RRULE`).
* `examples/todo_task.ics`: Action item to-do task (`VTODO`).

---

## Quick Start CLI Workflow

### Launch Server
In Terminal 1:
```bash
icaldav serve --port 8080
```

### Create a Calendar Collection (`MKCALENDAR`)
A newly started store contains only the root collection `/`. In Terminal 2, create `/work/` before uploading events:
```bash
icaldav client mkcalendar http://127.0.0.1:8080/work/
```

### Query Collection Listing (`PROPFIND`)
```bash
icaldav client propfind http://127.0.0.1:8080/work/
```

### Upload Sample Events (`PUT` vs `calendar add-event`)

> **Note:** `icaldav client put` sends the raw file bytes as-is without validating or synthesizing RFC 5545 fields (such as `DTSTAMP`, `CREATED`, or `SEQUENCE`), so the uploaded payload may not be strictly valid iCalendar. To normalize and populate those fields on the fly via `CalDavCalendar`, use `icaldav calendar add-event --file` / `add-todo --file` instead:
> ```bash
> icaldav calendar add-event http://127.0.0.1:8080/work/ --file examples/work_meeting.ics
> icaldav calendar add-todo http://127.0.0.1:8080/work/ --file examples/todo_task.ics
> ```

Raw `PUT` upload:
```bash
# Upload work meeting
icaldav client put http://127.0.0.1:8080/work/meeting.ics examples/work_meeting.ics

# Upload recurring sync
icaldav client put http://127.0.0.1:8080/work/recurring.ics examples/recurring_sync.ics

# Upload to-do task
icaldav client put http://127.0.0.1:8080/work/task.ics examples/todo_task.ics
```

### Fetch Calendar Resource (`GET`)
```bash
icaldav client get http://127.0.0.1:8080/work/meeting.ics
```

### Re-Query Collection Listing (`PROPFIND`)
```bash
icaldav client propfind http://127.0.0.1:8080/work/ --depth 1
```

### Delete Resource (`DELETE`)
```bash
icaldav client delete http://127.0.0.1:8080/work/meeting.ics
```
