# Integration Testing with Live CalDAV Servers

Local integration tests against real CalDAV servers such as [Radicale](https://radicale.org/), [Xandikos](https://www.xandikos.org/), [Baïkal](https://sabre.io/baikal/), [Davis](https://github.com/tchapi/davis), or [Stalwart](https://stalw.art/). GitHub Actions runs `--suite interop` against `uvx`-launched Radicale and Dockerized Baïkal in `.github/workflows/live-interop.yaml`; `--suite spec` remains manual because third-party servers still fail mandatory RFC checks even with per-server policy profiles.

## Prerequisites

- Docker Desktop running
- `uv` installed (for `uv run`)

## Setup

Start Radicale (default config accepts any username/password):

```bash
docker run -d --name radicale-test -p 5232:5232 tomsquest/docker-radicale:latest
```

Create a test calendar collection:

```bash
curl -s -u testuser:testpass -X MKCALENDAR http://localhost:5232/testuser/work/
# Expected: HTTP 201
```

## Automated Interop & RFC Spec Harness

Use [`script/check-live-server`](../../script/check-live-server) to run either the client interoperability suite (`tests/integration/test_caldav_interop.py`) or the raw HTTP/XML RFC compliance suites (`tests/spec/compliance/test_caldav_*_compliance.py`) against a live CalDAV server:

```bash
# Auto-launch Radicale via uvx (no Docker required) and run client interop tests:
./script/check-live-server

# Auto-launch Xandikos via uvx (no Docker required) and run client interop tests:
./script/check-live-server --server xandikos

# Auto-launch Baïkal, Davis, or Stalwart as an ephemeral Kubernetes Pod (in `caldav-test`):
./script/check-live-server --server baikal
./script/check-live-server --server davis
./script/check-live-server --server stalwart

# Run the raw HTTP/XML RFC compliance suites against auto-launched Radicale (defaults to --policy radicale):
./script/check-live-server --suite spec

# Run against an external server with an explicit policy profile and mode override:
./script/check-live-server --url http://localhost:5232 --suite spec --policy icaldav --policy-mode sync_level_missing_mode=APPENDIX_A_FALLBACK

# Run both suites side-by-side with in-process icaldav (memory + sqlite):
./script/check-live-server --suite all --include-in-process

# Point at an already-running Docker container (or any remote CalDAV server):
./script/check-live-server --url http://localhost:5232 --username testuser --password testpass --suite all

# Point at an already-running Baïkal container (see .github/workflows/live-interop.yaml for headless Basic-auth setup):
./script/check-live-server --url http://127.0.0.1:8080/dav.php --username testuser --password testpass --home-path /calendars/testuser/

# Pass extra pytest flags (e.g. filter to sync tests):
./script/check-live-server --suite spec -- -k sync -v
```

### Running `pytest` directly (without the wrapper script)

If you prefer to manage the server yourself:

```bash
# Start Radicale via uvx (works in Kubernetes devcontainers) OR Docker:
uvx radicale --server-hosts 127.0.0.1:5232 --auth-type none --storage-filesystem-folder /tmp/radicale-test
# docker run -d --name radicale-test -p 5232:5232 tomsquest/docker-radicale:latest

ICALDAV_LIVE_ONLY=1 \
ICALDAV_LIVE_URL=http://127.0.0.1:5232 \
ICALDAV_LIVE_USERNAME=testuser \
ICALDAV_LIVE_PASSWORD=testpass \
uv run pytest tests/integration/test_caldav_interop.py -v
```

Each test creates an isolated calendar collection under `/{username}/icaldav-test-<id>/` via `MKCALENDAR` and deletes it on teardown. Set `ICALDAV_LIVE_HOME_PATH` (or `--home-path`) if your server uses a different calendar home prefix (for example `/calendars/testuser/`).

## Manual Test Sequence

### 1. PROPFIND — Empty Collection

```bash
uv run icaldav client propfind http://localhost:5232/testuser/work/ -u testuser -p testpass --depth 1
```

Expected output:
```
PROPFIND Response for http://localhost:5232/testuser/work/ (Depth: 1):
  - /testuser/work/ [Collection]
```

### 2. PUT — Upload Calendar Resources

```bash
uv run icaldav client put http://localhost:5232/testuser/work/meeting.ics examples/work_meeting.ics -u testuser -p testpass
uv run icaldav client put http://localhost:5232/testuser/work/standup.ics examples/recurring_sync.ics -u testuser -p testpass
uv run icaldav client put http://localhost:5232/testuser/work/todo.ics examples/todo_task.ics -u testuser -p testpass
```

Expected: each prints `Successfully uploaded ... (ETag: "...")`.

### 3. PROPFIND — Populated Collection

```bash
uv run icaldav client propfind http://localhost:5232/testuser/work/ -u testuser -p testpass --depth 1
```

Expected: collection + 3 resources with ETags listed.

### 4. GET — Fetch Resource Content

```bash
uv run icaldav client get http://localhost:5232/testuser/work/meeting.ics -u testuser -p testpass
```

Expected: full iCalendar `BEGIN:VCALENDAR ... END:VCALENDAR` payload with ETag.

### 5. DELETE — Remove Resource

```bash
uv run icaldav client delete http://localhost:5232/testuser/work/todo.ics -u testuser -p testpass
```

Expected: `Successfully deleted ...`. Subsequent PROPFIND shows 2 resources.

### 6. Auth Store — Credential Persistence

```bash
# Save credentials
uv run icaldav auth login --url http://localhost:5232 -u testuser -p testpass

# Verify saved
uv run icaldav auth status

# Use stored credentials (no -u/-p flags)
uv run icaldav client propfind http://localhost:5232/testuser/work/ --depth 1

# Clean up
uv run icaldav auth logout
```

## Teardown

```bash
docker stop radicale-test && docker rm radicale-test
```

## Notes

- Radicale's default Docker image uses `none` auth type — it accepts any username/password. This is fine for testing our Basic Auth header generation but won't test 401 rejection flows.
- Radicale stores data inside the container at `/data/`. Data is lost when the container is removed.
- The URL path structure is `/{username}/{calendar}/` — Radicale auto-creates user directories.
