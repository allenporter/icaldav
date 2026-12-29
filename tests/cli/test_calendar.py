"""Tests for the high-level `icaldav calendar` CLI subcommands."""

import os
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.cli import main_async
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CollectionKind


@pytest.fixture(autouse=True)
def _clean_auth_env(tmp_path: Path) -> Iterator[None]:
    """Isolate credential env vars and AuthStore from developer shell state."""
    with patch.dict(
        os.environ, {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}, clear=False
    ):
        for key in ("ICALDAV_USERNAME", "ICALDAV_PASSWORD", "ICALDAV_TOKEN"):
            os.environ.pop(key, None)
        yield


async def test_cli_calendar_event_lifecycle(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """add-event, list-events, edit-event, and delete-event work end-to-end with DTSTAMP."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")

    async with TestServer(app) as server, TestClient(server):
        cal_url = str(server.make_url("/work/"))

        # 1. Create a timed event with explicit UID
        code = await main_async(
            [
                "calendar",
                "add-event",
                cal_url,
                "--uid",
                "evt-1@icaldav",
                "--summary",
                "Design Review",
                "--start",
                "2026-07-21T14:00:00Z",
                "--end",
                "2026-07-21T15:00:00Z",
                "--location",
                "Room A",
                "--description",
                "Review CalDAV CLI",
            ]
        )
        assert code == 0
        add_out = capsys.readouterr().out
        assert "Created event evt-1@icaldav" in add_out

        # Verify stored resource has RFC 5545 DTSTAMP populated by CalDavCalendar/ical
        resources = await store.get_resources("/work")
        assert len(resources) == 1
        assert "DTSTAMP:" in resources[0].ics_data
        assert "UID:evt-1@icaldav" in resources[0].ics_data

        # 2. Create an all-day recurring event with auto-generated UID
        code = await main_async(
            [
                "calendar",
                "add-event",
                cal_url,
                "--summary",
                "Weekly Standup",
                "--start",
                "2026-07-20",
                "--end",
                "2026-07-21",
                "--rrule",
                "FREQ=WEEKLY;BYDAY=MO",
            ]
        )
        assert code == 0
        assert "Created event " in capsys.readouterr().out

        # 3. List all events and narrow time-range
        code = await main_async(["calendar", "list-events", cal_url])
        assert code == 0
        list_out = capsys.readouterr().out
        assert "Design Review" in list_out
        assert "Weekly Standup" in list_out

        code = await main_async(
            [
                "calendar",
                "list-events",
                cal_url,
                "--start",
                "2026-07-21T13:00:00Z",
                "--end",
                "2026-07-21T16:00:00Z",
            ]
        )
        assert code == 0
        narrow_out = capsys.readouterr().out
        assert "Design Review" in narrow_out
        assert "Weekly Standup" not in narrow_out

        # 4. Edit event by UID
        code = await main_async(
            [
                "calendar",
                "edit-event",
                cal_url,
                "--uid",
                "evt-1@icaldav",
                "--summary",
                "Design Review (Updated)",
            ]
        )
        assert code == 0
        assert "Updated event evt-1@icaldav" in capsys.readouterr().out

        code = await main_async(["calendar", "list-events", cal_url])
        assert code == 0
        assert "Design Review (Updated)" in capsys.readouterr().out

        # 5. Delete event by UID
        code = await main_async(
            ["calendar", "delete-event", cal_url, "--uid", "evt-1@icaldav"]
        )
        assert code == 0
        assert "Deleted event evt-1@icaldav" in capsys.readouterr().out


async def test_cli_calendar_todo_lifecycle(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """add-todo, list-todos, edit-todo, and delete-todo work end-to-end."""
    store = MemoryStore()
    await store.create_collection("/tasks", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")

    async with TestServer(app) as server, TestClient(server):
        cal_url = str(server.make_url("/tasks/"))

        code = await main_async(
            [
                "calendar",
                "add-todo",
                cal_url,
                "--uid",
                "todo-1@icaldav",
                "--summary",
                "Ship CLI",
                "--due",
                "2026-07-25T17:00:00Z",
                "--status",
                "NEEDS-ACTION",
            ]
        )
        assert code == 0
        assert "Created todo todo-1@icaldav" in capsys.readouterr().out

        code = await main_async(["calendar", "list-todos", cal_url])
        assert code == 0
        list_out = capsys.readouterr().out
        assert "Ship CLI" in list_out
        assert "NEEDS-ACTION" in list_out

        code = await main_async(
            [
                "calendar",
                "edit-todo",
                cal_url,
                "--uid",
                "todo-1@icaldav",
                "--status",
                "COMPLETED",
            ]
        )
        assert code == 0
        assert "Updated todo todo-1@icaldav" in capsys.readouterr().out

        code = await main_async(["calendar", "list-todos", cal_url])
        assert code == 0
        assert "COMPLETED" in capsys.readouterr().out

        code = await main_async(
            ["calendar", "delete-todo", cal_url, "--uid", "todo-1@icaldav"]
        )
        assert code == 0
        assert "Deleted todo todo-1@icaldav" in capsys.readouterr().out

        code = await main_async(["calendar", "list-todos", cal_url])
        assert code == 0
        assert "(no todos)" in capsys.readouterr().out


async def test_cli_calendar_add_from_ics_file(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """add-event --file and add-todo --file parse local .ics files through CalDavCalendar."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")

    async with TestServer(app) as server, TestClient(server):
        cal_url = str(server.make_url("/work/"))

        code = await main_async(
            ["calendar", "add-event", cal_url, "--file", "examples/work_meeting.ics"]
        )
        assert code == 0
        assert "Created event work-meeting-2026-01@icaldav" in capsys.readouterr().out

        # Source example omits DTSTAMP; CalDavCalendar populates UTC DTSTAMP on the fly
        stored = await store.get_resources("/work")
        assert len(stored) == 1
        assert "DTSTAMP:" in stored[0].ics_data

        code = await main_async(
            [
                "calendar",
                "add-todo",
                cal_url,
                "--file",
                "examples/todo_task.ics",
                "--uid",
                "custom-todo@icaldav",
            ]
        )
        assert code == 0
        assert "Created todo custom-todo@icaldav" in capsys.readouterr().out

        code = await main_async(["calendar", "list-events", cal_url])
        assert code == 0
        assert "Architecture & Design Sync" in capsys.readouterr().out

        code = await main_async(["calendar", "list-todos", cal_url])
        assert code == 0
        assert "Review CalDAV PR #3" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("argv", "expected_err"),
    [
        (["calendar"], "usage: icaldav calendar"),
        (
            ["calendar", "edit-event", "http://127.0.0.1:8080/work/", "--uid", "u1"],
            "Provide at least one field to update",
        ),
        (
            ["calendar", "edit-todo", "http://127.0.0.1:8080/work/", "--uid", "u1"],
            "Provide at least one field to update",
        ),
        (
            ["calendar", "edit-journal", "http://127.0.0.1:8080/work/", "--uid", "u1"],
            "Provide at least one field to update",
        ),
        (
            ["calendar", "add-journal", "http://127.0.0.1:8080/work/"],
            "--summary is required",
        ),
        (
            [
                "calendar",
                "add-event",
                "http://127.0.0.1:8080/work/",
                "--summary",
                "Bad Date",
                "--start",
                "not-a-date",
            ],
            "Invalid isoformat string",
        ),
        (
            [
                "calendar",
                "add-event",
                "http://127.0.0.1:8080/work/",
                "--file",
                "examples/work_meeting.ics",
                "--summary",
                "Conflict",
            ],
            "--file cannot be combined",
        ),
        (
            [
                "calendar",
                "add-event",
                "http://127.0.0.1:8080/work/",
                "--file",
                "examples/todo_task.ics",
            ],
            "Expected exactly 1 VEVENT",
        ),
        (
            [
                "calendar",
                "list-events",
                "http://caldav.example.com/work/",
                "-u",
                "alice",
                "-p",
                "secret",
            ],
            "--allow-insecure-http",
        ),
    ],
)
async def test_cli_calendar_error_paths(
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    expected_err: str,
) -> None:
    """Invalid calendar CLI invocations exit 1 with a clear stderr message."""
    code = await main_async(argv)
    assert code == 1
    assert expected_err in capsys.readouterr().err


async def test_cli_calendar_journal_crud_round_trip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """add-journal (flags and --file), list-journals, edit-journal, and delete-journal work end-to-end."""
    store = MemoryStore()
    await store.create_collection("/notes", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    journal_file = tmp_path / "entry.ics"
    journal_file.write_text(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VJOURNAL\r\nUID:jn-file\r\nDTSTART:20260722\r\n"
        "SUMMARY:From File\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n",
        encoding="utf-8",
    )

    async with TestServer(app) as server:
        cal_url = str(server.make_url("/notes/"))

        assert await main_async(["calendar", "list-journals", cal_url]) == 0
        assert "(no journals)" in capsys.readouterr().out

        assert (
            await main_async(
                [
                    "calendar",
                    "add-journal",
                    cal_url,
                    "--uid",
                    "jn-1",
                    "--summary",
                    "Design Notes",
                    "--start",
                    "2026-07-21",
                    "--status",
                    "DRAFT",
                ]
            )
            == 0
        )
        assert "Created journal jn-1" in capsys.readouterr().out

        assert (
            await main_async(
                ["calendar", "add-journal", cal_url, "--file", str(journal_file)]
            )
            == 0
        )
        assert "Created journal jn-file" in capsys.readouterr().out

        assert (
            await main_async(
                [
                    "calendar",
                    "list-journals",
                    cal_url,
                    "--start",
                    "2026-07-21",
                    "--end",
                    "2026-07-22",
                ]
            )
            == 0
        )
        list_out = capsys.readouterr().out
        assert "[jn-1] Design Notes (DRAFT" in list_out
        assert "jn-file" not in list_out

        assert (
            await main_async(
                [
                    "calendar",
                    "edit-journal",
                    cal_url,
                    "--uid",
                    "jn-1",
                    "--summary",
                    "Final Design Notes",
                    "--status",
                    "FINAL",
                ]
            )
            == 0
        )
        assert "Updated journal jn-1" in capsys.readouterr().out

        assert await main_async(["calendar", "list-journals", cal_url]) == 0
        full_out = capsys.readouterr().out
        assert "[jn-1] Final Design Notes (FINAL" in full_out
        assert "[jn-file] From File" in full_out

        assert (
            await main_async(["calendar", "delete-journal", cal_url, "--uid", "jn-1"])
            == 0
        )
        assert "Deleted journal jn-1" in capsys.readouterr().out
        assert (
            await main_async(
                ["calendar", "delete-journal", cal_url, "--uid", "jn-file"]
            )
            == 0
        )
        capsys.readouterr()

        assert await main_async(["calendar", "list-journals", cal_url]) == 0
        assert "(no journals)" in capsys.readouterr().out
