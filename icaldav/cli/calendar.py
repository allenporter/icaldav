"""High-level `calendar` subcommands backed by `CalDavCalendar` and `ical` models."""

import argparse
import sys
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import aiohttp
from ical.calendar import Calendar
from ical.calendar_stream import IcsCalendarStream
from ical.event import Event
from ical.exceptions import CalendarError
from ical.journal import Journal, JournalStatus
from ical.todo import Todo, TodoStatus
from ical.types.recur import Recur

from icaldav.cli.client import (
    add_client_auth_flags,
    print_client_auth_error,
    resolve_client_auth,
)
from icaldav.client.calendar import CalDavCalendar
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError, CalDavError
from icaldav.webdav.protocol import format_etag


def configure_calendar_parser(calendar_parser: argparse.ArgumentParser) -> None:
    """Configure the high-level `calendar` subcommand group on its parser."""
    subparsers = calendar_parser.add_subparsers(
        dest="calendar_action", help="Calendar action"
    )

    list_ev = subparsers.add_parser("list-events", help="List VEVENT items")
    list_ev.add_argument("url", help="Target calendar collection URL")
    list_ev.add_argument(
        "--start",
        help="Range start ISO date or timezone-aware datetime (e.g. 2026-07-21T00:00:00Z)",
    )
    list_ev.add_argument(
        "--end",
        help="Range end ISO date or timezone-aware datetime (e.g. 2026-07-22T00:00:00Z)",
    )
    add_client_auth_flags(list_ev)

    add_ev = subparsers.add_parser(
        "add-event", help="Create a VEVENT with UID, DTSTAMP, and If-None-Match: *"
    )
    add_ev.add_argument("url", help="Target calendar collection URL")
    add_ev.add_argument(
        "--file",
        type=Path,
        help="Read a single VEVENT from a local .ics file instead of --summary/--start",
    )
    add_ev.add_argument("--summary", help="Event summary/title")
    add_ev.add_argument("--start", help="Start ISO date (YYYY-MM-DD) or datetime")
    add_ev.add_argument("--end", help="End ISO date (YYYY-MM-DD) or datetime")
    add_ev.add_argument("--description", help="Event description")
    add_ev.add_argument("--location", help="Event location")
    add_ev.add_argument("--rrule", help="Recurrence rule (e.g. FREQ=WEEKLY;BYDAY=MO)")
    add_ev.add_argument("--uid", help="Explicit UID (defaults to generated UUID)")
    add_client_auth_flags(add_ev)

    edit_ev = subparsers.add_parser(
        "edit-event", help="Update an existing VEVENT by UID with conditional ETag"
    )
    edit_ev.add_argument("url", help="Target calendar collection URL")
    edit_ev.add_argument("--uid", required=True, help="Target VEVENT UID")
    edit_ev.add_argument("--summary", help="Updated event summary")
    edit_ev.add_argument("--start", help="Updated start ISO date or datetime")
    edit_ev.add_argument("--end", help="Updated end ISO date or datetime")
    edit_ev.add_argument("--description", help="Updated event description")
    edit_ev.add_argument("--location", help="Updated event location")
    edit_ev.add_argument("--rrule", help="Updated recurrence rule")
    edit_ev.add_argument(
        "--recurrence-id", help="RECURRENCE-ID for single-instance edit"
    )
    add_client_auth_flags(edit_ev)

    del_ev = subparsers.add_parser(
        "delete-event", help="Delete a VEVENT (or recurrence instance) by UID"
    )
    del_ev.add_argument("url", help="Target calendar collection URL")
    del_ev.add_argument("--uid", required=True, help="Target VEVENT UID")
    del_ev.add_argument(
        "--recurrence-id", help="RECURRENCE-ID to exclude a single occurrence"
    )
    add_client_auth_flags(del_ev)

    list_td = subparsers.add_parser("list-todos", help="List VTODO items")
    list_td.add_argument("url", help="Target calendar collection URL")
    list_td.add_argument(
        "--start",
        help="Range start ISO date or timezone-aware datetime (e.g. 2026-07-21T00:00:00Z)",
    )
    list_td.add_argument(
        "--end",
        help="Range end ISO date or timezone-aware datetime (e.g. 2026-07-22T00:00:00Z)",
    )
    add_client_auth_flags(list_td)

    add_td = subparsers.add_parser(
        "add-todo", help="Create a VTODO with UID, DTSTAMP, and If-None-Match: *"
    )
    add_td.add_argument("url", help="Target calendar collection URL")
    add_td.add_argument(
        "--file",
        type=Path,
        help="Read a single VTODO from a local .ics file instead of --summary",
    )
    add_td.add_argument("--summary", help="To-do summary/title")
    add_td.add_argument("--due", help="Due ISO date (YYYY-MM-DD) or datetime")
    add_td.add_argument("--description", help="To-do description")
    add_td.add_argument(
        "--status",
        choices=[status.value for status in TodoStatus],
        help="To-do status",
    )
    add_td.add_argument("--uid", help="Explicit UID (defaults to generated UUID)")
    add_client_auth_flags(add_td)

    edit_td = subparsers.add_parser(
        "edit-todo", help="Update an existing VTODO by UID with conditional ETag"
    )
    edit_td.add_argument("url", help="Target calendar collection URL")
    edit_td.add_argument("--uid", required=True, help="Target VTODO UID")
    edit_td.add_argument("--summary", help="Updated to-do summary")
    edit_td.add_argument("--due", help="Updated due ISO date or datetime")
    edit_td.add_argument("--description", help="Updated to-do description")
    edit_td.add_argument(
        "--status",
        choices=[status.value for status in TodoStatus],
        help="Updated to-do status",
    )
    edit_td.add_argument(
        "--recurrence-id", help="RECURRENCE-ID for single-instance edit"
    )
    add_client_auth_flags(edit_td)

    del_td = subparsers.add_parser(
        "delete-todo", help="Delete a VTODO (or recurrence instance) by UID"
    )
    del_td.add_argument("url", help="Target calendar collection URL")
    del_td.add_argument("--uid", required=True, help="Target VTODO UID")
    del_td.add_argument(
        "--recurrence-id", help="RECURRENCE-ID to exclude a single occurrence"
    )
    add_client_auth_flags(del_td)

    list_jn = subparsers.add_parser("list-journals", help="List VJOURNAL items")
    list_jn.add_argument("url", help="Target calendar collection URL")
    list_jn.add_argument(
        "--start",
        help="Range start ISO date or timezone-aware datetime (e.g. 2026-07-21T00:00:00Z)",
    )
    list_jn.add_argument(
        "--end",
        help="Range end ISO date or timezone-aware datetime (e.g. 2026-07-22T00:00:00Z)",
    )
    add_client_auth_flags(list_jn)

    add_jn = subparsers.add_parser(
        "add-journal", help="Create a VJOURNAL with UID, DTSTAMP, and If-None-Match: *"
    )
    add_jn.add_argument("url", help="Target calendar collection URL")
    add_jn.add_argument(
        "--file",
        type=Path,
        help="Read a single VJOURNAL from a local .ics file instead of --summary",
    )
    add_jn.add_argument("--summary", help="Journal summary/title")
    add_jn.add_argument("--start", help="Start ISO date (YYYY-MM-DD) or datetime")
    add_jn.add_argument("--description", help="Journal description")
    add_jn.add_argument(
        "--status",
        choices=[status.value for status in JournalStatus],
        help="Journal status",
    )
    add_jn.add_argument("--uid", help="Explicit UID (defaults to generated UUID)")
    add_client_auth_flags(add_jn)

    edit_jn = subparsers.add_parser(
        "edit-journal", help="Update an existing VJOURNAL by UID with conditional ETag"
    )
    edit_jn.add_argument("url", help="Target calendar collection URL")
    edit_jn.add_argument("--uid", required=True, help="Target VJOURNAL UID")
    edit_jn.add_argument("--summary", help="Updated journal summary")
    edit_jn.add_argument("--start", help="Updated start ISO date or datetime")
    edit_jn.add_argument("--description", help="Updated journal description")
    edit_jn.add_argument(
        "--status",
        choices=[status.value for status in JournalStatus],
        help="Updated journal status",
    )
    edit_jn.add_argument(
        "--recurrence-id", help="RECURRENCE-ID for single-instance edit"
    )
    add_client_auth_flags(edit_jn)

    del_jn = subparsers.add_parser(
        "delete-journal", help="Delete a VJOURNAL (or recurrence instance) by UID"
    )
    del_jn.add_argument("url", help="Target calendar collection URL")
    del_jn.add_argument("--uid", required=True, help="Target VJOURNAL UID")
    del_jn.add_argument(
        "--recurrence-id", help="RECURRENCE-ID to exclude a single occurrence"
    )
    add_client_auth_flags(del_jn)


def _parse_date_or_datetime(raw: str) -> date | datetime:
    """Parse an ISO 8601 date (`YYYY-MM-DD` / `YYYYMMDD`) or datetime string."""
    value = raw.strip()
    if "T" not in value and "t" not in value and " " not in value:
        return date.fromisoformat(value)
    return datetime.fromisoformat(value)


def _parse_range_datetime(raw: str | None) -> datetime | None:
    """Parse an optional range boundary into a datetime (dates become midnight UTC)."""
    if raw is None:
        return None
    parsed = _parse_date_or_datetime(raw)
    if isinstance(parsed, datetime):
        return parsed
    return datetime(parsed.year, parsed.month, parsed.day, tzinfo=UTC)


def _safe_one_line(text: str | None) -> str:
    """Escape CR/LF so untrusted summary values stay on a single output line."""
    if not text:
        return "(no summary)"
    return text.replace("\r", r"\r").replace("\n", r"\n")


def _build_event_fields(args: argparse.Namespace) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    if args.summary is not None:
        fields["summary"] = args.summary
    if args.start is not None:
        fields["dtstart"] = _parse_date_or_datetime(args.start)
    if args.end is not None:
        fields["dtend"] = _parse_date_or_datetime(args.end)
    if args.description is not None:
        fields["description"] = args.description
    if args.location is not None:
        fields["location"] = args.location
    if args.rrule is not None:
        fields["rrule"] = Recur.from_rrule(args.rrule)
    return fields


def _build_todo_fields(args: argparse.Namespace) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    if args.summary is not None:
        fields["summary"] = args.summary
    if args.due is not None:
        fields["due"] = _parse_date_or_datetime(args.due)
    if args.description is not None:
        fields["description"] = args.description
    if args.status is not None:
        fields["status"] = TodoStatus(args.status)
    return fields


def _build_journal_fields(args: argparse.Namespace) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    if args.summary is not None:
        fields["summary"] = args.summary
    if args.start is not None:
        fields["dtstart"] = _parse_date_or_datetime(args.start)
    if args.description is not None:
        fields["description"] = args.description
    if args.status is not None:
        fields["status"] = JournalStatus(args.status)
    return fields


async def _list_events(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    items = await cal.list_events(
        start=_parse_range_datetime(args.start),
        end=_parse_range_datetime(args.end),
    )
    print(f"Events in {cal.collection_url}:")
    if not items:
        print("  (no events)")
    for entry in items:
        ev = entry.item
        span = f"{ev.dtstart} -> {ev.dtend}" if ev.dtend else str(ev.dtstart)
        print(
            f"  - [{ev.uid}] {_safe_one_line(ev.summary)} ({span}) "
            f"[etag: {format_etag(entry.etag)}]"
        )
    return 0


def _load_single_component[T](
    file_path: Path, select: Callable[[Calendar], Sequence[T]], label: str
) -> T:
    """Read a local `.ics` file and return its single `VEVENT`, `VTODO`, or `VJOURNAL` component."""
    try:
        ics_content = file_path.read_text(encoding="utf-8")
    except FileNotFoundError as err:
        raise ValueError(f"File '{file_path}' does not exist.") from err
    except (OSError, UnicodeDecodeError) as err:
        raise ValueError(f"Error reading '{file_path}': {err}") from err
    calendar = IcsCalendarStream.calendar_from_ics(ics_content)
    items = select(calendar)
    if len(items) != 1:
        raise ValueError(
            f"Expected exactly 1 {label} in '{file_path}', found {len(items)}."
        )
    return items[0]


async def _add_event(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    fields = _build_event_fields(args)
    if args.file is not None:
        if fields:
            raise ValueError(
                "--file cannot be combined with --summary, --start, --end, --description, --location, or --rrule."
            )
        event = _load_single_component(args.file, lambda c: c.events, "VEVENT")
        if args.uid is not None:
            event = event.model_copy(update={"uid": args.uid})
    else:
        if args.summary is None or args.start is None:
            raise ValueError(
                "--summary and --start are required unless --file is provided."
            )
        if args.uid is not None:
            fields["uid"] = args.uid
        event = Event(**fields)
    created = await cal.add_event(event)
    print(
        f"Created event {created.item.uid} at {created.href} "
        f"(ETag: {format_etag(created.etag)})"
    )
    return 0


async def _edit_event(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    fields = _build_event_fields(args)
    if not fields:
        raise ValueError(
            "Provide at least one field to update (--summary, --start, --end, --description, --location, or --rrule)."
        )
    updated = await cal.edit_event(
        args.uid,
        Event(**fields),
        recurrence_id=args.recurrence_id,
    )
    print(
        f"Updated event {updated.item.uid} at {updated.href} "
        f"(ETag: {format_etag(updated.etag)})"
    )
    return 0


async def _delete_event(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    await cal.delete_event(args.uid, recurrence_id=args.recurrence_id)
    print(f"Deleted event {args.uid}")
    return 0


async def _list_todos(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    items = await cal.list_todos(
        start=_parse_range_datetime(args.start),
        end=_parse_range_datetime(args.end),
    )
    print(f"Todos in {cal.collection_url}:")
    if not items:
        print("  (no todos)")
    for entry in items:
        td = entry.item
        status = td.status.value if td.status is not None else "UNSET"
        due = f", due={td.due}" if td.due is not None else ""
        print(
            f"  - [{td.uid}] {_safe_one_line(td.summary)} ({status}{due}) "
            f"[etag: {format_etag(entry.etag)}]"
        )
    return 0


async def _add_todo(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    fields = _build_todo_fields(args)
    if args.file is not None:
        if fields:
            raise ValueError(
                "--file cannot be combined with --summary, --due, --description, or --status."
            )
        todo = _load_single_component(args.file, lambda c: c.todos, "VTODO")
        if args.uid is not None:
            todo = todo.model_copy(update={"uid": args.uid})
    else:
        if args.summary is None:
            raise ValueError("--summary is required unless --file is provided.")
        if args.uid is not None:
            fields["uid"] = args.uid
        todo = Todo(**fields)
    created = await cal.add_todo(todo)
    print(
        f"Created todo {created.item.uid} at {created.href} "
        f"(ETag: {format_etag(created.etag)})"
    )
    return 0


async def _edit_todo(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    fields = _build_todo_fields(args)
    if not fields:
        raise ValueError(
            "Provide at least one field to update (--summary, --due, --description, or --status)."
        )
    updated = await cal.edit_todo(
        args.uid,
        Todo(**fields),
        recurrence_id=args.recurrence_id,
    )
    print(
        f"Updated todo {updated.item.uid} at {updated.href} "
        f"(ETag: {format_etag(updated.etag)})"
    )
    return 0


async def _delete_todo(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    await cal.delete_todo(args.uid, recurrence_id=args.recurrence_id)
    print(f"Deleted todo {args.uid}")
    return 0


async def _list_journals(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    items = await cal.list_journals(
        start=_parse_range_datetime(args.start),
        end=_parse_range_datetime(args.end),
    )
    print(f"Journals in {cal.collection_url}:")
    if not items:
        print("  (no journals)")
    for entry in items:
        jn = entry.item
        status = jn.status.value if jn.status is not None else "UNSET"
        start = f", start={jn.dtstart}" if jn.dtstart is not None else ""
        print(
            f"  - [{jn.uid}] {_safe_one_line(jn.summary)} ({status}{start}) "
            f"[etag: {format_etag(entry.etag)}]"
        )
    return 0


async def _add_journal(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    fields = _build_journal_fields(args)
    if args.file is not None:
        if fields:
            raise ValueError(
                "--file cannot be combined with --summary, --start, --description, or --status."
            )
        journal = _load_single_component(args.file, lambda c: c.journal, "VJOURNAL")
        if args.uid is not None:
            journal = journal.model_copy(update={"uid": args.uid})
    else:
        if args.summary is None:
            raise ValueError("--summary is required unless --file is provided.")
        if args.uid is not None:
            fields["uid"] = args.uid
        journal = Journal(**fields)
    created = await cal.add_journal(journal)
    print(
        f"Created journal {created.item.uid} at {created.href} "
        f"(ETag: {format_etag(created.etag)})"
    )
    return 0


async def _edit_journal(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    fields = _build_journal_fields(args)
    if not fields:
        raise ValueError(
            "Provide at least one field to update (--summary, --start, --description, or --status)."
        )
    updated = await cal.edit_journal(
        args.uid,
        Journal(**fields),
        recurrence_id=args.recurrence_id,
    )
    print(
        f"Updated journal {updated.item.uid} at {updated.href} "
        f"(ETag: {format_etag(updated.etag)})"
    )
    return 0


async def _delete_journal(cal: CalDavCalendar, args: argparse.Namespace) -> int:
    await cal.delete_journal(args.uid, recurrence_id=args.recurrence_id)
    print(f"Deleted journal {args.uid}")
    return 0


_CALENDAR_HANDLERS: dict[
    str, Callable[[CalDavCalendar, argparse.Namespace], Awaitable[int]]
] = {
    "list-events": _list_events,
    "add-event": _add_event,
    "edit-event": _edit_event,
    "delete-event": _delete_event,
    "list-todos": _list_todos,
    "add-todo": _add_todo,
    "edit-todo": _edit_todo,
    "delete-todo": _delete_todo,
    "list-journals": _list_journals,
    "add-journal": _add_journal,
    "edit-journal": _edit_journal,
    "delete-journal": _delete_journal,
}


async def run_calendar_async(args: argparse.Namespace) -> int:
    """Async handler executing high-level `calendar` subcommands via `CalDavCalendar`."""
    handler = _CALENDAR_HANDLERS.get(args.calendar_action)
    if handler is None:
        subparser = getattr(args, "_subparser", None)
        if isinstance(subparser, argparse.ArgumentParser):
            subparser.print_help(sys.stderr)
        print("Error: Missing calendar action. Use --help for usage.", file=sys.stderr)
        return 1

    try:
        auth = resolve_client_auth(args)
        async with CalDavClient(auth=auth) as client:
            calendar = CalDavCalendar(client, args.url)
            return await handler(calendar, args)
    except CalDavAuthError as err:
        print_client_auth_error(err)
        return 1
    except (
        CalDavError,
        CalendarError,
        aiohttp.ClientError,
        OSError,
        ValueError,
    ) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1
