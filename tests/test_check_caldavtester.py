"""Offline unit tests for `script/check-caldavtester`."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Protocol, cast
from unittest.mock import patch

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "script" / "check-caldavtester"
BASELINE_PATH = REPO_ROOT / "tests" / "caldavtester_baseline.json"


class _RunnerModule(Protocol):
    DEFAULT_SUITES: tuple[str, ...]
    PINNED_COMMIT: str

    def apply_py3_patches(self, cdt_dir: Path) -> None: ...
    def render_serverinfo(self, template: str, *, port: int) -> str: ...
    def parse_jsondump_results(
        self, raw_stdout: str, *, requested_suite: str
    ) -> Any: ...
    def compare_baseline(
        self, results: dict[str, Any], baseline: dict[str, Any]
    ) -> tuple[list[str], list[str]]: ...
    async def create_seeded_app(self) -> web.Application: ...
    def main(self, argv: list[str] | None = None) -> int: ...


def _load_runner() -> _RunnerModule:
    loader = importlib.machinery.SourceFileLoader(
        "check_caldavtester", str(SCRIPT_PATH)
    )
    spec = importlib.util.spec_from_loader("check_caldavtester", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    loader.exec_module(module)
    return cast(_RunnerModule, module)


RUNNER = _load_runner()
BASELINE_DATA = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
PINNED_COMMIT: str = BASELINE_DATA["caldavtester_commit"]

_FAKE_SERVERINFO_TEMPLATE = """<?xml version="1.0"?>
<serverinfo>
  <host>{hostname}</host>
  <nonsslport>{nonsslport}</nonsslport>
  <sslport>{sslport}</sslport>
  <authtype>{authtype}</authtype>
  <waitcount>120</waitcount>
  <waitdelay>0.25</waitdelay>
  <waitsuccess>30</waitsuccess>
  <features>
    <feature>Extended MKCOL</feature>
    <feature>caldav</feature>
  </features>
  <substitutions>
    <substitution>
      <key>$calendarhome%d:</key>
      <value>$calendars_uids:$userguid%d:</value>
    </substitution>
    <substitution>
      <key>$principaluri%d:</key>
      <value>$principals_uids:$userguid%d:/</value>
    </substitution>
  </substitutions>
</serverinfo>
"""

_FAKE_FILES: dict[str, str] = {
    "src/manager.py": 'm = __import__("observers." + observer_name)\n',
    "src/httpshandler.py": (
        'for attrname in ("PROTOCOL_TLSv1", "PROTOCOL_SSLv3", "PROTOCOL_SSLv23"):\n'
    ),
    "src/caldavtest.py": (
        "import rfc822\n"
        "def record(self, str):\n"
        "    self.requestData += str\n"
        "def send(http, method, quri, data, headers, response):\n"
        "    http.request(method, quri, data, headers)\n"
        "    respdata = response.read()\n"
        "    return response.status / 100\n"
    ),
    "src/request.py": (
        'basicauth = base64.encodestring(basicauth).encode("utf-8")\n'
        'fd = open(self.data.nextpath if hasattr(self.data, "nextpath") else self.getFilePath(), "r")\n'
    ),
    "src/serverinfo.py": "if key and value:\n    pass\n",
    "verifiers/calendarDataMatch.py": (
        "from pycalendar.icalendar.calendar import Calendar\n"
    ),
    "verifiers/freeBusy.py": ("from pycalendar.exceptions import InvalidData\n"),
    "verifiers/propfindItems.py": (
        "value = tostring(tree.getroot())\n"
        "temp = tostring(p)\nvalue += temp\nh = response.msg.getheaders('ETag')\n"
        "children = node.getchildren()\nitems = node.getiterator('x')\n"
    ),
    "verifiers/statusCode.py": "ok = (response.status / 100) == 2\n",
    "scripts/server/serverinfo-template.xml": _FAKE_SERVERINFO_TEMPLATE,
    "Resource/.keep": "",
}


def _create_fake_checkout(root: Path, *, testcaldav_body: str) -> Path:
    checkout = root / "caldavtester"
    for rel_path, content in _FAKE_FILES.items():
        target = checkout / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    (checkout / "testcaldav.py").write_text(testcaldav_body, encoding="utf-8")
    return checkout


def _create_fake_fissix(root: Path) -> Path:
    pkg = root / "fake_site" / "fissix"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "__main__.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    return root / "fake_site"


def _make_results_map(suites: dict[str, dict[str, int]]) -> dict[str, Any]:
    return {
        name: RUNNER.parse_jsondump_results(
            json.dumps(_suite_payload(name, **counts)),
            requested_suite=name,
        )
        for name, counts in suites.items()
    }


def _suite_payload(
    name: str, *, ok: int = 1, failed: int = 0, error: int = 0, ignored: int = 0
) -> list[dict[str, object]]:
    tests = (
        [{"name": f"ok-{i}", "result": 0} for i in range(ok)]
        + [{"name": f"fail-{i}", "result": 1} for i in range(failed)]
        + [{"name": f"err-{i}", "result": 2} for i in range(error)]
        + [{"name": f"ign-{i}", "result": 3} for i in range(ignored)]
    )
    return [
        {
            "name": name,
            "result": None,
            "details": "",
            "tests": [{"name": "s", "result": None, "tests": tests}],
        }
    ]


def _run_cli(
    args: list[str], *, fake_site: Path | None = None
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    parts = [str(REPO_ROOT)]
    if fake_site is not None:
        parts.insert(0, str(fake_site))
    if existing_pp:
        parts.append(existing_pp)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        cwd=REPO_ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )


def test_baseline_matches_default_suites() -> None:
    """Keep `tests/caldavtester_baseline.json` aligned with runner defaults."""
    assert RUNNER.PINNED_COMMIT == PINNED_COMMIT
    assert set(RUNNER.DEFAULT_SUITES) == set(BASELINE_DATA["suites"])


def test_apply_py3_patches_transforms_targets(tmp_path: Path) -> None:
    """Apply Python 3 compatibility transforms cleanly across copied files."""
    checkout = _create_fake_checkout(tmp_path, testcaldav_body="")
    RUNNER.apply_py3_patches(checkout)

    assert "src.observers." in (checkout / "src" / "manager.py").read_text("utf-8")
    assert "PROTOCOL_TLS_CLIENT" in (checkout / "src" / "httpshandler.py").read_text(
        "utf-8"
    )
    caldavtest_src = (checkout / "src" / "caldavtest.py").read_text("utf-8")
    assert "import email.utils as rfc822" in caldavtest_src
    assert 'errors="surrogateescape"' in caldavtest_src
    assert "response.status // 100" in caldavtest_src

    request_src = (checkout / "src" / "request.py").read_text("utf-8")
    assert (
        'base64.encodebytes(basicauth.encode("utf-8")).decode("ascii")' in request_src
    )
    assert 'encoding="utf-8", errors="surrogateescape"' in request_src

    assert "if key and value is not None:" in (
        checkout / "src" / "serverinfo.py"
    ).read_text("utf-8")
    propfind_src = (checkout / "verifiers" / "propfindItems.py").read_text("utf-8")
    assert 'tostring(tree.getroot(), encoding="unicode")' in propfind_src
    assert 'tostring(p, encoding="unicode")' in propfind_src
    assert "response.msg.get_all('ETag', [])" in propfind_src
    assert ".getchildren()" not in propfind_src
    assert ".iter('x')" in propfind_src
    assert "response.status // 100" in (
        checkout / "verifiers" / "statusCode.py"
    ).read_text("utf-8")
    cal_match_src = (checkout / "verifiers" / "calendarDataMatch.py").read_text("utf-8")
    assert "from ical.parsing.component import parse_content" in cal_match_src
    assert "pycalendar" not in cal_match_src
    free_busy_src = (checkout / "verifiers" / "freeBusy.py").read_text("utf-8")
    assert "from ical.parsing.component import parse_content" in free_busy_src
    assert "pycalendar" not in free_busy_src


@pytest.mark.parametrize(
    "missing_file", ["verifiers/calendarDataMatch.py", "verifiers/freeBusy.py"]
)
def test_apply_py3_patches_missing_verifier_marker_fails_loudly(
    tmp_path: Path, missing_file: str
) -> None:
    """Abort if an upstream verifier patch marker disappears."""
    checkout = _create_fake_checkout(tmp_path, testcaldav_body="")
    (checkout / missing_file).write_text("# drifted\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match=missing_file):
        RUNNER.apply_py3_patches(checkout)


def _load_patched_verifier(tmp_path: Path, name: str) -> Any:
    checkout = _create_fake_checkout(tmp_path, testcaldav_body="")
    RUNNER.apply_py3_patches(checkout)
    verifier_path = checkout / "verifiers" / f"{name}.py"
    mod_name = f"patched_verifier_{name}"
    spec = importlib.util.spec_from_file_location(mod_name, verifier_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.Verifier()


class _FakeServerInfo:
    def __init__(self, features: tuple[str, ...] = ()) -> None:
        self.features = features
        self.calendardatafilters: list[str] = []

    def subs(self, text: str) -> str:
        return text

    def extrasubs(self, text: str) -> str:
        return text


class _FakeManager:
    def __init__(self, features: tuple[str, ...] = ()) -> None:
        self.data_dir = ""
        self.server_info = _FakeServerInfo(features)


class _FakeResponse:
    def __init__(self, status: int) -> None:
        self.status = status


def test_patched_calendar_data_match_compares_semantically(tmp_path: Path) -> None:
    """Match equivalent iCalendar data across folding, CRLF, and ordering while rejecting real diffs."""
    verifier = _load_patched_verifier(tmp_path, "calendarDataMatch")
    expected = (
        "BEGIN:VCALENDAR\n"
        "VERSION:2.0\n"
        "BEGIN:VTIMEZONE\n"
        "TZID:UTC\n"
        "END:VTIMEZONE\n"
        "BEGIN:VEVENT\n"
        "SUMMARY:Hello World Event\n"
        "UID:urn:x-uid:abc-123\n"
        "ATTENDEE;CN=Alice;EMAIL=alice@example.com:mailto:alice@example.com\n"
        "END:VEVENT\n"
        "END:VCALENDAR\n"
    )
    actual_same = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VEVENT\r\n"
        "ATTENDEE;EMAIL=alice@example.com;CN=Alice:mailto:alice@example.com\r\n"
        "UID:urn:uuid:abc-123\r\n"
        "SUMMARY:Hello\r\n"
        "  World Event\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    ok, msg = verifier.verify(
        _FakeManager(features=("timezones-by-reference",)),
        "/cal/1.ics",
        _FakeResponse(200),
        actual_same,
        {"data": [expected]},
    )
    assert ok is True, msg

    actual_diff = actual_same.replace("Hello\r\n  World Event", "Different Summary")
    ok_diff, msg_diff = verifier.verify(
        _FakeManager(features=("timezones-by-reference",)),
        "/cal/1.ics",
        _FakeResponse(200),
        actual_diff,
        {"data": [expected]},
    )
    assert ok_diff is False
    assert "does not exactly match" in msg_diff

    # Exact `urn:x-uid:` round-trip must also match (not fail from eager rewrite).
    actual_xuid = actual_same.replace("urn:uuid:abc-123", "urn:x-uid:abc-123")
    ok_xuid, msg_xuid = verifier.verify(
        _FakeManager(features=("timezones-by-reference",)),
        "/cal/1.ics",
        _FakeResponse(200),
        actual_xuid,
        {"data": [expected]},
    )
    assert ok_xuid is True, msg_xuid


def test_patched_calendar_data_match_applies_filters_and_dotimezones(
    tmp_path: Path,
) -> None:
    """Apply PROP:PARAM, PROP=VAL, !negation filters, and list-valued doTimezones."""
    verifier = _load_patched_verifier(tmp_path, "calendarDataMatch")
    expected = (
        "BEGIN:VCALENDAR\n"
        "VERSION:2.0\n"
        "BEGIN:VTIMEZONE\n"
        "TZID:UTC\n"
        "END:VTIMEZONE\n"
        "BEGIN:VEVENT\n"
        "UID:1\n"
        "SUMMARY:Drop me\n"
        "ATTENDEE;CN=Alice;ROLE=REQ-PARTICIPANT:mailto:alice@example.com\n"
        "END:VEVENT\n"
        "END:VCALENDAR\n"
    )
    actual = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VTIMEZONE\r\n"
        "TZID:UTC\r\n"
        "END:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:1\r\n"
        "ATTENDEE;CN=Alice:mailto:alice@example.com\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    ok, msg = verifier.verify(
        _FakeManager(features=("timezones-by-reference",)),
        "/cal/1.ics",
        _FakeResponse(200),
        actual,
        {
            "data": [expected],
            "filter": [
                "ATTENDEE:ROLE",
                "SUMMARY=Drop me",
                "UID",
                "!UID",
            ],
            "doTimezones": ["true"],
        },
    )
    assert ok is True, msg

    # With doTimezones=["true"], removing VTIMEZONE from actual must fail.
    actual_no_tz = actual.replace(
        "BEGIN:VTIMEZONE\r\nTZID:UTC\r\nEND:VTIMEZONE\r\n", ""
    )
    ok_tz, _ = verifier.verify(
        _FakeManager(features=("timezones-by-reference",)),
        "/cal/1.ics",
        _FakeResponse(200),
        actual_no_tz,
        {
            "data": [expected],
            "filter": ["ATTENDEE:ROLE", "SUMMARY=Drop me"],
            "doTimezones": ["true"],
        },
    )
    assert ok_tz is False


def test_patched_free_busy_verifier_checks_period_sets(tmp_path: Path) -> None:
    """Verify exact FREEBUSY period sets across FBTYPE groups and duration formatting."""
    verifier = _load_patched_verifier(tmp_path, "freeBusy")
    body = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VFREEBUSY\r\n"
        "FREEBUSY:20270101T150000Z/PT1H\r\n"
        "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20270101T130000Z/20270101T150000Z\r\n"
        "FREEBUSY;FBTYPE=BUSY-TENTATIVE:20270101T170000Z/PT30M\r\n"
        "END:VFREEBUSY\r\n"
        "END:VCALENDAR\r\n"
    )
    ok, msg = verifier.verify(
        _FakeManager(),
        "/cal/",
        _FakeResponse(200),
        body,
        {
            "busy": ["20270101T150000Z/20270101T160000Z"],
            "unavailable": ["20270101T130000Z/20270101T150000Z"],
            "tentative": ["20270101T170000Z/20270101T173000Z"],
        },
    )
    assert ok is True, msg

    ok_dur, msg_dur = verifier.verify(
        _FakeManager(),
        "/cal/",
        _FakeResponse(200),
        body,
        {
            "duration": ["yes"],
            "busy": ["20270101T150000Z/PT1H"],
            "unavailable": ["20270101T130000Z/PT2H"],
            "tentative": ["20270101T170000Z/PT30M"],
        },
    )
    assert ok_dur is True, msg_dur

    ok_bad, msg_bad = verifier.verify(
        _FakeManager(),
        "/cal/",
        _FakeResponse(200),
        body,
        {"busy": ["20270101T150000Z/20270101T160000Z"]},
    )
    assert ok_bad is False
    assert "Period list sizes do not match" in msg_bad

    naive_body = body.replace("20270101T150000Z/PT1H", "20270101T150000/PT1H")
    ok_naive, msg_naive = verifier.verify(
        _FakeManager(),
        "/cal/",
        _FakeResponse(200),
        naive_body,
        {
            "busy": ["20270101T150000Z/20270101T160000Z"],
            "unavailable": ["20270101T130000Z/20270101T150000Z"],
            "tentative": ["20270101T170000Z/20270101T173000Z"],
        },
    )
    assert ok_naive is False
    assert "must be UTC" in msg_naive


def test_apply_py3_patches_missing_target_fails_loudly(tmp_path: Path) -> None:
    """Abort if an upstream Python 3 patch target disappears."""
    checkout = _create_fake_checkout(tmp_path, testcaldav_body="")
    (checkout / "src" / "serverinfo.py").write_text("# drifted\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="src/serverinfo.py"):
        RUNNER.apply_py3_patches(checkout)


def test_render_serverinfo_adapts_features_and_paths() -> None:
    """Render nested-home `serverinfo.xml` without `Extended MKCOL`."""
    rendered = RUNNER.render_serverinfo(_FAKE_SERVERINFO_TEMPLATE, port=8765)
    assert "<nonsslport>8765</nonsslport>" in rendered
    assert "<sslport>8765</sslport>" in rendered
    assert "<authtype>basic</authtype>" in rendered
    assert "Extended MKCOL" not in rendered
    assert "<feature>caldav</feature>" in rendered
    assert "<value>$calendars_users:$userid%d:</value>" in rendered
    assert "<value>$principals_users:$userid%d:/</value>" in rendered


async def test_create_seeded_app_provisions_isolated_nested_homes() -> None:
    """Seed per-user nested homes with owner ACLs that isolate users and allow MKCALENDAR."""
    app = await RUNNER.create_seeded_app()
    users = ("user01", "user02", "user03", "testadmin")
    propfind_hdr = {"Depth": "0", "Content-Type": "application/xml"}
    propfind_body = (
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
    )
    async with TestClient(TestServer(app)) as client:
        for user in users:
            auth_hdr = {"Authorization": aiohttp.encode_basic_auth(user, user)}
            other = users[(users.index(user) + 1) % len(users)]
            own_home = f"/calendars/users/{user}/"
            other_home = f"/calendars/users/{other}/"
            for path, expected in (
                (own_home, 207),
                (f"{own_home}calendar/", 207),
                (f"{own_home}tasks/", 207),
                (other_home, 403),
                (f"{other_home}calendar/", 403),
                (f"{other_home}tasks/", 403),
            ):
                resp = await client.request(
                    "PROPFIND",
                    path,
                    headers={**auth_hdr, **propfind_hdr},
                    data=propfind_body,
                )
                assert resp.status == expected, f"{user} PROPFIND {path}"
        user02_hdr = {"Authorization": aiohttp.encode_basic_auth("user02", "user02")}
        user01_hdr = {"Authorization": aiohttp.encode_basic_auth("user01", "user01")}
        mkcal_resp = await client.request(
            "MKCALENDAR",
            "/calendars/users/user02/visibletouser01/",
            headers=user02_hdr,
        )
        assert mkcal_resp.status == 201

        # Newly created collections/resources under user02's home belong to user02
        # (protected ACE), so ACL updates omitting user02 do not lock user02 out
        # and new resources do not fall back to the router-wide user01 owner_href.
        acl_resp = await client.request(
            "ACL",
            "/calendars/users/user02/visibletouser01/",
            headers={**user02_hdr, "Content-Type": "text/xml; charset=utf-8"},
            data=(
                b'<D:acl xmlns:D="DAV:"><D:ace>'
                b"<D:principal><D:href>/principals/users/user01/</D:href></D:principal>"
                b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
                b"</D:ace></D:acl>"
            ),
        )
        assert acl_resp.status == 200
        event_ics = (
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            b"BEGIN:VEVENT\r\nUID:ev-u2-1\r\nDTSTAMP:20270101T000000Z\r\n"
            b"DTSTART:20270101T080000Z\r\nDTEND:20270101T090000Z\r\n"
            b"END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        put_u2 = await client.put(
            "/calendars/users/user02/visibletouser01/hidden1.ics",
            headers={**user02_hdr, "Content-Type": "text/calendar; charset=utf-8"},
            data=event_ics,
        )
        assert put_u2.status == 201
        get_u1 = await client.get(
            "/calendars/users/user02/visibletouser01/hidden1.ics",
            headers=user01_hdr,
        )
        assert get_u1.status == 403
        # COPY overwrite clears the destination ACL and emits created=False;
        # the observer must re-seed user02's owner ACE instead of falling back to user01.
        src_ics = event_ics.replace(b"END:VEVENT", b"SUMMARY:Copied\r\nEND:VEVENT")
        put_src = await client.put(
            "/calendars/users/user02/calendar/src.ics",
            headers={**user02_hdr, "Content-Type": "text/calendar; charset=utf-8"},
            data=src_ics,
        )
        assert put_src.status == 201
        copy_resp = await client.request(
            "COPY",
            "/calendars/users/user02/calendar/src.ics",
            headers={
                **user02_hdr,
                "Destination": str(
                    client.make_url(
                        "/calendars/users/user02/visibletouser01/hidden1.ics"
                    )
                ),
                "Overwrite": "T",
            },
        )
        assert copy_resp.status == 204
        get_u1_after_copy = await client.get(
            "/calendars/users/user02/visibletouser01/hidden1.ics",
            headers=user01_hdr,
        )
        assert get_u1_after_copy.status == 403

        # Seeded default calendar accepts VFREEBUSY so CalDAV/reports.xml can run.
        vfb_resp = await client.put(
            "/calendars/users/user01/calendar/fb.ics",
            headers={**user01_hdr, "Content-Type": "text/calendar; charset=utf-8"},
            data=(
                b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
                b"BEGIN:VFREEBUSY\r\nUID:fb-1\r\nDTSTAMP:20270101T000000Z\r\n"
                b"DTSTART:20270101T080000Z\r\nDTEND:20270101T090000Z\r\n"
                b"END:VFREEBUSY\r\nEND:VCALENDAR\r\n"
            ),
        )
        assert vfb_resp.status == 201


def test_parse_jsondump_results_collects_file_errors_and_ignores_bools() -> None:
    """Count file-level error details and ignore boolean values in result fields."""
    payload = [
        {"name": "a.xml", "result": 2, "details": "Start items failed", "tests": []},
        {
            "name": "b.xml",
            "result": True,
            "details": "",
            "tests": [
                {"name": "s", "result": 0, "tests": [{"name": "t", "result": 3}]}
            ],
        },
    ]
    res = RUNNER.parse_jsondump_results(
        json.dumps(payload), requested_suite="CalDAV/acl.xml"
    )
    assert (res.ok, res.failed, res.error, res.ignored) == (1, 0, 1, 1)
    assert res.details == "Start items failed"


@pytest.mark.parametrize("raw_stdout", ["", "not-json", "{}"])
def test_parse_jsondump_results_rejects_invalid_output(raw_stdout: str) -> None:
    """Fail loudly on empty, malformed, or non-list JSON output."""
    with pytest.raises(ValueError):
        RUNNER.parse_jsondump_results(raw_stdout, requested_suite="CalDAV/options.xml")


@pytest.mark.parametrize(
    ("suite", "delta", "expected_msg"),
    [
        ("CalDAV/options.xml", {"ok": -1, "failed": 1}, "ok dropped 4 -> 3"),
        ("CalDAV/propfind.xml", {"ignored": -1, "failed": 1}, "failed rose 8 -> 9"),
        ("CalDAV/delete.xml", {"error": 1}, "error rose 0 -> 1"),
    ],
)
def test_compare_baseline_detects_regressions(
    suite: str, delta: dict[str, int], expected_msg: str
) -> None:
    """Flag `ok` drops, `failed` rises, and `error` rises."""
    suites = BASELINE_DATA["suites"]
    results_map = _make_results_map(suites)
    updated = dict(suites[suite])
    for key, change in delta.items():
        updated[key] += change
    results_map[suite] = RUNNER.parse_jsondump_results(
        json.dumps(_suite_payload(suite, **updated)),
        requested_suite=suite,
    )
    regressions, _ = RUNNER.compare_baseline(results_map, BASELINE_DATA)
    assert any(f"{suite}: {expected_msg}" in line for line in regressions)


def test_compare_baseline_detects_missing_suite_and_commit_mismatch() -> None:
    """Flag missing baseline suites and mismatched pinned commits."""
    suites = BASELINE_DATA["suites"]
    results_map = _make_results_map(suites)
    results_map.pop("CalDAV/options.xml")
    regressions, _ = RUNNER.compare_baseline(results_map, BASELINE_DATA)
    assert regressions == ["CalDAV/options.xml: missing from run"]

    bad_base = {"caldavtester_commit": "0" * 40, "suites": suites}
    regressions, _ = RUNNER.compare_baseline(_make_results_map(suites), bad_base)
    assert len(regressions) == 1
    assert "baseline commit mismatch" in regressions[0]


def test_compare_baseline_reports_improvement() -> None:
    """Report improvements without failing when a suite improves."""
    suites = BASELINE_DATA["suites"]
    results_map = _make_results_map(suites)
    updated = dict(suites["CalDAV/well-known.xml"])
    updated["ok"] = 10
    updated["failed"] = 0
    results_map["CalDAV/well-known.xml"] = RUNNER.parse_jsondump_results(
        json.dumps(_suite_payload("CalDAV/well-known.xml", **updated)),
        requested_suite="CalDAV/well-known.xml",
    )
    regressions, improvements = RUNNER.compare_baseline(results_map, BASELINE_DATA)
    assert regressions == []
    assert any("CalDAV/well-known.xml" in line for line in improvements)


def test_main_rejects_invalid_flag_combinations(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reject conflicting baseline flags and partial runs with baseline flags."""
    assert RUNNER.main(["--check-baseline", "--update-baseline"]) == 2
    assert "Cannot combine" in capsys.readouterr().err

    assert RUNNER.main(["--check-baseline", "CalDAV/options.xml"]) == 2
    assert "full default suite set" in capsys.readouterr().err

    assert RUNNER.main(["--update-baseline", "CalDAV/options.xml"]) == 2
    assert "full default suite set" in capsys.readouterr().err


def test_main_rejects_mismatched_git_commit(tmp_path: Path) -> None:
    """Fail loudly when `--caldavtester-dir` points at an unpinned commit."""
    checkout = _create_fake_checkout(tmp_path, testcaldav_body="raise SystemExit(0)\n")
    subprocess.run(["git", "init", str(checkout)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(checkout), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(checkout), "config", "user.name", "Test"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(checkout), "add", "."], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "-C", str(checkout), "commit", "-m", "init"],
        check=True,
        capture_output=True,
    )
    with pytest.raises(RuntimeError, match=PINNED_COMMIT):
        RUNNER.main(["--caldavtester-dir", str(checkout)])


def test_cli_smoke_check_and_update_baseline(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify full CLI invocation and baseline update/check against a fake checkout."""
    subset_names = ("CalDAV/well-known.xml", "CalDAV/options.xml")
    subset_suites = {name: BASELINE_DATA["suites"][name] for name in subset_names}
    results_map = {
        name: _suite_payload(name, **counts) for name, counts in subset_suites.items()
    }
    captured = tmp_path / "rendered_serverinfo.xml"
    encoded = json.dumps(results_map)
    body = (
        "import json, pathlib, sys\n"
        f"RESULTS = {encoded!r}\n"
        f"CAPTURE = pathlib.Path({str(captured)!r})\n"
        "sinfo = sys.argv[sys.argv.index('-s') + 1]\n"
        "CAPTURE.write_text(pathlib.Path(sinfo).read_text(encoding='utf-8'), encoding='utf-8')\n"
        "suite = sys.argv[-1]\n"
        "print(json.dumps(json.loads(RESULTS)[suite]))\n"
    )
    checkout = _create_fake_checkout(tmp_path, testcaldav_body=body)
    fake_site = _create_fake_fissix(tmp_path)
    out_baseline = tmp_path / "out_baseline.json"

    # Subprocess smoke test verifies CLI entry point, fissix, and serverinfo rendering.
    res_cli = _run_cli(
        ["--caldavtester-dir", str(checkout), subset_names[0]],
        fake_site=fake_site,
    )
    assert res_cli.returncode == 0, res_cli.stderr
    assert "Extended MKCOL" not in captured.read_text("utf-8")

    # Exercise --update-baseline and --check-baseline in-process over a 2-suite subset.
    existing_pp = os.environ.get("PYTHONPATH", "")
    new_pp = os.pathsep.join(p for p in (str(fake_site), existing_pp) if p)
    with (
        patch.object(RUNNER, "DEFAULT_SUITES", subset_names),
        patch.object(sys, "path", [str(fake_site), *sys.path]),
        patch.dict(os.environ, {"PYTHONPATH": new_pp}),
    ):
        rc_update = RUNNER.main(
            [
                "--caldavtester-dir",
                str(checkout),
                "--baseline",
                str(out_baseline),
                "--update-baseline",
            ]
        )
        assert rc_update == 0
        assert json.loads(out_baseline.read_text("utf-8")) == {
            **BASELINE_DATA,
            "suites": subset_suites,
        }
        capsys.readouterr()

        rc_check = RUNNER.main(
            [
                "--caldavtester-dir",
                str(checkout),
                "--baseline",
                str(out_baseline),
                "--check-baseline",
            ]
        )
    assert rc_check == 0
    assert (
        "[OK] CalDAVTester results match or exceed baseline." in capsys.readouterr().out
    )
