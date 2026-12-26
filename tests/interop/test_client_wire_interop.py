"""Replay curated HTTP/WebDAV wire transcripts against in-process `CalDavRouter`.

Each JSON file under `tests/interop/fixtures/` models the documented discovery,
metadata, sync, and CRUD wire protocol of a real-world CalDAV client (Apple
Calendar, DAVx5, and Thunderbird). Responses are validated strictly against
exact status codes, unique non-empty `<DAV:href>` strings, RFC 4918/6578
`<DAV:propstat>`/`<DAV:status>` rules, quoted ETags, URI sync-tokens, and
Clark-notation XML tags so namespace or wire-format regressions fail loudly.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from aiohttp.test_utils import TestClient, TestServer
from multidict import CIMultiDictProxy

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, CollectionKind
from icaldav.webdav.store.types import CollectionPath
from icaldav.webdav.xml.namespaces import DAV, qname
from icaldav.xml.namespaces import CALDAV

FIXTURES_DIR = Path(__file__).parent / "fixtures"
FIXTURE_PATHS = sorted(FIXTURES_DIR.glob("*.json"))
if not FIXTURE_PATHS:
    raise RuntimeError(f"No wire interop fixtures found in {FIXTURES_DIR}")

_PLACEHOLDER_RE = re.compile(r"\{\{(\w+)\}\}")
_ETAG_RE = re.compile(r'^(?:W/)?"[^"]*"$')
_SYNC_TOKEN_TAG = qname(DAV, "sync-token")
_STORE_FACTORIES: dict[str, Callable[[], CalendarStore]] = {
    "memory": MemoryStore,
    "sqlite": lambda: SQLiteStore(":memory:"),
}


def _substitute(value: str, captures: dict[str, str]) -> str:
    return _PLACEHOLDER_RE.sub(lambda match: captures[match.group(1)], value)


def _extract_captures(
    step_name: str,
    capture_spec: dict[str, dict[str, str]],
    headers: CIMultiDictProxy[str],
    body_bytes: bytes,
    captures: dict[str, str],
) -> None:
    root: ET.Element | None = None
    for name, spec in capture_spec.items():
        if "header" in spec:
            header_name = spec["header"]
            header_val = headers.get(header_name)
            assert header_val, f"{step_name}: missing header {header_name!r}"
            if header_name.lower() == "etag":
                assert _ETAG_RE.fullmatch(
                    header_val
                ), f"{step_name}: invalid ETag quoting {header_val!r}"
            value = header_val
        elif "xml_text" in spec:
            if root is None:
                root = ET.fromstring(body_bytes)
            tag = spec["xml_text"]
            matches = root.findall(tag)
            assert (
                len(matches) == 1 and matches[0].text
            ), f"{step_name}: expected one direct child {tag!r} with text"
            value = matches[0].text
            if tag == _SYNC_TOKEN_TAG:
                assert urlsplit(
                    value
                ).scheme, f"{step_name}: sync-token must be a URI, got {value!r}"
        else:
            raise ValueError(f"{step_name}: unsupported capture spec {spec!r}")
        if name in captures:
            assert (
                value != captures[name]
            ), f"{step_name}: captured {name!r} did not advance ({value!r})"
        captures[name] = value


def _props_by_status(response_el: ET.Element) -> dict[str, dict[str, ET.Element]]:
    grouped: dict[str, dict[str, ET.Element]] = {}
    for propstat in response_el.findall(qname(DAV, "propstat")):
        statuses = propstat.findall(qname(DAV, "status"))
        assert (
            len(statuses) == 1 and statuses[0].text
        ), "DAV:propstat must contain one non-empty DAV:status"
        props = propstat.findall(qname(DAV, "prop"))
        assert len(props) == 1, "DAV:propstat must contain exactly one DAV:prop"
        bucket = grouped.setdefault(statuses[0].text, {})
        for child in props[0]:
            assert (
                child.tag not in bucket
            ), f"Duplicate property {child.tag} under status {statuses[0].text!r}"
            bucket[child.tag] = child
    return grouped


def _check_prop_values(
    step_name: str,
    href: str,
    ok_props: dict[str, ET.Element],
    rule: dict[str, Any],
    captures: dict[str, str],
) -> None:
    for tag, expected_raw in rule.get("ok_prop_texts", {}).items():
        expected = _substitute(expected_raw, captures)
        assert tag in ok_props, f"{step_name} ({href}): missing 200 prop {tag}"
        assert (
            ok_props[tag].text == expected
        ), f"{step_name} ({href}): {tag} expected {expected!r}, got {ok_props[tag].text!r}"
    for tag, expected_hrefs in rule.get("ok_prop_hrefs", {}).items():
        assert tag in ok_props, f"{step_name} ({href}): missing 200 prop {tag}"
        actual_hrefs = [
            el.text or "" for el in ok_props[tag].findall(qname(DAV, "href"))
        ]
        assert (
            actual_hrefs == expected_hrefs
        ), f"{step_name} ({href}): {tag} hrefs mismatch: {actual_hrefs!r}"


def _check_prop_markers(
    step_name: str,
    href: str,
    ok_props: dict[str, ET.Element],
    missing_props: dict[str, ET.Element],
    rule: dict[str, Any],
) -> None:
    for tag in rule.get("ok_props", ()):
        assert tag in ok_props, f"{step_name} ({href}): expected 200 prop {tag}"
    for tag in rule.get("missing_props", ()):
        assert tag in missing_props, f"{step_name} ({href}): expected 404 prop {tag}"
    if "resourcetype_contains" in rule:
        rt_tag = qname(DAV, "resourcetype")
        assert rt_tag in ok_props, f"{step_name} ({href}): missing resourcetype"
        rt_children = {child.tag for child in ok_props[rt_tag]}
        assert (
            set(rule["resourcetype_contains"]) <= rt_children
        ), f"{step_name} ({href}): resourcetype missing expected tags"
    if "calendar_data_contains" in rule:
        cal_tag = qname(CALDAV, "calendar-data")
        assert cal_tag in ok_props, f"{step_name} ({href}): missing calendar-data"
        cal_text = ok_props[cal_tag].text or ""
        for needle in rule["calendar_data_contains"]:
            assert (
                needle in cal_text
            ), f"{step_name} ({href}): calendar-data missing {needle!r}"


def _check_response_entry(
    step_name: str,
    href: str,
    response_el: ET.Element,
    rule: dict[str, Any],
    captures: dict[str, str],
) -> None:
    grouped = _props_by_status(response_el)
    if "status" in rule:
        assert (
            not grouped
        ), f"{step_name} ({href}): status-only response must not contain DAV:propstat"
        assert (
            response_el.findtext(qname(DAV, "status")) == rule["status"]
        ), f"{step_name} ({href}): unexpected response status"
        return

    assert (
        response_el.find(qname(DAV, "status")) is None
    ), f"{step_name} ({href}): propstat response must not contain DAV:status"
    ok_props = grouped.get("HTTP/1.1 200 OK", {})
    missing_props = grouped.get("HTTP/1.1 404 Not Found", {})
    _check_prop_markers(step_name, href, ok_props, missing_props, rule)
    _check_prop_values(step_name, href, ok_props, rule, captures)


def _check_headers(
    step_name: str,
    expect: dict[str, Any],
    headers: CIMultiDictProxy[str],
    captures: dict[str, str],
) -> None:
    for header_name, expected_raw in expect.get("headers", {}).items():
        expected = _substitute(expected_raw, captures)
        assert headers.get(header_name) == expected, (
            f"{step_name}: header {header_name!r} expected {expected!r}, "
            f"got {headers.get(header_name)!r}"
        )
    for header_name, tokens in expect.get("headers_contain_tokens", {}).items():
        present = {
            tok.strip()
            for raw in headers.getall(header_name, [])
            for tok in raw.split(",")
            if tok.strip()
        }
        assert (
            set(tokens) <= present
        ), f"{step_name}: header {header_name!r} missing token(s) in {present!r}"


def _check_multistatus(
    step_name: str,
    expect: dict[str, Any],
    body_bytes: bytes,
    captures: dict[str, str],
) -> None:
    root = ET.fromstring(body_bytes)
    assert root.tag == qname(
        DAV, "multistatus"
    ), f"{step_name}: expected DAV:multistatus root, got {root.tag}"
    responses = root.findall(qname(DAV, "response"))
    if "xml_response_count" in expect:
        assert len(responses) == expect["xml_response_count"], (
            f"{step_name}: expected {expect['xml_response_count']} responses, "
            f"got {len(responses)}"
        )
    by_href: dict[str, ET.Element] = {}
    for resp in responses:
        href_els = resp.findall(qname(DAV, "href"))
        assert (
            len(href_els) == 1 and href_els[0].text
        ), f"{step_name}: DAV:response must contain one non-empty DAV:href"
        href = href_els[0].text
        assert href not in by_href, f"{step_name}: duplicate DAV:href {href!r}"
        by_href[href] = resp
    for href, rule in expect.get("xml_responses", {}).items():
        assert (
            href in by_href
        ), f"{step_name}: missing response href {href!r} in {sorted(by_href)}"
        _check_response_entry(step_name, href, by_href[href], rule, captures)


def _check_expectation(
    step_name: str,
    expect: dict[str, Any],
    status: int,
    headers: CIMultiDictProxy[str],
    body_bytes: bytes,
    captures: dict[str, str],
) -> None:
    assert status == expect["status"], (
        f"{step_name}: expected HTTP {expect['status']}, got {status}: "
        f"{body_bytes.decode('utf-8', errors='replace')}"
    )
    _check_headers(step_name, expect, headers, captures)
    if "body_contains" in expect:
        body_text = body_bytes.decode("utf-8")
        for needle in expect["body_contains"]:
            assert needle in body_text, f"{step_name}: body missing {needle!r}"
    if "xml_response_count" in expect or "xml_responses" in expect:
        _check_multistatus(step_name, expect, body_bytes, captures)


@asynccontextmanager
async def _caldav_test_client(backend: str) -> AsyncGenerator[TestClient]:
    store = _STORE_FACTORIES[backend]()
    await store.create_collection(
        CollectionPath(path="/work"), kind=CollectionKind.CALENDAR
    )
    app = create_app(store, default_user="user")
    try:
        async with TestClient(TestServer(app)) as client:
            yield client
    finally:
        await store.close()


@pytest.mark.parametrize("backend", ["memory", "sqlite"])
@pytest.mark.parametrize(
    "fixture_path", FIXTURE_PATHS, ids=[p.stem for p in FIXTURE_PATHS]
)
async def test_client_wire_transcript_interop(
    backend: str,
    fixture_path: Path,
) -> None:
    """Recorded-format client wire transcripts replay cleanly against CalDavRouter."""
    transcript = json.loads(fixture_path.read_text(encoding="utf-8"))
    default_headers: dict[str, str] = transcript.get("default_headers", {})
    captures: dict[str, str] = {}

    async with _caldav_test_client(backend) as client:
        for step in transcript["interactions"]:
            req = step["request"]
            merged_headers = {**default_headers, **req.get("headers", {})}
            headers = {
                key: _substitute(val, captures) for key, val in merged_headers.items()
            }
            body = (
                _substitute(req["body"], captures).encode("utf-8")
                if "body" in req
                else None
            )
            async with client.request(
                req["method"],
                req["path"],
                headers=headers,
                data=body,
                allow_redirects=False,
            ) as resp:
                body_bytes = await resp.read()
                _check_expectation(
                    step["name"],
                    step["expect"],
                    resp.status,
                    resp.headers,
                    body_bytes,
                    captures,
                )
                if "capture" in step:
                    _extract_captures(
                        step["name"],
                        step["capture"],
                        resp.headers,
                        body_bytes,
                        captures,
                    )


@pytest.mark.xfail(
    strict=True,
    reason=(
        "RFC 4918 §5.2 SHOULD: collection PROPPATCH currently emits "
        "target.canonical ('/work') instead of '/work/' in <D:href>"
    ),
)
async def test_collection_proppatch_emits_trailing_slash_href() -> None:
    """Collection PROPPATCH on '/work/' SHOULD emit trailing-slash '/work/' in <D:href>."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<A:propertyupdate xmlns:A="DAV:" xmlns:D="http://apple.com/ns/ical/">'
        b"<A:set><A:prop><D:calendar-color>#FF9500FF</D:calendar-color></A:prop></A:set>"
        b"</A:propertyupdate>"
    )
    async with _caldav_test_client("memory") as client:
        async with client.request(
            "PROPPATCH",
            "/work/",
            headers={"Content-Type": "application/xml; charset=utf-8"},
            data=body,
        ) as resp:
            assert resp.status == 207
            root = ET.fromstring(await resp.read())
            href = root.findtext(f".//{qname(DAV, 'href')}")
            assert href == "/work/"
