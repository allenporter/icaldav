"""Live wire compliance suite for `I-SYNC-001` .. `I-SYNC-010` (RFC 6578).

Runs clean-room RFC 6578 invariants against `CalDavRouter` over real HTTP via
the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
"""

from __future__ import annotations

import pytest
from aiohttp import ClientResponseError, web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError, CalDavError
from icaldav.client.sync import CalDavSyncManager, SyncPath
from icaldav.server.router import create_app
from icaldav.store.cache import MemorySyncCache
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.store.types import ResourcePath
from icaldav.webdav.xml.error import build_dav_error_xml
from icaldav.webdav.xml.namespaces import DAV
from icaldav.xml.report import (
    parse_calendar_multiget,
    parse_sync_collection,
    parse_sync_collection_page,
)

from .caldav_bridge import (
    CalDavWireBridge,
    VerbatimMultiStatusEntry,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import (
    BACKENDS,
    ICS_HEADERS,
    XML_HEADERS,
    extract_dav_error_tag,
    user_headers,
)
from .wire_helpers import get_sync_token as _propfind_sync_token
from .wire_helpers import make_ics as _make_ics

_DEAD_PROPPATCH_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:spec">'
    b"<D:set><D:prop><X:note>ok</X:note></D:prop></D:set>"
    b"</D:propertyupdate>"
)
_EXCLUSIVE_LOCK_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:">'
    b"<D:lockscope><D:exclusive/></D:lockscope>"
    b"<D:locktype><D:write/></D:locktype>"
    b"<D:owner><D:href>mailto:alice@example.com</D:href></D:owner>"
    b"</D:lockinfo>"
)


def _grant_bob_acl(*priv_names: str) -> bytes:
    priv_xml = "".join(f"<D:privilege><D:{p}/></D:privilege>" for p in priv_names)
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:acl xmlns:D="DAV:">'
        "<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        "<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        "<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        f"<D:grant>{priv_xml}</D:grant></D:ace>"
        "</D:acl>"
    ).encode()


def _build_sync_body(
    sync_token: str = "",
    *,
    sync_level: str | None = "1",
    limit: int | None = None,
    props_xml: str = "<D:getetag/>",
) -> bytes:
    token_xml = (
        f"<D:sync-token>{sync_token}</D:sync-token>"
        if sync_token
        else "<D:sync-token/>"
    )
    level_xml = (
        f"<D:sync-level>{sync_level}</D:sync-level>" if sync_level is not None else ""
    )
    limit_xml = (
        f"<D:limit><D:nresults>{limit}</D:nresults></D:limit>"
        if limit is not None
        else ""
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:sync-collection xmlns:D="DAV:" '
        'xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:example">'
        f"{token_xml}{level_xml}{limit_xml}"
        f"<D:prop>{props_xml}</D:prop>"
        "</D:sync-collection>"
    ).encode()


def _entry_to_dict(entry: VerbatimMultiStatusEntry) -> dict[str, object]:
    propstat_statuses: list[str | None] = []
    for ps in entry.propstats:
        assert len(ps.statuses) == 1, f"Expected 1 status per propstat: {ps.statuses!r}"
        propstat_statuses.append(ps.statuses[0])
    return {
        "href": entry.href,
        "propstat_count": len(entry.propstats),
        "propstat_statuses": propstat_statuses,
        "direct_statuses": list(entry.statuses),
    }


@pytest.mark.spec_invariant("I-SYNC-001")
async def test_i_sync_001_token_uri_and_propfind_consistency(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-001: sync-collection returns 207 with single valid URI token matching PROPFIND."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A")
        )
    ).status == 201

    pf_tok = await _propfind_sync_token(bridge, "/work/")
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)

    assert (
        evaluate_raw(
            "sync_token_uri_and_property_consistency",
            policy=spec_policy,
            response={
                "status": rep.status,
                "report_sync_tokens": list(ms.sync_tokens),
                "propfind_sync_token": pf_tok,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-002")
async def test_i_sync_002_initial_sync_complete_unique_no_tombstones(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-002: initial sync returns every live member once and zero tombstones."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/b.ics", headers=ICS_HEADERS, body=_make_ics("u-b", "B")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/work/old.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-old", "Old"),
        )
    ).status == 201
    assert (await bridge.request("DELETE", "/work/old.ics")).status in (200, 204)

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)
    changed: list[str] = []
    removed: list[str] = []
    for entry in ms.entries:
        assert entry.href is not None
        if entry.propstats:
            if entry.statuses:
                raise AssertionError(
                    f"Changed entry {entry.href!r} MUST NOT have direct status: {entry.statuses!r}"
                )
            for ps in entry.propstats:
                assert (
                    len(ps.statuses) == 1
                    and parse_http_status_code(ps.statuses[0]) is not None
                )
            changed.append(entry.href)
        elif (
            len(entry.statuses) == 1
            and parse_http_status_code(entry.statuses[0]) == 404
        ):
            removed.append(entry.href)
        else:
            raise AssertionError(f"Malformed sync-collection entry: {entry!r}")

    assert (
        evaluate_raw(
            "sync_initial_complete_unique_no_tombstones",
            policy=spec_policy,
            before={
                "live_hrefs": ["/work/a.ics", "/work/b.ics"],
            },
            response={
                "status": rep.status,
                "changed_hrefs": changed,
                "removed_hrefs": removed,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-003")
async def test_i_sync_003_incremental_delta_wire_shape_and_collapse(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-003: incremental delta uses direct 404 status (no propstat) and collapses multi-changes."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    for name, uid in (
        ("keep.ics", "u-keep"),
        ("mod.ics", "u-mod"),
        ("del.ics", "u-del"),
        ("re.ics", "u-re"),
    ):
        assert (
            await bridge.request(
                "PUT",
                f"/work/{name}",
                headers=ICS_HEADERS,
                body=_make_ics(uid, name),
            )
        ).status == 201

    init_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(),
    )
    assert init_rep.status == 207
    tok1 = parse_multistatus_verbatim(init_rep.body).sync_token
    assert tok1 is not None

    # Mutations after tok1:
    # 1. new.ics created
    assert (
        await bridge.request(
            "PUT",
            "/work/new.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-new", "New"),
        )
    ).status == 201
    # 2. mod.ics modified in place
    assert (
        await bridge.request(
            "PUT",
            "/work/mod.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-mod", "Modified"),
        )
    ).status in (200, 204)
    # 3. del.ics deleted
    assert (await bridge.request("DELETE", "/work/del.ics")).status in (200, 204)
    # 4. re.ics deleted then recreated -> MUST report as changed only (§3.5.1)
    assert (await bridge.request("DELETE", "/work/re.ics")).status in (200, 204)
    assert (
        await bridge.request(
            "PUT",
            "/work/re.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-re", "Recreated"),
        )
    ).status == 201
    # 5. eph.ics created then deleted -> MUST report as removed (§3.5.2)
    assert (
        await bridge.request(
            "PUT",
            "/work/eph.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-eph", "Ephemeral"),
        )
    ).status == 201
    assert (await bridge.request("DELETE", "/work/eph.ics")).status in (200, 204)

    delta_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(tok1),
    )
    assert delta_rep.status == 207
    ms = parse_multistatus_verbatim(delta_rep.body)

    assert (
        evaluate_raw(
            "sync_incremental_delta_wire_shape_and_collapse",
            policy=spec_policy,
            before={
                "expected_changed": [
                    "/work/new.ics",
                    "/work/mod.ics",
                    "/work/re.ics",
                ],
                "expected_removed": ["/work/del.ics", "/work/eph.ics"],
            },
            response={
                "status": delta_rep.status,
                "entries": [_entry_to_dict(e) for e in ms.entries],
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-004")
@pytest.mark.parametrize(
    "bad_token",
    ["https://example.com/bogus-token", "data:,999999"],
    ids=["unrecognized-uri", "future-unissued-token"],
)
async def test_i_sync_004_invalid_sync_token_rejected(
    bridge: CalDavWireBridge,
    bad_token: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-004: invalid/unissued sync-token MUST fail 403/409 with <DAV:valid-sync-token/>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(bad_token),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=spec_policy,
            operation={"kind": "invalid_token"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-004")
async def test_i_sync_004_foreign_collection_sync_token_rejected(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-004: valid sync-token from /other/ sent to /work/ MUST fail with DAV:valid-sync-token."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/other/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/other/x.ics", headers=ICS_HEADERS, body=_make_ics("u-x", "X")
        )
    ).status == 201

    other_rep = await bridge.request(
        "REPORT",
        "/other/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(),
    )
    assert other_rep.status == 207
    other_token = parse_multistatus_verbatim(other_rep.body).sync_token
    assert other_token is not None

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(other_token),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=spec_policy,
            operation={"kind": "invalid_token"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-004")
async def test_i_sync_004_absent_depth_defaults_to_zero(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-004: omitted Depth header defaults to Depth: 0 and succeeds (207) with sync-level=1."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Content-Type": "application/xml"},
        body=_build_sync_body(sync_level="1"),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=spec_policy,
            operation={"kind": "marshalling", "sync_level": "1", "depth": None},
            response={"status": rep.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-004")
@pytest.mark.parametrize(
    ("sync_level", "depth"),
    [(None, "1"), ("1", "1"), ("infinity", "0")],
    ids=[
        "missing-sync-level",
        "depth-1-with-sync-level",
        "invalid-sync-level-infinity",
    ],
)
async def test_i_sync_004_invalid_marshalling_rejected_400(
    bridge: CalDavWireBridge,
    sync_level: str | None,
    depth: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-004: invalid Depth or missing/invalid DAV:sync-level returns 400 under STRICT_REQUIRED."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": depth, "Content-Type": "application/xml"},
        body=_build_sync_body(sync_level=sync_level),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=spec_policy,
            operation={
                "kind": "marshalling",
                "sync_level": sync_level,
                "depth": depth,
            },
            response={"status": rep.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-005")
async def test_i_sync_005_exact_limit_boundary_not_truncated(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-005: when len(changes) == limit, response is NOT truncated (no 507)."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    expected = ["/work/a.ics", "/work/b.ics"]
    for idx, href in enumerate(expected):
        assert (
            await bridge.request(
                "PUT",
                href,
                headers=ICS_HEADERS,
                body=_make_ics(f"u-{idx}", f"E{idx}"),
            )
        ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(limit=2),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)
    collection_entries = [e for e in ms.entries if e.href == "/work/"]
    if collection_entries:
        raise AssertionError(
            f"Un-truncated exact-limit response must not contain collection entry: {collection_entries!r}"
        )
    members = [e.href for e in ms.entries]
    assert (
        evaluate_raw(
            "sync_limit_truncation_and_convergence",
            policy=spec_policy,
            before={"expected_hrefs": expected},
            operation={"limit": 2},
            response={
                "pages": [
                    {
                        "status": rep.status,
                        "member_hrefs": members,
                        "has_collection_507": False,
                        "sync_token": ms.sync_token,
                    }
                ]
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-005")
async def test_i_sync_005_limit_truncation_507_and_convergence(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-005: <DAV:limit><DAV:nresults> pagination signals 507 on truncated pages and converges."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    expected = ["/work/a.ics", "/work/b.ics", "/work/c.ics"]
    for idx, href in enumerate(expected):
        assert (
            await bridge.request(
                "PUT",
                href,
                headers=ICS_HEADERS,
                body=_make_ics(f"u-{idx}", f"E{idx}"),
            )
        ).status == 201

    pages: list[dict[str, object]] = []
    token = ""
    for _ in range(5):
        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            body=_build_sync_body(token, limit=2),
        )
        if rep.status != 207 and not pages:
            assert (
                evaluate_raw(
                    "sync_limit_truncation_and_convergence",
                    policy=spec_policy,
                    before={
                        "expected_hrefs": expected,
                    },
                    operation={"limit": 2},
                    response={
                        "top_level_error": {"status": rep.status, "body": rep.body}
                    },
                )
                == []
            )
            return

        assert rep.status == 207
        ms = parse_multistatus_verbatim(rep.body)
        collection_entries = [e for e in ms.entries if e.href == "/work/"]
        has_507 = False
        for ce in collection_entries:
            if ce.propstats:
                raise AssertionError(
                    f"Collection 507 entry must not contain propstats: {ce!r}"
                )
            assert (
                len(ce.statuses) == 1 and parse_http_status_code(ce.statuses[0]) == 507
            )
            has_507 = True
        members = [e.href for e in ms.entries if e.href != "/work/"]
        pages.append(
            {
                "status": rep.status,
                "member_hrefs": members,
                "has_collection_507": has_507,
                "sync_token": ms.sync_token,
            }
        )
        if not has_507 or ms.sync_token is None or ms.sync_token == token:
            break
        token = ms.sync_token

    assert (
        evaluate_raw(
            "sync_limit_truncation_and_convergence",
            policy=spec_policy,
            before={"expected_hrefs": expected},
            operation={"limit": 2},
            response={"pages": pages},
        )
        == []
    )


def _assert_collection_507(entry: VerbatimMultiStatusEntry, has_507: bool) -> None:
    """Assert a unique, propstat-free direct 507 entry for the collection request-URI."""
    if has_507:
        raise AssertionError(f"Duplicate collection 507 entry: {entry!r}")
    if entry.propstats:
        raise AssertionError(
            f"Collection 507 entry must not contain propstats: {entry!r}"
        )
    assert len(entry.statuses) == 1 and parse_http_status_code(entry.statuses[0]) == 507


def _assert_changed_entry(entry: VerbatimMultiStatusEntry) -> None:
    """Assert a changed member entry has no direct status and valid propstat statuses."""
    if entry.statuses:
        raise AssertionError(
            f"Changed entry {entry.href!r} must not have direct status: {entry!r}"
        )
    for ps in entry.propstats:
        assert (
            len(ps.statuses) == 1 and parse_http_status_code(ps.statuses[0]) is not None
        )


def _classify_sync_page(
    body: bytes, collection_href: str
) -> tuple[list[str], list[str], bool, str | None]:
    """Extract changed hrefs, removed 404 hrefs, 507 flag, and sync_token strictly."""
    ms = parse_multistatus_verbatim(body)
    changed: list[str] = []
    removed: list[str] = []
    has_507 = False
    for entry in ms.entries:
        assert entry.href is not None
        if entry.href == collection_href:
            _assert_collection_507(entry, has_507)
            has_507 = True
        elif entry.propstats:
            _assert_changed_entry(entry)
            changed.append(entry.href)
        elif (
            len(entry.statuses) == 1
            and parse_http_status_code(entry.statuses[0]) == 404
        ):
            removed.append(entry.href)
        else:
            raise AssertionError(f"Malformed sync-collection entry: {entry!r}")
    return changed, removed, has_507, ms.sync_token


@pytest.mark.spec_invariant("I-SYNC-005")
async def test_i_sync_005_delta_pagination_mixed_entries_non_alpha_order(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-005: paginated delta sync with non-alphabetical changed and deleted entries converges."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    for name, uid in (("z.ics", "u-z"), ("m.ics", "u-m"), ("a.ics", "u-a")):
        assert (
            await bridge.request(
                "PUT",
                f"/work/{name}",
                headers=ICS_HEADERS,
                body=_make_ics(uid, name),
            )
        ).status == 201

    init_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(),
    )
    assert init_rep.status == 207
    token = parse_multistatus_verbatim(init_rep.body).sync_token
    assert token is not None

    # Non-alphabetical delta: modify z, delete m, create b
    assert (
        await bridge.request(
            "PUT",
            "/work/z.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-z", "updated"),
        )
    ).status in (200, 204)
    assert (await bridge.request("DELETE", "/work/m.ics")).status in (200, 204)
    assert (
        await bridge.request(
            "PUT",
            "/work/b.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-b", "new"),
        )
    ).status == 201

    pages: list[dict[str, object]] = []
    all_changed: list[str] = []
    all_removed: list[str] = []
    for _ in range(5):
        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            body=_build_sync_body(token, limit=2),
        )
        assert rep.status == 207
        changed, removed, has_507, next_token = _classify_sync_page(rep.body, "/work/")
        all_changed.extend(changed)
        all_removed.extend(removed)
        pages.append(
            {
                "status": rep.status,
                "member_hrefs": [*changed, *removed],
                "has_collection_507": has_507,
                "sync_token": next_token,
            }
        )
        if not has_507 or next_token is None or next_token == token:
            break
        token = next_token

    expected = ["/work/z.ics", "/work/m.ics", "/work/b.ics"]
    assert (
        evaluate_raw(
            "sync_limit_truncation_and_convergence",
            policy=spec_policy,
            before={"expected_hrefs": expected},
            operation={"limit": 2},
            response={"pages": pages},
        )
        == []
    )
    assert set(all_changed) == {"/work/z.ics", "/work/b.ics"}
    assert set(all_removed) == {"/work/m.ics"}


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_put_create_update_get_copymove_delete(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: tagged DAV:sync-token preconditions govern PUT, GET, COPY, MOVE, and DELETE."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/other/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/seed.ics", headers=ICS_HEADERS, body=_make_ics("u-s", "Seed")
        )
    ).status == 201
    stale_tok = await _propfind_sync_token(bridge, "/work/")
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A1")
        )
    ).status == 201
    cur_tok = await _propfind_sync_token(bridge, "/work/")
    assert cur_tok != stale_tok
    resources = {"/work/": {"exists": True, "sync_token": cur_tok}}

    # Untagged sync-token on unmapped and mapped leaf URLs returns 412 without advancing sync_token.
    for target, exists, uid in (
        ("/work/new.ics", False, "u-n"),
        ("/work/seed.ics", True, "u-s"),
    ):
        untagged = await bridge.request(
            "PUT",
            target,
            headers={**ICS_HEADERS, "If": f"(<{cur_tok}>)"},
            body=_make_ics(uid, "Leaf"),
        )
        assert (
            evaluate_raw(
                "sync_token_in_if_header",
                policy=spec_policy,
                before={
                    "sync_token": cur_tok,
                    "resources": {**resources, target: {"exists": exists}},
                },
                operation={"request_uri": target, "if_header": f"(<{cur_tok}>)"},
                response={"status": untagged.status},
                after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
            )
            == []
        )

    # Stale tagged PUT create -> 412 with sync_token unchanged.
    stale_put = await bridge.request(
        "PUT",
        "/work/new.ics",
        headers={**ICS_HEADERS, "If": f"</work/> (<{stale_tok}>)"},
        body=_make_ics("u-n", "New"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</work/> (<{stale_tok}>)",
            },
            response={"status": stale_put.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )

    # Matching tagged PUT create (RFC 6578 §5.1) -> 201 and advances sync_token.
    ok_put = await bridge.request(
        "PUT",
        "/work/new.ics",
        headers={**ICS_HEADERS, "If": f"</work/> (<{cur_tok}>)"},
        body=_make_ics("u-n", "New"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</work/> (<{cur_tok}>)",
            },
            response={"status": ok_put.status},
        )
        == []
    )
    tok2 = await _propfind_sync_token(bridge, "/work/")
    assert tok2 != cur_tok
    resources2 = {"/work/": {"exists": True, "sync_token": tok2}}

    # Same-origin absolute Resource-Tag URI also matches on PUT update.
    abs_hdr = f"<http://example.test/work/> (<{tok2}>)"
    abs_put = await bridge.request(
        "PUT",
        "/work/new.ics",
        headers={**ICS_HEADERS, "Host": "example.test", "If": abs_hdr},
        body=_make_ics("u-n", "New2"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources2},
            operation={"request_uri": "/work/new.ics", "if_header": abs_hdr},
            response={"status": abs_put.status},
        )
        == []
    )
    tok3 = await _propfind_sync_token(bridge, "/work/")
    resources3 = {"/work/": {"exists": True, "sync_token": tok3}}

    # GET and HEAD leaf with stale / matching tagged collection sync-token.
    for method in ("GET", "HEAD"):
        stale_read = await bridge.request(
            method, "/work/new.ics", headers={"If": f"</work/> (<{tok2}>)"}
        )
        ok_read = await bridge.request(
            method, "/work/new.ics", headers={"If": f"</work/> (<{tok3}>)"}
        )
        assert (
            evaluate_raw(
                "sync_token_in_if_header",
                policy=spec_policy,
                before={"sync_token": tok3, "resources": resources3},
                operation={
                    "request_uri": "/work/new.ics",
                    "if_header": f"</work/> (<{tok2}>)",
                },
                response={"status": stale_read.status},
                after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
            )
            == []
        )
        assert (
            evaluate_raw(
                "sync_token_in_if_header",
                policy=spec_policy,
                before={"resources": resources3},
                operation={
                    "request_uri": "/work/new.ics",
                    "if_header": f"</work/> (<{tok3}>)",
                },
                response={"status": ok_read.status},
            )
            == []
        )

    # COPY into /other/ gated by /other/ sync-token (stale -> 412, matching -> 201).
    other_tok = await _propfind_sync_token(bridge, "/other/")
    other_res = {"/other/": {"exists": True, "sync_token": other_tok}}
    copy_stale = await bridge.request(
        "COPY",
        "/work/new.ics",
        headers={
            "Destination": "/other/copied.ics",
            "If": f"</other/> (<{tok3}>)",
        },
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": other_tok, "resources": other_res},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</other/> (<{tok3}>)",
            },
            response={"status": copy_stale.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/other/")},
        )
        == []
    )
    copy_ok = await bridge.request(
        "COPY",
        "/work/new.ics",
        headers={
            "Destination": "/other/copied.ics",
            "If": f"</other/> (<{other_tok}>)",
        },
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": other_res},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</other/> (<{other_tok}>)",
            },
            response={"status": copy_ok.status},
        )
        == []
    )

    # MOVE and DELETE gated by /work/ sync-token.
    move_stale = await bridge.request(
        "MOVE",
        "/work/new.ics",
        headers={
            "Destination": "/work/moved.ics",
            "If": f"</work/> (<{tok2}>)",
        },
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": tok3, "resources": resources3},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</work/> (<{tok2}>)",
            },
            response={"status": move_stale.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )
    move_ok = await bridge.request(
        "MOVE",
        "/work/new.ics",
        headers={
            "Destination": "/work/moved.ics",
            "If": f"</work/> (<{tok3}>)",
        },
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources3},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</work/> (<{tok3}>)",
            },
            response={"status": move_ok.status},
        )
        == []
    )
    tok4 = await _propfind_sync_token(bridge, "/work/")
    resources4 = {"/work/": {"exists": True, "sync_token": tok4}}
    del_stale = await bridge.request(
        "DELETE", "/work/moved.ics", headers={"If": f"</work/> (<{tok3}>)"}
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": tok4, "resources": resources4},
            operation={
                "request_uri": "/work/moved.ics",
                "if_header": f"</work/> (<{tok3}>)",
            },
            response={"status": del_stale.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )
    del_ok = await bridge.request(
        "DELETE", "/work/moved.ics", headers={"If": f"</work/> (<{tok4}>)"}
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources4},
            operation={
                "request_uri": "/work/moved.ics",
                "if_header": f"</work/> (<{tok4}>)",
            },
            response={"status": del_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_mkcol_and_untagged_collection_methods(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: MKCOL child (§5.2) and untagged PROPPATCH, LOCK, and DELETE on a collection."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    stale_tok = await _propfind_sync_token(bridge, "/work/")
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A")
        )
    ).status == 201
    cur_tok = await _propfind_sync_token(bridge, "/work/")
    resources = {"/work/": {"exists": True, "sync_token": cur_tok}}

    mkcol_stale = await bridge.request(
        "MKCOL", "/work/child/", headers={"If": f"</work/> (<{stale_tok}>)"}
    )
    mkcol_cur = await bridge.request(
        "MKCOL", "/work/child/", headers={"If": f"</work/> (<{cur_tok}>)"}
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": "/work/child/",
                "if_header": f"</work/> (<{stale_tok}>)",
            },
            response={"status": mkcol_stale.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/child/",
                "if_header": f"</work/> (<{cur_tok}>)",
                "expected_statuses": [403],
            },
            response={"status": mkcol_cur.status},
        )
        == []
    )

    for hdr in (
        f"(<{stale_tok}>)",
        f"(Not <{cur_tok}>)",
        f"(<{cur_tok}>)",
        f"(Not <{stale_tok}>)",
    ):
        pp = await bridge.request(
            "PROPPATCH",
            "/work/",
            headers={**XML_HEADERS, "If": hdr},
            body=_DEAD_PROPPATCH_XML,
        )
        assert (
            evaluate_raw(
                "sync_token_in_if_header",
                policy=spec_policy,
                before={"sync_token": cur_tok, "resources": resources},
                operation={"request_uri": "/work/", "if_header": hdr},
                response={"status": pp.status},
                after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
            )
            == []
        )

    lock_stale = await bridge.request(
        "LOCK",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0", "If": f"(<{stale_tok}>)"},
        body=_EXCLUSIVE_LOCK_XML,
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={"request_uri": "/work/", "if_header": f"(<{stale_tok}>)"},
            response={"status": lock_stale.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )
    lock_ok = await bridge.request(
        "LOCK",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0", "If": f"(<{cur_tok}>)"},
        body=_EXCLUSIVE_LOCK_XML,
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={"request_uri": "/work/", "if_header": f"(<{cur_tok}>)"},
            response={"status": lock_ok.status},
        )
        == []
    )
    lock_tok = lock_ok.header("Lock-Token")
    assert lock_tok is not None
    assert (
        await bridge.request("UNLOCK", "/work/", headers={"Lock-Token": lock_tok})
    ).status == 204

    del_stale = await bridge.request(
        "DELETE", "/work/", headers={"If": f"(<{stale_tok}>)"}
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={"request_uri": "/work/", "if_header": f"(<{stale_tok}>)"},
            response={"status": del_stale.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )
    del_ok = await bridge.request("DELETE", "/work/", headers={"If": f"(<{cur_tok}>)"})
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={"request_uri": "/work/", "if_header": f"(<{cur_tok}>)"},
            response={"status": del_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_foreign_exact_match_malformed_and_resource_kinds(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: foreign tokens return 412, matching is exact, malformed returns 400, non-calendars have no sync-token."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/other/")).status == 201
    assert (await bridge.request("MKCOL", "/plain/")).status == 201
    work_tok = await _propfind_sync_token(bridge, "/work/")
    other_tok = await _propfind_sync_token(bridge, "/other/")
    resources = {
        "/work/": {"exists": True, "sync_token": work_tok},
        "/other/": {"exists": True, "sync_token": other_tok},
        "/plain/": {"exists": True},
        "/": {"exists": True},
        "/missing/": {"exists": False},
    }

    # Foreign token against /work/ -> 412 (never 403 valid-sync-token); against /other/ -> 201.
    foreign_412 = await bridge.request(
        "PUT",
        "/work/f.ics",
        headers={**ICS_HEADERS, "If": f"</work/> (<{other_tok}>)"},
        body=_make_ics("u-f", "F"),
    )
    assert foreign_412.status == 412
    assert extract_dav_error_tag(foreign_412.body) is None
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": work_tok, "resources": resources},
            operation={
                "request_uri": "/work/f.ics",
                "if_header": f"</work/> (<{other_tok}>)",
            },
            response={"status": foreign_412.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )
    foreign_ok = await bridge.request(
        "PUT",
        "/work/f.ics",
        headers={**ICS_HEADERS, "If": f"</other/> (<{other_tok}>)"},
        body=_make_ics("u-f", "F"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/f.ics",
                "if_header": f"</other/> (<{other_tok}>)",
            },
            response={"status": foreign_ok.status},
        )
        == []
    )
    work_tok = await _propfind_sync_token(bridge, "/work/")
    resources["/work/"] = {"exists": True, "sync_token": work_tok}

    # Exact case-sensitive URI matching and malformed/duplicate If -> 400.
    upper_tok = work_tok.upper()
    upper_resp = await bridge.request(
        "PUT",
        "/work/u.ics",
        headers={**ICS_HEADERS, "If": f"</work/> (<{upper_tok}>)"},
        body=_make_ics("u-u", "U"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": work_tok, "resources": resources},
            operation={
                "request_uri": "/work/u.ics",
                "if_header": f"</work/> (<{upper_tok}>)",
            },
            response={"status": upper_resp.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )
    bad_utf8 = await bridge.request(
        "PUT",
        "/work/u.ics",
        headers={**ICS_HEADERS, "If": f"</work/%ff/> (<{work_tok}>)"},
        body=_make_ics("u-u", "U"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/u.ics",
                "if_header": f"</work/%ff/> (<{work_tok}>)",
            },
            response={"status": bad_utf8.status},
        )
        == []
    )
    bad_uri = await bridge.request(
        "PUT",
        "/work/u.ics",
        headers={**ICS_HEADERS, "If": "</work/> (<not-a-uri>)"},
        body=_make_ics("u-u", "U"),
    )
    dup_hdr = await bridge.request(
        "PUT",
        "/work/u.ics",
        headers=[
            *ICS_HEADERS.items(),
            ("If", f"</work/> (<{work_tok}>)"),
            ("If", f"</work/> (<{work_tok}>)"),
        ],
        body=_make_ics("u-u", "U"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/u.ics",
                "if_header": "</work/> (<not-a-uri>)",
            },
            response={"status": bad_uri.status},
        )
        == []
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/u.ics",
                "if_headers": [
                    f"</work/> (<{work_tok}>)",
                    f"</work/> (<{work_tok}>)",
                ],
            },
            response={"status": dup_hdr.status},
        )
        == []
    )

    # Ordinary collection, root /, and unmapped collection expose no sync-token.
    plain_pos = await bridge.request(
        "PROPPATCH",
        "/plain/",
        headers={**XML_HEADERS, "If": f"(<{work_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    plain_neg = await bridge.request(
        "PROPPATCH",
        "/plain/",
        headers={**XML_HEADERS, "If": f"(Not <{work_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    root_pos = await bridge.request(
        "PUT",
        "/work/r.ics",
        headers={**ICS_HEADERS, "If": f"</> (<{work_tok}>)"},
        body=_make_ics("u-r", "R"),
    )
    miss_pos = await bridge.request(
        "PUT",
        "/work/m.ics",
        headers={**ICS_HEADERS, "If": f"</missing/> (<{work_tok}>)"},
        body=_make_ics("u-m", "M"),
    )
    miss_neg = await bridge.request(
        "PUT",
        "/work/m.ics",
        headers={**ICS_HEADERS, "If": f"</missing/> (Not <{work_tok}>)"},
        body=_make_ics("u-m", "M"),
    )
    for req_uri, hdr, resp in (
        ("/plain/", f"(<{work_tok}>)", plain_pos),
        ("/plain/", f"(Not <{work_tok}>)", plain_neg),
        ("/work/r.ics", f"</> (<{work_tok}>)", root_pos),
        ("/work/m.ics", f"</missing/> (<{work_tok}>)", miss_pos),
        ("/work/m.ics", f"</missing/> (Not <{work_tok}>)", miss_neg),
    ):
        assert (
            evaluate_raw(
                "sync_token_in_if_header",
                policy=spec_policy,
                before={"resources": resources},
                operation={"request_uri": req_uri, "if_header": hdr},
                response={"status": resp.status},
            )
            == []
        )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_lock_token_conjunction_and_false_branch_submission(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: lock+sync conjunction returns 412 before 423 and false branch still submits lock token."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    stale_tok = await _propfind_sync_token(bridge, "/work/")
    assert (
        await bridge.request(
            "PUT", "/work/seed.ics", headers=ICS_HEADERS, body=_make_ics("u-s", "Seed")
        )
    ).status == 201
    cur_tok = await _propfind_sync_token(bridge, "/work/")
    lock_resp = await bridge.request(
        "LOCK",
        "/work/",
        headers={**XML_HEADERS, "Depth": "infinity"},
        body=_EXCLUSIVE_LOCK_XML,
    )
    assert lock_resp.status == 200
    lock_hdr = lock_resp.header("Lock-Token")
    assert lock_hdr is not None
    lock_uri = lock_hdr[1:-1]
    resources = {
        "/work/": {"exists": True, "sync_token": cur_tok, "tokens": [lock_uri]}
    }

    conj_stale = await bridge.request(
        "PUT",
        "/work/a.ics",
        headers={**ICS_HEADERS, "If": f"</work/> ({lock_hdr} <{stale_tok}>)"},
        body=_make_ics("u-a", "A"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": "/work/a.ics",
                "if_header": f"</work/> ({lock_hdr} <{stale_tok}>)",
            },
            response={"status": conj_stale.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )
    conj_ok = await bridge.request(
        "PUT",
        "/work/a.ics",
        headers={**ICS_HEADERS, "If": f"</work/> ({lock_hdr} <{cur_tok}>)"},
        body=_make_ics("u-a", "A"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/a.ics",
                "if_header": f"</work/> ({lock_hdr} <{cur_tok}>)",
            },
            response={"status": conj_ok.status},
        )
        == []
    )
    tok2 = await _propfind_sync_token(bridge, "/work/")
    disj_hdr = f"</work/> ({lock_hdr} <{stale_tok}>) (<{tok2}>)"
    disj_ok = await bridge.request(
        "PUT",
        "/work/b.ics",
        headers={**ICS_HEADERS, "If": disj_hdr},
        body=_make_ics("u-b", "B"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={
                "resources": {
                    "/work/": {
                        "exists": True,
                        "sync_token": tok2,
                        "tokens": [lock_uri],
                    }
                }
            },
            operation={
                "request_uri": "/work/b.ics",
                "if_header": disj_hdr,
                "expected_submitted_tokens": [lock_uri, stale_tok, tok2],
            },
            response={"status": disj_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_acl_no_oracle_and_principal_resource(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: callers without DAV:read cannot oracle DAV:sync-token; principals have no sync-token."""
    alice_hdr = user_headers("alice")
    bob_hdr = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/work/", headers=alice_hdr)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/work/seed.ics",
            headers={**alice_hdr, **ICS_HEADERS},
            body=_make_ics("u-s", "Seed"),
        )
    ).status == 201
    pf = await multi_user_bridge.request(
        "PROPFIND",
        "/work/",
        headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
        body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>',
    )
    assert pf.status == 207
    ms = parse_multistatus_verbatim(pf.body)
    assert parse_http_status_code(ms.entries[0].propstats[0].status) == 200
    assert ms.entries[0].propstats[0].props[0].tag == "{DAV:}sync-token"
    cur_tok = ms.entries[0].propstats[0].props[0].text
    assert cur_tok
    stale_tok = "data:,0000000000000000:0"

    # Principal resource has no sync-token.
    princ_pos = await multi_user_bridge.request(
        "PUT",
        "/work/p.ics",
        headers={
            **alice_hdr,
            **ICS_HEADERS,
            "If": f"</principals/alice/> (<{cur_tok}>)",
        },
        body=_make_ics("u-p", "P"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={
                "resources": {
                    "/principals/alice/": {"exists": True},
                    "/work/": {"exists": True, "sync_token": cur_tok},
                }
            },
            operation={
                "request_uri": "/work/p.ics",
                "if_header": f"</principals/alice/> (<{cur_tok}>)",
            },
            response={"status": princ_pos.status},
        )
        == []
    )

    # Grant bob bind/unbind/write-properties/write-content WITHOUT read: no oracle via tagged or untagged If.
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/",
            headers=alice_hdr,
            body=_grant_bob_acl("bind", "unbind"),
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/work/",
            headers=alice_hdr,
            body=_grant_bob_acl("bind", "unbind", "write-properties", "write-content"),
        )
    ).status == 200

    anon = await multi_user_bridge.request(
        "PUT",
        "/work/anon.ics",
        headers={**ICS_HEADERS, "If": f"</work/> (<{cur_tok}>)"},
        body=_make_ics("u-anon", "Anon"),
    )
    assert anon.status == 403
    assert extract_dav_error_tag(anon.body) == "{DAV:}need-privileges"

    assert (
        await multi_user_bridge.request("MKCALENDAR", "/other/", headers=alice_hdr)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/other/",
            headers=alice_hdr,
            body=_grant_bob_acl("bind"),
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/other/src.ics",
            headers={**alice_hdr, **ICS_HEADERS},
            body=_make_ics("u-src", "Src"),
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/other/src.ics",
            headers=alice_hdr,
            body=_grant_bob_acl("read"),
        )
    ).status == 200
    foreign_probe = await multi_user_bridge.request(
        "PUT",
        "/other/probe.ics",
        headers={**bob_hdr, **ICS_HEADERS, "If": f"</work/> (<{cur_tok}>)"},
        body=_make_ics("u-fp", "FP"),
    )
    assert foreign_probe.status == 403
    assert extract_dav_error_tag(foreign_probe.body) == "{DAV:}need-privileges"

    # Without DAV:read, even authorized parent/target requests leak zero bits about DAV:sync-token.
    for method, target, headers, body in (
        ("PUT", "/work/drop.ics", ICS_HEADERS, _make_ics("u-d", "Drop")),
        ("MKCALENDAR", "/work/sub/", {}, b""),
        ("DELETE", "/work/missing.ics", {}, b""),
        ("DELETE", "/work/", {}, b""),
        ("MOVE", "/work/missing.ics", {"Destination": "/work/moved.ics"}, b""),
        ("COPY", "/other/src.ics", {"Destination": "/work/copied.ics"}, b""),
        ("PROPPATCH", "/work/", XML_HEADERS, _DEAD_PROPPATCH_XML),
        ("LOCK", "/work/", {**XML_HEADERS, "Depth": "0"}, _EXCLUSIVE_LOCK_XML),
    ):
        guess_cur = await multi_user_bridge.request(
            method,
            target,
            headers={**bob_hdr, **headers, "If": f"</work/> (<{cur_tok}>)"},
            body=body,
        )
        guess_stale = await multi_user_bridge.request(
            method,
            target,
            headers={**bob_hdr, **headers, "If": f"</work/> (<{stale_tok}>)"},
            body=body,
        )
        assert (
            guess_cur.status == guess_stale.status == 412
        ), f"{method} {target} leaked {guess_cur.status} vs {guess_stale.status}"

    # Negated tagged guesses on PUT/MKCALENDAR/DELETE also return identical statuses without DAV:read.
    for (
        method,
        target_cur,
        target_stale,
        headers,
        body_cur,
        body_stale,
        expected_status,
    ) in (
        (
            "PUT",
            "/work/neg1.ics",
            "/work/neg2.ics",
            ICS_HEADERS,
            _make_ics("u-neg1", "Neg1"),
            _make_ics("u-neg2", "Neg2"),
            201,
        ),
        ("MKCALENDAR", "/work/negsub1/", "/work/negsub2/", {}, b"", b"", 403),
        ("DELETE", "/work/missing1.ics", "/work/missing2.ics", {}, b"", b"", 404),
    ):
        neg_cur = await multi_user_bridge.request(
            method,
            target_cur,
            headers={**bob_hdr, **headers, "If": f"</work/> (Not <{cur_tok}>)"},
            body=body_cur,
        )
        neg_stale = await multi_user_bridge.request(
            method,
            target_stale,
            headers={**bob_hdr, **headers, "If": f"</work/> (Not <{stale_tok}>)"},
            body=body_stale,
        )
        assert neg_cur.status == neg_stale.status == expected_status
    # Re-read cur_tok after neg1.ics/neg2.ics advanced /work/.
    pf2 = await multi_user_bridge.request(
        "PROPFIND",
        "/work/",
        headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
        body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>',
    )
    assert pf2.status == 207
    ms2 = parse_multistatus_verbatim(pf2.body)
    assert parse_http_status_code(ms2.entries[0].propstats[0].status) == 200
    assert ms2.entries[0].propstats[0].props[0].tag == "{DAV:}sync-token"
    cur_tok = ms2.entries[0].propstats[0].props[0].text
    assert cur_tok

    # Untagged PROPPATCH /work/ without DAV:read leaks zero bits for positive and negated guesses.
    pp_cur = await multi_user_bridge.request(
        "PROPPATCH",
        "/work/",
        headers={**bob_hdr, **XML_HEADERS, "If": f"(<{cur_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    pp_wrong = await multi_user_bridge.request(
        "PROPPATCH",
        "/work/",
        headers={**bob_hdr, **XML_HEADERS, "If": f"(<{stale_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    pp_not_cur = await multi_user_bridge.request(
        "PROPPATCH",
        "/work/",
        headers={**bob_hdr, **XML_HEADERS, "If": f"(Not <{cur_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    pp_not_wrong = await multi_user_bridge.request(
        "PROPPATCH",
        "/work/",
        headers={**bob_hdr, **XML_HEADERS, "If": f"(Not <{stale_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    assert pp_cur.status == pp_wrong.status == 412
    assert pp_not_cur.status == pp_not_wrong.status == 207

    # Once bob is granted DAV:read alongside DAV:bind, tagged sync-token preconditions work.
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/work/",
            headers=alice_hdr,
            body=_grant_bob_acl("bind", "read"),
        )
    ).status == 200
    resources = {"/work/": {"exists": True, "sync_token": cur_tok}}
    bob_stale = await multi_user_bridge.request(
        "PUT",
        "/work/bob.ics",
        headers={**bob_hdr, **ICS_HEADERS, "If": f"</work/> (<{stale_tok}>)"},
        body=_make_ics("u-bob", "Bob"),
    )
    pf3 = await multi_user_bridge.request(
        "PROPFIND",
        "/work/",
        headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
        body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>',
    )
    assert pf3.status == 207
    ms3 = parse_multistatus_verbatim(pf3.body)
    assert parse_http_status_code(ms3.entries[0].propstats[0].status) == 200
    assert ms3.entries[0].propstats[0].props[0].tag == "{DAV:}sync-token"
    after_bob_tok = ms3.entries[0].propstats[0].props[0].text
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": "/work/bob.ics",
                "if_header": f"</work/> (<{stale_tok}>)",
            },
            response={"status": bob_stale.status},
            after={"sync_token": after_bob_tok},
        )
        == []
    )
    bob_ok = await multi_user_bridge.request(
        "PUT",
        "/work/bob.ics",
        headers={**bob_hdr, **ICS_HEADERS, "If": f"</work/> (<{cur_tok}>)"},
        body=_make_ics("u-bob", "Bob"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/bob.ics",
                "if_header": f"</work/> (<{cur_tok}>)",
            },
            response={"status": bob_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-007")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_sync_007_parse_live_router_tombstones(
    backend: str, spec_policy: PolicyConfig
) -> None:
    """I-SYNC-007: CalDavClient.sync_collection classifies live router changes and 404 tombstones."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    captured_xml: list[bytes] = []

    @web.middleware
    async def capture_wire(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        is_sync = (
            request.method == "REPORT" and b"sync-collection" in await request.read()
        )
        resp = await handler(request)
        if is_sync:
            assert isinstance(resp, web.Response) and isinstance(resp.body, bytes)
            captured_xml.append(resp.body)
        return resp

    app = create_app(store, default_user="user")
    app.middlewares.append(capture_wire)
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            col_url = str(server.make_url("/work/"))
            await client.put_resource(
                str(server.make_url("/work/a.ics")), _make_ics("u-a", "A").decode()
            )
            await client.put_resource(
                str(server.make_url("/work/b.ics")), _make_ics("u-b", "B").decode()
            )
            init = await client.sync_collection(col_url, sync_token="")
            assert init.sync_token is not None
            await client.put_resource(
                str(server.make_url("/work/a.ics")), _make_ics("u-a", "A2").decode()
            )
            await client.delete_resource(str(server.make_url("/work/b.ics")))
            delta = await client.sync_collection(col_url, sync_token=init.sync_token)
    finally:
        await store.close()

    assert (
        evaluate_raw(
            "sync_client_tombstone_handling",
            policy=spec_policy,
            operation={
                "kind": "parse_page",
                "collection_url": col_url,
                "response_xml": captured_xml[-1],
            },
            response={
                "changed_hrefs": [r.href for r in delta.resources],
                "deleted_hrefs": delta.deleted_hrefs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-007")
@pytest.mark.parametrize(
    ("collection_url", "response_xml"),
    [
        pytest.param(
            "https://example.com/work/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/c.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"e1"</D:getetag></D:prop>'
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            "<D:response><D:href>/work/d1.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>https://example.com:443/work/d2.ics</D:href>"
            "<D:status>HTTP/1.0 404</D:status></D:response>"
            "<D:response><D:href>/work/sub/</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:sync-token>data:,2</D:sync-token></D:multistatus>",
            id="valid-direct-404-shapes",
        ),
        pytest.param(
            "/work/",
            '<D:multistatus xmlns:D="DAV:" xmlns:X="urn:ex">'
            "<D:response><D:href>/work/mixed.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"e2"</D:getetag></D:prop>'
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
            "<D:propstat><D:prop><X:note/></D:prop>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:propstat></D:response>"
            "<D:response><D:href>/work/only404ps/</D:href>"
            "<D:propstat><D:prop><D:getetag/></D:prop>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:propstat></D:response>"
            "</D:multistatus>",
            id="propstat-404-not-deleted",
        ),
        pytest.param(
            "/work/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/m1.ics</D:href><D:href>/work/m2.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "</D:multistatus>",
            id="multi-href-direct-404",
        ),
        pytest.param(
            "https://example.com/work/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>rel.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work/../other/a.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work/a%2Fb.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work/a.ics?q=1</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work/a.ics#f</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>//example.com/work/a.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>https://evil.example/work/a.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work/</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work2/a.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "</D:multistatus>",
            id="unsafe-and-out-of-scope-hrefs",
        ),
    ],
)
def test_i_sync_007_parse_edge_cases(
    collection_url: str, response_xml: str, spec_policy: PolicyConfig
) -> None:
    """I-SYNC-007: direct 404 tombstone edge cases match the clean-room RFC predicate."""
    page = parse_sync_collection_page(
        response_xml.encode(), collection_url=collection_url
    )
    assert (
        evaluate_raw(
            "sync_client_tombstone_handling",
            policy=spec_policy,
            operation={
                "kind": "parse_page",
                "collection_url": collection_url,
                "response_xml": response_xml,
            },
            response={
                "changed_hrefs": [r.href for r in page.resources],
                "deleted_hrefs": page.deleted_hrefs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-007")
async def test_i_sync_007_apply_sync_scoping_and_foreign_tombstone(
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-007: sync manager removes in-scope tombstones and ignores foreign collection tombstones."""
    cache = MemorySyncCache()
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/keep.ics"),
            etag="k1",
            ics_data=_make_ics("u-k", "Keep").decode(),
        )
    )
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/del.ics"),
            etag="d1",
            ics_data=_make_ics("u-d", "Del").decode(),
        )
    )
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/other/safe.ics"),
            etag="s1",
            ics_data=_make_ics("u-s", "Safe").decode(),
        )
    )
    await cache.set_sync_token("/work", "data:,1")
    before_cached = [
        "/work/keep.ics",
        "/work/del.ics",
        "/other/safe.ics",
    ]
    new_ics = _make_ics("u-n", "New").decode()

    async def handle_report(_request: web.Request) -> web.Response:
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            "<D:response><D:href>/work/new.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"n1"</D:getetag>'
            f"<C:calendar-data>{new_ics}</C:calendar-data></D:prop>"
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            "<D:response><D:href>/work/del.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/other/safe.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:sync-token>data:,2</D:sync-token></D:multistatus>"
        )
        return web.Response(status=207, text=xml, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
        result = await manager.sync()

    after_cached = [
        r.path.canonical
        for col in ("/work", "/other")
        for r in await cache.get_resources(col)
    ]
    assert (
        evaluate_raw(
            "sync_client_tombstone_handling",
            policy=spec_policy,
            before={"cached_hrefs": before_cached},
            operation={
                "kind": "apply_sync",
                "stored_token": "data:,1",
                "collection_path": "/work/",
                "changed_hrefs": ["/work/new.ics"],
                "deleted_hrefs": ["/work/del.ics", "/other/safe.ics"],
                "new_sync_token": "data:,2",
                "fail_on_delete": False,
            },
            after={
                "cached_hrefs": after_cached,
                "sync_token": result.sync_token,
                "raised": False,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-007")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_sync_007_apply_sync_empty_token_prunes_stale_entries(
    backend: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-007: empty-token full resync against live router prunes absent cached entries."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    cache = MemorySyncCache()
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/live.ics"),
            etag="l1",
            ics_data=_make_ics("u-live", "Live").decode(),
        )
    )
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/ghost.ics"),
            etag="g1",
            ics_data=_make_ics("u-ghost", "Ghost").decode(),
        )
    )
    captured_xml: list[bytes] = []

    @web.middleware
    async def capture_wire(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        is_sync = (
            request.method == "REPORT" and b"sync-collection" in await request.read()
        )
        resp = await handler(request)
        if is_sync:
            assert isinstance(resp, web.Response) and isinstance(resp.body, bytes)
            captured_xml.append(resp.body)
        return resp

    app = create_app(store, default_user="user")
    app.middlewares.append(capture_wire)
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            await client.put_resource(
                str(server.make_url("/work/live.ics")),
                _make_ics("u-live", "Live").decode(),
            )
            await client.put_resource(
                str(server.make_url("/work/new.ics")),
                _make_ics("u-new", "New").decode(),
            )
            manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
            result = await manager.sync()
    finally:
        await store.close()

    after_cached = [r.path.canonical for r in await cache.get_resources("/work")]
    wire_ms = parse_multistatus_verbatim(captured_xml[-1])
    wire_changed = [e.href for e in wire_ms.entries if e.propstats and e.href]
    assert len(wire_ms.sync_tokens) == 1
    assert result.sync_token is not None
    assert (
        evaluate_raw(
            "sync_client_tombstone_handling",
            policy=spec_policy,
            before={
                "cached_hrefs": ["/work/live.ics", "/work/ghost.ics"],
            },
            operation={
                "kind": "apply_sync",
                "stored_token": "",
                "collection_path": "/work/",
                "changed_hrefs": wire_changed,
                "deleted_hrefs": [],
                "new_sync_token": wire_ms.sync_tokens[0],
                "fail_on_delete": False,
            },
            after={
                "cached_hrefs": after_cached,
                "sync_token": await cache.get_sync_token("/work"),
                "raised": False,
            },
        )
        == []
    )


class _FailingDeleteCache(MemorySyncCache):
    """Cache wrapper that fails deletes to verify sync-token reset on cache write failure."""

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        label = path.canonical if isinstance(path, ResourcePath) else path
        raise RuntimeError(f"Simulated delete failure for {label}")


@pytest.mark.spec_invariant("I-SYNC-007")
async def test_i_sync_007_apply_sync_delete_failure_clears_token(
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-007: delete failure propagates and clears stored sync_token for recovery."""
    cache = _FailingDeleteCache()
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/del.ics"),
            etag="d1",
            ics_data=_make_ics("u-d", "Del").decode(),
        )
    )
    await cache.set_sync_token("/work", "data:,1")

    async def handle_report(_request: web.Request) -> web.Response:
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/del.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:sync-token>data:,2</D:sync-token></D:multistatus>"
        )
        return web.Response(status=207, text=xml, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    raised = False
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
        with pytest.raises(RuntimeError, match="Simulated delete failure"):
            await manager.sync()
        raised = True

    assert (
        evaluate_raw(
            "sync_client_tombstone_handling",
            policy=spec_policy,
            before={"cached_hrefs": ["/work/del.ics"]},
            operation={
                "kind": "apply_sync",
                "stored_token": "data:,1",
                "collection_path": "/work/",
                "changed_hrefs": [],
                "deleted_hrefs": ["/work/del.ics"],
                "new_sync_token": "data:,2",
                "fail_on_delete": True,
            },
            after={
                "cached_hrefs": [
                    r.path.canonical for r in await cache.get_resources("/work")
                ],
                "sync_token": await cache.get_sync_token("/work"),
                "raised": raised,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-008")
@pytest.mark.parametrize(
    ("collection_url", "response_xml"),
    [
        pytest.param(
            "https://example.com/work/",
            '<D:multistatus xmlns:D="DAV:"><D:response><D:href>/work/</D:href>'
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status>"
            "<D:error><D:number-of-matches-within-limits/></D:error></D:response>"
            "<D:sync-token>data:,1</D:sync-token></D:multistatus>",
            id="507-with-dav-error",
        ),
        pytest.param(
            "https://example.com/work/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>https://example.com:443/work</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            "<D:sync-token>data:,2</D:sync-token></D:multistatus>",
            id="507-without-dav-error",
        ),
        pytest.param(
            "https://example.com/my calé/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/other/</D:href><D:href>/my%20cal%c3%a9/</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            "<D:sync-token>data:,3</D:sync-token></D:multistatus>",
            id="507-multi-href-percent-encoded",
        ),
        pytest.param(
            "https://example.com/work/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/</D:href><D:propstat><D:prop><D:getetag/></D:prop>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:propstat></D:response>"
            "<D:response><D:href>/work/</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status>"
            "<D:status>HTTP/1.1 403 Forbidden</D:status></D:response>"
            "<D:response><D:href>/work/a.ics</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            "<D:response><D:href>/work/b.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>//example.com/work/</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            "<D:response><D:href>https://evil.example/work/</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            "<D:sync-token>data:,4</D:sync-token></D:multistatus>",
            id="non-truncation-507-variants",
        ),
    ],
)
def test_i_sync_008_detect_507_edge_cases(
    collection_url: str,
    response_xml: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-008: parse_sync_collection_page detects valid direct 507s and ignores non-matches."""
    page = parse_sync_collection_page(
        response_xml.encode(), collection_url=collection_url
    )
    assert (
        evaluate_raw(
            "sync_client_truncation_handling",
            policy=spec_policy,
            operation={
                "kind": "detect_507",
                "collection_url": collection_url,
                "response_xml": response_xml,
            },
            response={
                "has_more": page.has_more,
                "sync_token": page.sync_token,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-008")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_sync_008_auto_paginate_live_router(
    backend: str, spec_policy: PolicyConfig
) -> None:
    """I-SYNC-008: CalDavClient.sync_collection(auto_paginate=True) paginates real 507 pages."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    sent_tokens: list[str] = []
    pages_xml: list[bytes] = []

    @web.middleware
    async def capture_wire(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if request.method != "REPORT":
            return await handler(request)
        body = await request.read()
        sent_tokens.append(parse_sync_collection(body).sync_token)
        resp = await handler(request)
        assert isinstance(resp, web.Response) and isinstance(resp.body, bytes)
        pages_xml.append(resp.body)
        return resp

    app = create_app(store, default_user="user")
    app.middlewares.append(capture_wire)
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            for idx, name in enumerate(("a.ics", "b.ics", "c.ics")):
                await client.put_resource(
                    str(server.make_url(f"/work/{name}")),
                    _make_ics(f"u-{idx}", f"E{idx}").decode(),
                )
            col_url = str(server.make_url("/work/"))
            init = await client.sync_collection(col_url, sync_token="")
            assert init.sync_token is not None
            await client.delete_resource(str(server.make_url("/work/b.ics")))
            await client.put_resource(
                str(server.make_url("/work/a.ics")), _make_ics("u-0", "E0-v2").decode()
            )
            await client.put_resource(
                str(server.make_url("/work/d.ics")), _make_ics("u-3", "E3").decode()
            )
            sent_tokens.clear()
            pages_xml.clear()
            page = await client.sync_collection(
                col_url, sync_token=init.sync_token, limit=1, auto_paginate=True
            )
    finally:
        await store.close()

    assert len(pages_xml) == 3
    assert len(page.deleted_hrefs) == 1
    assert (
        evaluate_raw(
            "sync_client_truncation_handling",
            policy=spec_policy,
            operation={
                "kind": "auto_paginate",
                "collection_url": col_url,
                "initial_token": init.sync_token,
                "pages_xml": pages_xml,
            },
            response={
                "sent_tokens": sent_tokens,
                "raised": False,
                "has_more": page.has_more,
                "sync_token": page.sync_token,
                "changed": [{"href": r.href, "etag": r.etag} for r in page.resources],
                "deleted_hrefs": page.deleted_hrefs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-008")
async def test_i_sync_008_auto_paginate_empty_page_and_reconciliation(
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-008: follows empty 507 page, matches redirected URL, and reconciles last-wins."""
    pages_xml = [
        '<D:multistatus xmlns:D="DAV:">'
        "<D:response><D:href>/real/work/add-del.ics</D:href>"
        '<D:propstat><D:prop><D:getetag>"e1"</D:getetag></D:prop>'
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/real/work/del-add.ics</D:href>"
        "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
        "<D:response><D:href>/real/work/same%20page.ics</D:href>"
        '<D:propstat><D:prop><D:getetag>"s1"</D:getetag></D:prop>'
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/real/work/same page.ics</D:href>"
        "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
        "<D:response><D:href>/real/work/</D:href>"
        "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
        "<D:sync-token>data:,1</D:sync-token></D:multistatus>",
        '<D:multistatus xmlns:D="DAV:">'
        "<D:response><D:href>/real/work/</D:href>"
        "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
        "<D:sync-token>data:,2</D:sync-token></D:multistatus>",
        '<D:multistatus xmlns:D="DAV:">'
        "<D:response><D:href>/real/work/add-del.ics</D:href>"
        "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
        "<D:response><D:href>/real/work/del-add.ics</D:href>"
        '<D:propstat><D:prop><D:getetag>"r2"</D:getetag></D:prop>'
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/real/work/b.ics</D:href>"
        '<D:propstat><D:prop><D:getetag>"e2"</D:getetag></D:prop>'
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:sync-token>data:,3</D:sync-token></D:multistatus>",
    ]
    sent_tokens: list[str] = []

    async def handle_redirect(_request: web.Request) -> web.Response:
        raise web.HTTPPermanentRedirect("/real/work/")

    async def handle_report(request: web.Request) -> web.Response:
        sent_tokens.append(parse_sync_collection(await request.read()).sync_token)
        return web.Response(
            status=207,
            text=pages_xml[len(sent_tokens) - 1],
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("REPORT", "/old/", handle_redirect)
    app.router.add_route("REPORT", "/real/work/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        real_url = str(server.make_url("/real/work/"))
        page = await client.sync_collection(
            str(server.make_url("/old/")), sync_token="", auto_paginate=True
        )

    assert (
        evaluate_raw(
            "sync_client_truncation_handling",
            policy=spec_policy,
            operation={
                "kind": "auto_paginate",
                "collection_url": real_url,
                "initial_token": "",
                "pages_xml": pages_xml,
            },
            response={
                "sent_tokens": sent_tokens,
                "raised": False,
                "has_more": page.has_more,
                "sync_token": page.sync_token,
                "changed": [{"href": r.href, "etag": r.etag} for r in page.resources],
                "deleted_hrefs": page.deleted_hrefs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-008")
async def test_i_sync_008_auto_paginate_stops_without_507_missing_token_none(
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-008: stops after one request without 507 and returns None when token omitted."""
    page_xml = (
        '<D:multistatus xmlns:D="DAV:">'
        "<D:response><D:href>/work/a.ics</D:href>"
        '<D:propstat><D:prop><D:getetag>"e1"</D:getetag></D:prop>'
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "</D:multistatus>"
    )
    sent_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        sent_tokens.append(parse_sync_collection(await request.read()).sync_token)
        return web.Response(status=207, text=page_xml, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        col_url = str(server.make_url("/work/"))
        page = await client.sync_collection(
            col_url, sync_token="data:,1", auto_paginate=True
        )

    assert (
        evaluate_raw(
            "sync_client_truncation_handling",
            policy=spec_policy,
            operation={
                "kind": "auto_paginate",
                "collection_url": col_url,
                "initial_token": "data:,1",
                "pages_xml": [page_xml],
            },
            response={
                "sent_tokens": sent_tokens,
                "raised": False,
                "has_more": page.has_more,
                "sync_token": page.sync_token,
                "changed": [{"href": r.href, "etag": r.etag} for r in page.resources],
                "deleted_hrefs": page.deleted_hrefs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-008")
@pytest.mark.parametrize(
    ("initial_token", "page_tokens"),
    [
        ("", [None]),
        ("", [""]),
        ("  data:,1  ", ["data:,1"]),
        ("", ["data:,1", "data:,2", "data:,1"]),
    ],
)
async def test_i_sync_008_auto_paginate_raises_on_omitted_or_repeated_token(
    initial_token: str,
    page_tokens: list[str | None],
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-008: truncated 507 omitting or repeating sync_token raises CalDavError."""
    pages_xml = [
        (
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            + (f"<D:sync-token>{tok}</D:sync-token>" if tok is not None else "")
            + "</D:multistatus>"
        )
        for tok in page_tokens
    ]
    sent_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        sent_tokens.append(parse_sync_collection(await request.read()).sync_token)
        return web.Response(
            status=207,
            text=pages_xml[len(sent_tokens) - 1],
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        col_url = str(server.make_url("/work/"))
        with pytest.raises(CalDavError, match="did not return a new sync token"):
            await client.sync_collection(
                col_url, sync_token=initial_token, auto_paginate=True
            )

    assert (
        evaluate_raw(
            "sync_client_truncation_handling",
            policy=spec_policy,
            operation={
                "kind": "auto_paginate",
                "collection_url": col_url,
                "initial_token": initial_token,
                "pages_xml": pages_xml,
            },
            response={
                "sent_tokens": sent_tokens,
                "raised": True,
            },
        )
        == []
    )


def _sync_propstat_entries(body: bytes) -> list[dict[str, object]]:
    ms = parse_multistatus_verbatim(body)
    entries: list[dict[str, object]] = []
    for entry in ms.entries:
        ok_props: dict[str, str] = {}
        duplicate_ok_props: list[str] = []
        forbidden_props: list[str] = []
        not_found_props: list[str] = []
        other_statuses: list[int | None] = []
        for ps in entry.propstats:
            code = parse_http_status_code(ps.status)
            if code == 200:
                for prop in ps.props:
                    if prop.tag in ok_props:
                        duplicate_ok_props.append(prop.tag)
                    else:
                        ok_props[prop.tag] = prop.text
            elif code == 403:
                forbidden_props.extend(prop.tag for prop in ps.props)
            elif code == 404:
                not_found_props.extend(prop.tag for prop in ps.props)
            else:
                other_statuses.append(code)
        entries.append(
            {
                "href": entry.href,
                "propstat_count": len(entry.propstats),
                "ok_props": ok_props,
                "duplicate_ok_props": duplicate_ok_props,
                "forbidden_props": forbidden_props,
                "not_found_props": not_found_props,
                "other_propstat_statuses": other_statuses,
                "direct_statuses": list(entry.statuses),
            }
        )
    return entries


@pytest.mark.spec_invariant("I-SYNC-006")
@pytest.mark.parametrize(
    ("method", "path", "headers", "body", "expected_status"),
    [
        (
            "PROPFIND",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>',
            207,
        ),
        (
            "PROPFIND",
            "/work/a.ics",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>',
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            _build_sync_body(),
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "1"},
            (
                b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:prop><D:getetag/></D:prop>"
                b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/>'
                b"</C:comp-filter></C:filter></C:calendar-query>"
            ),
            207,
        ),
        (
            "REPORT",
            "/work/",
            XML_HEADERS,
            (
                b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:prop><D:getetag/></D:prop><D:href>/work/a.ics</D:href>"
                b"</C:calendar-multiget>"
            ),
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "1"},
            (
                b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b'<C:time-range start="20260801T000000Z" end="20260901T000000Z"/>'
                b"</C:free-busy-query>"
            ),
            200,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:expand-property xmlns:D="DAV:"><D:property name="owner"/></D:expand-property>',
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:principal-match xmlns:D="DAV:"><D:self/><D:prop><D:displayname/></D:prop></D:principal-match>',
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:acl-principal-prop-set xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:acl-principal-prop-set>',
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:principal-search-property-set xmlns:D="DAV:"/>',
            200,
        ),
        (
            "ACL",
            "/work/",
            XML_HEADERS,
            b'<D:acl xmlns:D="DAV:"/>',
            200,
        ),
    ],
    ids=[
        "propfind-collection",
        "propfind-resource",
        "report-sync-collection",
        "report-calendar-query",
        "report-calendar-multiget",
        "report-free-busy-query",
        "report-expand-property",
        "report-principal-match",
        "report-acl-principal-prop-set",
        "report-principal-search-property-set",
        "acl-collection",
    ],
)
async def test_i_sync_006_read_report_and_acl_if_header(
    bridge: CalDavWireBridge,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes,
    expected_status: int,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: DAV:sync-token preconditions govern PROPFIND, REPORT variants, and ACL."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A")
        )
    ).status == 201
    cur_tok = await _propfind_sync_token(bridge, "/work/")
    stale_tok = "data:,0000000000000000:0"
    resources = {"/work/": {"exists": True, "sync_token": cur_tok}}

    stale_resp = await bridge.request(
        method,
        path,
        headers={**headers, "If": f"</work/> (<{stale_tok}>)"},
        body=body,
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": path,
                "if_header": f"</work/> (<{stale_tok}>)",
            },
            response={"status": stale_resp.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )

    ok_resp = await bridge.request(
        method,
        path,
        headers={**headers, "If": f"</work/> (<{cur_tok}>)"},
        body=body,
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": path,
                "if_header": f"</work/> (<{cur_tok}>)",
                "expected_statuses": [expected_status],
            },
            response={"status": ok_resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_unlock_and_lock_refresh_scope(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: UNLOCK evaluates DAV:sync-token If headers; LOCK refresh enforces §9.10.2 single token."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A")
        )
    ).status == 201
    cur_tok = await _propfind_sync_token(bridge, "/work/")
    stale_tok = "data:,0000000000000000:0"

    lock_resp = await bridge.request(
        "LOCK",
        "/work/a.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_EXCLUSIVE_LOCK_XML,
    )
    assert lock_resp.status == 200
    lock_hdr = lock_resp.header("Lock-Token")
    assert lock_hdr is not None

    # RFC 4918 §9.10.2: LOCK refresh restricts If to a single lock token (not sync-token).
    refresh_sync = await bridge.request(
        "LOCK", "/work/a.ics", headers={"If": f"</work/> (<{cur_tok}>)"}
    )
    assert refresh_sync.status == 412
    assert (
        extract_dav_error_tag(refresh_sync.body)
        == "{DAV:}lock-token-matches-request-uri"
    )
    refresh_combo = await bridge.request(
        "LOCK",
        "/work/a.ics",
        headers={"If": f"({lock_hdr} <{cur_tok}>)"},
    )
    assert refresh_combo.status == 400

    # RFC 4918 §10.1 / RFC 9110 §13.1: OPTIONS discovery succeeds regardless of If.
    opts = await bridge.request(
        "OPTIONS", "/work/", headers={"If": f"</work/> (<{stale_tok}>)"}
    )
    assert opts.status == 200

    resources = {"/work/": {"exists": True, "sync_token": cur_tok}}
    unlock_stale = await bridge.request(
        "UNLOCK",
        "/work/a.ics",
        headers={"Lock-Token": lock_hdr, "If": f"</work/> (<{stale_tok}>)"},
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": "/work/a.ics",
                "if_header": f"</work/> (<{stale_tok}>)",
            },
            response={"status": unlock_stale.status},
            after={"sync_token": await _propfind_sync_token(bridge, "/work/")},
        )
        == []
    )
    unlock_ok = await bridge.request(
        "UNLOCK",
        "/work/a.ics",
        headers={"Lock-Token": lock_hdr, "If": f"</work/> (<{cur_tok}>)"},
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/a.ics",
                "if_header": f"</work/> (<{cur_tok}>)",
                "expected_statuses": [204],
            },
            response={"status": unlock_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_acl_no_oracle_on_propfind_acl_and_freebusy(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-SYNC-006: PROPFIND DAV:acl, free-busy-query, ACL, and UNLOCK never leak tokens without DAV:read."""
    alice_hdr = user_headers("alice")
    bob_hdr = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/work/", headers=alice_hdr)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/work/a.ics",
            headers={**alice_hdr, **ICS_HEADERS},
            body=_make_ics("u-a", "A"),
        )
    ).status == 201
    pf = await multi_user_bridge.request(
        "PROPFIND",
        "/work/",
        headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
        body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>',
    )
    cur_tok = parse_multistatus_verbatim(pf.body).entries[0].propstats[0].props[0].text
    assert cur_tok
    stale_tok = "data:,0000000000000000:0"

    # Bob has read-acl + write-acl + read-free-busy + unlock, WITHOUT DAV:read.
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/work/",
            headers=alice_hdr,
            body=(
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
                b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
                b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
                b"<D:grant><D:privilege><D:read-acl/></D:privilege>"
                b"<D:privilege><D:write-acl/></D:privilege>"
                b"<D:privilege><C:read-free-busy/></D:privilege>"
                b"<D:privilege><D:unlock/></D:privilege></D:grant></D:ace>"
                b"</D:acl>"
            ),
        )
    ).status == 200

    # Untagged If on PROPFIND <D:acl/>, ACL, and free-busy-query MUST deny with 403 <D:need-privileges/>.
    for method, headers, body in (
        (
            "PROPFIND",
            {**bob_hdr, **XML_HEADERS, "Depth": "0"},
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>',
        ),
        ("ACL", {**bob_hdr, **XML_HEADERS}, _grant_bob_acl("read-acl")),
        (
            "REPORT",
            {**bob_hdr, **XML_HEADERS, "Depth": "1"},
            b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260801T000000Z" end="20260901T000000Z"/></C:free-busy-query>',
        ),
    ):
        for tok in (cur_tok, stale_tok):
            resp = await multi_user_bridge.request(
                method, "/work/", headers={**headers, "If": f"(<{tok}>)"}, body=body
            )
            assert resp.status == 403
            assert extract_dav_error_tag(resp.body) == "{DAV:}need-privileges"

    # Anonymous free-busy-query with If preserves RFC 4791 §7.10 404 opacity.
    fb_anon = await multi_user_bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "1", "If": f"(<{cur_tok}>)"},
        body=b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260801T000000Z" end="20260901T000000Z"/></C:free-busy-query>',
    )
    assert fb_anon.status == 404

    # Non-creator Bob lacking DAV:unlock gets 403 need-privileges before If on Alice's lock.
    alice_lock = await multi_user_bridge.request(
        "LOCK",
        "/work/a.ics",
        headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
        body=_EXCLUSIVE_LOCK_XML,
    )
    assert alice_lock.status == 200
    lock_hdr = alice_lock.header("Lock-Token")
    assert lock_hdr is not None
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/work/a.ics",
            headers={**alice_hdr, "If": f"({lock_hdr})"},
            body=_grant_bob_acl("read"),
        )
    ).status == 200
    unlock_denied = await multi_user_bridge.request(
        "UNLOCK",
        "/work/a.ics",
        headers={**bob_hdr, "Lock-Token": lock_hdr, "If": f"</work/> (<{stale_tok}>)"},
    )
    assert unlock_denied.status == 403
    assert extract_dav_error_tag(unlock_denied.body) == "{DAV:}need-privileges"


@pytest.mark.spec_invariant("I-SYNC-009")
async def test_i_sync_009_requested_props_selection_live_dead_missing_and_empty(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-009: sync-collection honors requested props, 404 propstats, partial calendar-data, and empty prop."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    ev_ics = _make_ics("u-ev", "EventProp")
    del_ics = _make_ics("u-del", "GoneProp")
    assert (
        await bridge.request("PUT", "/work/ev.ics", headers=ICS_HEADERS, body=ev_ics)
    ).status == 201
    assert (
        await bridge.request("PUT", "/work/del.ics", headers=ICS_HEADERS, body=del_ics)
    ).status == 201
    get_ev = await bridge.request("GET", "/work/ev.ics")
    assert get_ev.status == 200
    ev_etag = get_ev.header("ETag")
    assert ev_etag is not None
    assert (
        await bridge.request(
            "PROPPATCH",
            "/work/ev.ics",
            headers=XML_HEADERS,
            body=(
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example">'
                b"<D:set><D:prop><X:note>blue</X:note></D:prop></D:set>"
                b"</D:propertyupdate>"
            ),
        )
    ).status == 207

    # 1. DAV:getetag only -> MUST NOT emit unsolicited CALDAV:calendar-data
    etag_only = await bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_build_sync_body(props_xml="<D:getetag/>"),
    )
    assert etag_only.status == 207
    tok1 = parse_multistatus_verbatim(etag_only.body).sync_token
    assert tok1 is not None
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/ev.ics",
                        "expected_200_props": {"{DAV:}getetag": ev_etag},
                        "expected_403_props": [],
                        "expected_404_props": [],
                    },
                    {
                        "href": "/work/del.ics",
                        "expected_200_props": {
                            "{DAV:}getetag": (
                                await bridge.request("GET", "/work/del.ics")
                            ).header("ETag")
                        },
                        "expected_403_props": [],
                        "expected_404_props": [],
                    },
                ],
                "expected_removed": [],
            },
            response={
                "status": etag_only.status,
                "sync_token": tok1,
                "entries": _sync_propstat_entries(etag_only.body),
            },
        )
        == []
    )

    assert (await bridge.request("DELETE", "/work/del.ics")).status in (200, 204)

    # 2. CALDAV:calendar-data only (with partial retrieval) -> MUST NOT emit DAV:getetag
    cal_only = await bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_build_sync_body(
            props_xml=(
                '<C:calendar-data><C:comp name="VCALENDAR">'
                '<C:comp name="VEVENT"><C:prop name="UID"/></C:comp>'
                "</C:comp></C:calendar-data>"
            )
        ),
    )
    assert cal_only.status == 207
    cal_entries = _sync_propstat_entries(cal_only.body)
    assert len(cal_entries) == 1
    cal_ok = cal_entries[0]["ok_props"]
    assert isinstance(cal_ok, dict)
    cal_text = cal_ok.get("{urn:ietf:params:xml:ns:caldav}calendar-data", "")
    assert "UID:u-ev" in cal_text and "SUMMARY:" not in cal_text
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/ev.ics",
                        "expected_200_props": {
                            "{urn:ietf:params:xml:ns:caldav}calendar-data": cal_text
                        },
                        "expected_403_props": [],
                        "expected_404_props": [],
                    }
                ],
                "expected_removed": [],
            },
            response={
                "status": cal_only.status,
                "sync_token": parse_multistatus_verbatim(cal_only.body).sync_token,
                "entries": cal_entries,
            },
        )
        == []
    )

    # 3. Delta sync with duplicate + dead + missing props alongside direct 404 tombstone
    assert (
        await bridge.request(
            "PUT",
            "/work/ev.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-ev", "EventPropV2"),
        )
    ).status in (200, 204)
    ev2_etag = (await bridge.request("GET", "/work/ev.ics")).header("ETag")
    assert ev2_etag is not None
    mixed_delta = await bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_build_sync_body(
            tok1,
            props_xml="<D:getetag/><D:getetag/><X:note/><D:displayname/><X:missing/>",
        ),
    )
    assert mixed_delta.status == 207
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/ev.ics",
                        "expected_200_props": {
                            "{DAV:}getetag": ev2_etag,
                            "{urn:example}note": "blue",
                        },
                        "expected_403_props": [],
                        "expected_404_props": [
                            "{DAV:}displayname",
                            "{urn:example}missing",
                        ],
                    }
                ],
                "expected_removed": ["/work/del.ics"],
            },
            response={
                "status": mixed_delta.status,
                "sync_token": parse_multistatus_verbatim(mixed_delta.body).sync_token,
                "entries": _sync_propstat_entries(mixed_delta.body),
            },
        )
        == []
    )

    # 4. Missing-only props and empty <D:prop/> both emit >=1 propstat and zero unsolicited props
    missing_only = await bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_build_sync_body(props_xml="<X:missing/>"),
    )
    empty_prop = await bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_build_sync_body(props_xml=""),
    )
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/ev.ics",
                        "expected_200_props": {},
                        "expected_403_props": [],
                        "expected_404_props": ["{urn:example}missing"],
                    }
                ],
                "expected_removed": [],
            },
            response={
                "status": missing_only.status,
                "sync_token": parse_multistatus_verbatim(missing_only.body).sync_token,
                "entries": _sync_propstat_entries(missing_only.body),
            },
        )
        == []
    )
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/ev.ics",
                        "expected_200_props": {},
                        "expected_403_props": [],
                        "expected_404_props": [],
                    }
                ],
                "expected_removed": [],
            },
            response={
                "status": empty_prop.status,
                "sync_token": parse_multistatus_verbatim(empty_prop.body).sync_token,
                "entries": _sync_propstat_entries(empty_prop.body),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-009")
async def test_i_sync_009_restricted_prop_403_propstat_and_malformed_prop_400(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-009: unauthorized DAV:acl emits 403 propstat without hiding member sync; invalid prop returns 400."""
    alice_hdr = user_headers("alice")
    bob_hdr = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/work/", headers=alice_hdr)
    ).status == 201
    for href, uid in (("/work/pub.ics", "u-pub"), ("/work/priv.ics", "u-priv")):
        assert (
            await multi_user_bridge.request(
                "PUT",
                href,
                headers={**alice_hdr, **ICS_HEADERS},
                body=_make_ics(uid, uid),
            )
        ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL", "/work/", headers=alice_hdr, body=_grant_bob_acl("read", "read-acl")
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/work/pub.ics",
            headers=alice_hdr,
            body=_grant_bob_acl("read", "read-acl"),
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL", "/work/priv.ics", headers=alice_hdr, body=_grant_bob_acl("read")
        )
    ).status == 200

    rep = await multi_user_bridge.request(
        "REPORT",
        "/work/",
        headers={**bob_hdr, **XML_HEADERS, "Depth": "0"},
        body=_build_sync_body(props_xml="<D:getetag/><D:acl/>"),
    )
    assert rep.status == 207
    entries = _sync_propstat_entries(rep.body)
    by_href = {e["href"]: e for e in entries}
    pub_acl = by_href["/work/pub.ics"]["ok_props"]
    assert isinstance(pub_acl, dict) and "{DAV:}acl" in pub_acl
    pub_etag = (
        await multi_user_bridge.request("GET", "/work/pub.ics", headers=bob_hdr)
    ).header("ETag")
    priv_etag = (
        await multi_user_bridge.request("GET", "/work/priv.ics", headers=bob_hdr)
    ).header("ETag")
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/pub.ics",
                        "expected_200_props": {
                            "{DAV:}getetag": pub_etag,
                            "{DAV:}acl": pub_acl["{DAV:}acl"],
                        },
                        "expected_403_props": [],
                        "expected_404_props": [],
                    },
                    {
                        "href": "/work/priv.ics",
                        "expected_200_props": {"{DAV:}getetag": priv_etag},
                        "expected_403_props": ["{DAV:}acl"],
                        "expected_404_props": [],
                    },
                ],
                "expected_removed": [],
            },
            response={
                "status": rep.status,
                "sync_token": parse_multistatus_verbatim(rep.body).sync_token,
                "entries": entries,
            },
        )
        == []
    )

    for bad_props in ("text<D:getetag/>", "<D:getetag>unexpected</D:getetag>"):
        bad_rep = await multi_user_bridge.request(
            "REPORT",
            "/work/",
            headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
            body=_build_sync_body(props_xml=bad_props),
        )
        assert bad_rep.status == 400


@pytest.mark.spec_invariant("I-SYNC-010")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_sync_010_live_empty_token_retry_on_pruned_or_expired_token(
    backend: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-010: expired stored token retries with empty token, skips unchanged cache, and prunes offline deletes."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    sent_tokens: list[str] = []
    multiget_hrefs: list[str] = []

    @web.middleware
    async def capture_wire(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if request.method == "REPORT":
            raw = await request.read()
            if b"sync-collection" in raw:
                sent_tokens.append(parse_sync_collection(raw).sync_token)
            elif b"calendar-multiget" in raw:
                multiget_hrefs.extend(parse_calendar_multiget(raw).hrefs)
        return await handler(request)

    app = create_app(store, default_user="user")
    app.middlewares.append(capture_wire)
    cache = MemorySyncCache()
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            for name, uid in (
                ("keep.ics", "u-keep"),
                ("mod.ics", "u-mod"),
                ("gone.ics", "u-gone"),
            ):
                await client.put_resource(
                    str(server.make_url(f"/work/{name}")),
                    _make_ics(uid, name).decode(),
                )
            manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
            init = await manager.sync()
            assert init.sync_token is not None

            await client.put_resource(
                str(server.make_url("/work/mod.ics")),
                _make_ics("u-mod", "Modified").decode(),
            )
            await client.put_resource(
                str(server.make_url("/work/new.ics")),
                _make_ics("u-new", "New").decode(),
            )
            await client.delete_resource(str(server.make_url("/work/gone.ics")))

            cached_before = await cache.get_etags("/work")
            # Simulate an expired/out-of-date token stored locally.
            stale_tok = "data:,expired:0"
            await cache.set_sync_token("/work", stale_tok)

            sent_tokens.clear()
            multiget_hrefs.clear()
            recovered = await manager.sync()
            observed_tokens = list(sent_tokens)
            observed_multiget = list(multiget_hrefs)
            fresh_page = await client.sync_collection(
                str(server.make_url("/work/")), sync_token=""
            )
    finally:
        await store.close()

    after_cached = [r.path.canonical for r in await cache.get_resources("/work")]
    assert recovered.sync_token == fresh_page.sync_token
    assert (
        evaluate_raw(
            "sync_client_valid_token_retry",
            policy=spec_policy,
            before={
                "stored_token": stale_tok,
                "cached_etags": cached_before,
            },
            operation={
                "outcomes": [
                    {"status": 403, "condition": "valid-sync-token"},
                    {
                        "status": 207,
                        "sync_token": fresh_page.sync_token,
                        "resources": [
                            {"href": r.href, "etag": r.normalized_etag}
                            for r in fresh_page.resources
                        ],
                    },
                ]
            },
            response={
                "sent_sync_tokens": observed_tokens,
                "fetched_hrefs": observed_multiget,
                "fallback_propfind": False,
                "path_used": recovered.path_used.value,
                "raised": False,
            },
            after={
                "cached_hrefs": after_cached,
                "sync_token": await cache.get_sync_token("/work"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-010")
@pytest.mark.parametrize(
    ("outcomes", "expected_status"),
    [
        (
            [
                (403, build_dav_error_xml(DAV, "valid-sync-token")),
                (403, build_dav_error_xml(DAV, "valid-sync-token")),
            ],
            "etag_diff",
        ),
        (
            [(403, build_dav_error_xml(DAV, "supported-report"))],
            "etag_diff",
        ),
    ],
    ids=["retry-also-valid-sync-token-falls-back", "supported-report-skips-retry"],
)
async def test_i_sync_010_fallback_branches_and_no_infinite_retry(
    outcomes: list[tuple[int, bytes]],
    expected_status: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-010: double valid-sync-token and supported-report fall back to ETag diff without looping."""
    sent_tokens: list[str] = []
    propfind_called = False
    new_ics = _make_ics("u-a", "A").decode()

    async def handle_propfind(_request: web.Request) -> web.Response:
        nonlocal propfind_called
        propfind_called = True
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/a.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"e1"</D:getetag></D:prop>'
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            "</D:multistatus>"
        )
        return web.Response(status=207, text=xml, content_type="application/xml")

    async def handle_report(request: web.Request) -> web.Response:
        raw = await request.read()
        if b"calendar-multiget" in raw:
            xml = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                "<D:response><D:href>/work/a.ics</D:href>"
                '<D:propstat><D:prop><D:getetag>"e1"</D:getetag>'
                f"<C:calendar-data>{new_ics}</C:calendar-data></D:prop>"
                "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                "</D:multistatus>"
            )
            return web.Response(status=207, text=xml, content_type="application/xml")
        sent_tokens.append(parse_sync_collection(raw).sync_token)
        status, body = outcomes[len(sent_tokens) - 1]
        return web.Response(status=status, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)
    cache = MemorySyncCache()
    await cache.set_sync_token("/work", "data:,old")

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
        result = await manager.sync()

    assert result.path_used == SyncPath(expected_status)
    assert (
        evaluate_raw(
            "sync_client_valid_token_retry",
            policy=spec_policy,
            before={"stored_token": "data:,old", "cached_etags": {}},
            operation={
                "outcomes": [
                    {
                        "status": st,
                        "condition": (
                            "valid-sync-token"
                            if b"valid-sync-token" in body
                            else "supported-report"
                        ),
                    }
                    for st, body in outcomes
                ]
            },
            response={
                "sent_sync_tokens": sent_tokens,
                "fallback_propfind": propfind_called,
                "path_used": result.path_used.value,
                "raised": False,
            },
            after={"sync_token": await cache.get_sync_token("/work")},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-010")
@pytest.mark.parametrize(
    ("outcomes", "expected_exc"),
    [
        ([(401, b"")], CalDavAuthError),
        (
            [
                (403, build_dav_error_xml(DAV, "valid-sync-token")),
                (503, b"unavailable"),
            ],
            ClientResponseError,
        ),
    ],
    ids=["auth-401-propagates", "retry-503-propagates-after-clearing-token"],
)
async def test_i_sync_010_auth_and_transient_errors_propagate(
    outcomes: list[tuple[int, bytes]],
    expected_exc: type[Exception],
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-010: auth and transient errors propagate without ETag-diff fallback."""
    sent_tokens: list[str] = []
    propfind_called = False

    async def handle_propfind(_request: web.Request) -> web.Response:
        nonlocal propfind_called
        propfind_called = True
        return web.Response(status=500)

    async def handle_report(request: web.Request) -> web.Response:
        sent_tokens.append(parse_sync_collection(await request.read()).sync_token)
        status, body = outcomes[len(sent_tokens) - 1]
        return web.Response(status=status, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)
    cache = MemorySyncCache()
    await cache.set_sync_token("/work", "data:,old")

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
        with pytest.raises(expected_exc):
            await manager.sync()

    assert (
        evaluate_raw(
            "sync_client_valid_token_retry",
            policy=spec_policy,
            before={"stored_token": "data:,old", "cached_etags": {}},
            operation={
                "outcomes": [
                    {
                        "status": st,
                        **(
                            {"condition": "valid-sync-token"}
                            if b"valid-sync-token" in body
                            else {}
                        ),
                    }
                    for st, body in outcomes
                ]
            },
            response={
                "sent_sync_tokens": sent_tokens,
                "fallback_propfind": propfind_called,
                "raised": True,
            },
            after={"sync_token": await cache.get_sync_token("/work")},
        )
        == []
    )
