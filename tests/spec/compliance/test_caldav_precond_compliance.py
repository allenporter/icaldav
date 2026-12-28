"""Live wire compliance suite for `I-PRECOND-001` .. `I-PRECOND-007`.

Runs clean-room RFC precondition invariants against `CalDavRouter` over real HTTP
via the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from email.utils import format_datetime, parsedate_to_datetime
from pathlib import Path

import pytest

from icaldav.server.router import create_app
from icaldav.store.filesystem import FilesystemStore
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarResource, CollectionKind
from icaldav.webdav.store.types import CollectionPath, ResourcePath

from ..caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimMultiStatusEntry,
    VerbatimProperty,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import BACKENDS, ICS_HEADERS, XML_HEADERS, user_headers
from ..wire_helpers import get_sync_token as _get_sync_token

ICS_V1 = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:precond-1@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
    b"SUMMARY:Version 1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

ICS_V2 = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:precond-1@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
    b"SUMMARY:Version 2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

ICS_V3 = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:precond-1@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
    b"SUMMARY:Version 3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

ICS_OTHER_UID = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:precond-other@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T120000Z\r\nDTEND:20260715T130000Z\r\n"
    b"SUMMARY:Other UID\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

ICS_WITH_METHOD = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"METHOD:PUBLISH\r\n"
    b"BEGIN:VEVENT\r\nUID:method-event@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T140000Z\r\nDTEND:20260715T150000Z\r\n"
    b"SUMMARY:Invalid Method\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

ICS_MIXED_COMPONENTS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:mixed-1@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T140000Z\r\nSUMMARY:Event\r\nEND:VEVENT\r\n"
    b"BEGIN:VTODO\r\nUID:mixed-1@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"SUMMARY:Todo\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
)

ICS_MULTI_UID = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:multi-a@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T140000Z\r\nSUMMARY:A\r\nEND:VEVENT\r\n"
    b"BEGIN:VEVENT\r\nUID:multi-b@example.com\r\n"
    b"DTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T150000Z\r\nSUMMARY:B\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)


def _extract_200_prop(entry: VerbatimMultiStatusEntry, clark_tag: str) -> str | None:
    """Extract a single #PCDATA property across all `200 OK` propstat blocks strictly."""
    matches: list[VerbatimProperty] = []
    for ps in entry.propstats:
        if parse_http_status_code(ps.status) == 200:
            matches.extend(ps.props_by_tag(clark_tag))
    assert len(matches) <= 1, f"Duplicate {clark_tag} across 200 propstats: {matches!r}"
    if not matches:
        return None
    if matches[0].child_tags != ():
        raise AssertionError(
            f"Expected #PCDATA for {clark_tag}, got child elements {matches[0].child_tags!r}"
        )
    return matches[0].text


async def _get_propfind_etag(
    bridge: CalDavWireBridge, path: str, *, allprop: bool = False
) -> str | None:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
        if allprop
        else (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>'
        )
    )
    resp = await bridge.request(
        "PROPFIND", path, headers={"Depth": "0", **XML_HEADERS}, body=body
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    assert len(ms.entries) == 1
    assert ms.entries[0].href == path
    return _extract_200_prop(ms.entries[0], "{DAV:}getetag")


async def _snapshot_collection_state(
    bridge: CalDavWireBridge, collection: str
) -> dict[str, tuple[str | None, bytes]]:
    """Snapshot `{href: (propfind_etag, get_body)}` for every member of `collection`."""
    resp = await bridge.request(
        "PROPFIND",
        collection,
        headers={"Depth": "1", **XML_HEADERS},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>'
        ),
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    result: dict[str, tuple[str | None, bytes]] = {}
    for entry in ms.entries:
        assert entry.href is not None
        if entry.href != collection:
            etag = _extract_200_prop(entry, "{DAV:}getetag")
            get_resp = await bridge.request("GET", entry.href)
            assert get_resp.status == 200
            result[entry.href] = (etag, get_resp.body)
    return result


@pytest.mark.spec_invariant("I-PRECOND-001")
async def test_i_precond_001_strong_etag_and_getetag_consistency(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-001: GET ETag is strong and matches PROPFIND (explicit & allprop, create & update)."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    for expected_statuses, body in (((201,), ICS_V1), ((200, 204), ICS_V2)):
        put_resp = await bridge.request(
            "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=body
        )
        assert put_resp.status in expected_statuses

        get_resp = await bridge.request("GET", "/work/e1.ics")
        assert get_resp.status == 200
        head_resp = await bridge.request("HEAD", "/work/e1.ics")
        assert head_resp.status == 200
        for allprop in (False, True):
            pf_etag = await _get_propfind_etag(bridge, "/work/e1.ics", allprop=allprop)
            assert (
                evaluate_raw(
                    "precond_strong_etag_and_getetag_consistency",
                    policy=spec_policy,
                    operation={"expected_body": body.decode("utf-8")},
                    response={
                        "get_etag": get_resp.header("ETag"),
                        "head_etag": head_resp.header("ETag"),
                        "head_body_len": len(head_resp.body),
                        "get_content_type": get_resp.header("Content-Type"),
                        "head_content_type": head_resp.header("Content-Type"),
                        "get_body": get_resp.body.decode("utf-8"),
                        "propfind_getetag": pf_etag,
                    },
                )
                == []
            )

        # Also exercise full collection snapshot helper
        assert await _snapshot_collection_state(bridge, "/work/") == {
            "/work/e1.ics": (get_resp.header("ETag"), get_resp.body)
        }


@pytest.mark.spec_invariant("I-PRECOND-001")
async def test_i_precond_001_get_head_vtodo_vjournal_and_unmapped_404(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-001: GET/HEAD raw bytes & ETag parity for VTODO/VJOURNAL and 404 on unmapped."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    for path, payload in (
        (
            "/work/t1.ics",
            (
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
                "BEGIN:VTODO\r\nUID:todo-get-head@example.com\r\n"
                "DTSTAMP:20260715T000000Z\r\nSUMMARY:Café Task\r\n"
                "END:VTODO\r\nEND:VCALENDAR\r\n"
            ).encode(),
        ),
        (
            "/work/j1.ics",
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
            b"BEGIN:VJOURNAL\r\nUID:journal-get-head@example.com\r\n"
            b"DTSTAMP:20260715T000000Z\r\nSUMMARY:Note\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n",
        ),
    ):
        assert (
            await bridge.request("PUT", path, headers=ICS_HEADERS, body=payload)
        ).status == 201
        g = await bridge.request("GET", path)
        h = await bridge.request("HEAD", path)
        assert g.status == 200
        assert h.status == 200
        assert (
            evaluate_raw(
                "precond_strong_etag_and_getetag_consistency",
                policy=spec_policy,
                operation={"expected_body": payload.decode("utf-8")},
                response={
                    "get_etag": g.header("ETag"),
                    "head_etag": h.header("ETag"),
                    "head_body_len": len(h.body),
                    "get_content_type": g.header("Content-Type"),
                    "head_content_type": h.header("Content-Type"),
                    "get_body": g.body.decode("utf-8"),
                    "propfind_getetag": await _get_propfind_etag(bridge, path),
                },
            )
            == []
        )
    assert (await bridge.request("GET", "/work/missing.ics")).status == 404
    missing_head = await bridge.request("HEAD", "/work/missing.ics")
    assert missing_head.status == 404
    assert missing_head.body == b""

    # RFC 4918 §9.4: HEAD on collections has no body and matches GET status.
    assert (await bridge.request("MKCOL", "/folder/")).status == 201
    for col_path in ("/work/", "/folder/"):
        col_get = await bridge.request("GET", col_path)
        col_head = await bridge.request("HEAD", col_path)
        assert col_head.status == col_get.status
        assert col_head.body == b""


@pytest.mark.spec_invariant("I-PRECOND-001")
async def test_i_precond_001_get_head_acl_roles(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-001: GET/HEAD enforce DAV:read across anonymous, owner, and non-owner."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/work/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/work/e1.ics", headers={**ICS_HEADERS, **alice}, body=ICS_V1
        )
    ).status == 201

    # Anonymous and ungranted bob are denied with 403 and no body/ETag leak.
    for caller in ({}, bob):
        g = await multi_user_bridge.request("GET", "/work/e1.ics", headers=caller)
        h = await multi_user_bridge.request("HEAD", "/work/e1.ics", headers=caller)
        assert g.status == 403
        assert h.status == 403
        assert h.body == b""
        assert b"BEGIN:VCALENDAR" not in g.body
        assert g.header("ETag") is None
        assert h.header("ETag") is None

    # Grant bob DAV:read on /work/e1.ics -> GET/HEAD return 200 with matching strong ETag.
    grant_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL", "/work/e1.ics", headers={**XML_HEADERS, **alice}, body=grant_xml
        )
    ).status == 200
    g_bob = await multi_user_bridge.request("GET", "/work/e1.ics", headers=bob)
    h_bob = await multi_user_bridge.request("HEAD", "/work/e1.ics", headers=bob)
    assert g_bob.status == 200
    assert h_bob.status == 200
    pf_bob = await multi_user_bridge.request(
        "PROPFIND",
        "/work/e1.ics",
        headers={"Depth": "0", **XML_HEADERS, **bob},
        body=b'<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>',
    )
    assert pf_bob.status == 207
    pf_etag = _extract_200_prop(
        parse_multistatus_verbatim(pf_bob.body).entries[0], "{DAV:}getetag"
    )
    assert (
        evaluate_raw(
            "precond_strong_etag_and_getetag_consistency",
            policy=spec_policy,
            operation={"expected_body": ICS_V1.decode("utf-8")},
            response={
                "get_etag": g_bob.header("ETag"),
                "head_etag": h_bob.header("ETag"),
                "head_body_len": len(h_bob.body),
                "get_content_type": g_bob.header("Content-Type"),
                "head_content_type": h_bob.header("Content-Type"),
                "get_body": g_bob.body.decode("utf-8"),
                "propfind_getetag": pf_etag,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-002")
async def test_i_precond_002_etag_not_reused_on_update_or_recreate(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-002: distinct representations get distinct ETags (including across DELETE+recreate)."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1)
    ).status == 201
    get_v1 = await bridge.request("GET", "/work/e1.ics")
    assert get_v1.status == 200

    # Direct in-place update
    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V2)
    ).status in (200, 204)
    get_v2 = await bridge.request("GET", "/work/e1.ics")
    assert get_v2.status == 200
    assert (
        evaluate_raw(
            "precond_etag_not_reused_for_different_body",
            policy=spec_policy,
            before={"body": get_v1.body, "etag": get_v1.header("ETag")},
            operation={"in_place": True},
            after={"body": get_v2.body, "etag": get_v2.header("ETag")},
        )
        == []
    )

    # Delete + recreate with a distinct third body (catches counter-reset-to-"1" bugs)
    assert (await bridge.request("DELETE", "/work/e1.ics")).status in (200, 204)
    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V3)
    ).status == 201
    get_v3 = await bridge.request("GET", "/work/e1.ics")
    assert get_v3.status == 200
    for prior in (get_v1, get_v2):
        assert (
            evaluate_raw(
                "precond_etag_not_reused_for_different_body",
                policy=spec_policy,
                before={"body": prior.body, "etag": prior.header("ETag")},
                operation={"in_place": False},
                after={"body": get_v3.body, "etag": get_v3.header("ETag")},
            )
            == []
        )


@pytest.mark.spec_invariant("I-PRECOND-002")
async def test_i_precond_002_identical_put_keeps_etag_stable(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """Policy IdenticalPutEtagMode.STABLE: in-place identical-byte PUT keeps strong ETag stable."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1)
    ).status == 201
    get1 = await bridge.request("GET", "/work/e1.ics")
    assert get1.status == 200

    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1)
    ).status in (200, 204)
    get2 = await bridge.request("GET", "/work/e1.ics")
    assert get2.status == 200

    assert (
        evaluate_raw(
            "precond_etag_not_reused_for_different_body",
            policy=spec_policy,
            before={"body": get1.body, "etag": get1.header("ETag")},
            operation={"in_place": True},
            after={"body": get2.body, "etag": get2.header("ETag")},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-003")
async def test_i_precond_003_put_etag_octet_equality(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig
) -> None:
    """I-PRECOND-003: PUT strong ETag matches GET ETag and octet-equal stored bytes (create & update)."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    for expected_statuses, body in (((201,), ICS_V1), ((200, 204), ICS_V2)):
        put_resp = await bridge.request(
            "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=body
        )
        assert put_resp.status in expected_statuses
        get_resp = await bridge.request("GET", "/work/e1.ics")
        assert get_resp.status == 200

        violations = evaluate_raw(
            "precond_put_etag_octet_equality",
            policy=spec_policy,
            operation={"request_body": body},
            response={
                "status": put_resp.status,
                "put_etag": put_resp.header("ETag"),
            },
            after={"body": get_resp.body, "etag": get_resp.header("ETag")},
        )
        assert violations == []


@pytest.mark.spec_invariant("I-PRECOND-004")
@pytest.mark.parametrize("if_match", ["*", '"any-etag"'], ids=["star", "specific-etag"])
async def test_i_precond_004_put_missing_with_if_match(
    bridge: CalDavWireBridge,
    if_match: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-004: PUT with If-Match on unmapped URL returns 412 without creating resource."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    before_tok = await _get_sync_token(bridge, "/work/")
    resp = await bridge.request(
        "PUT",
        "/work/missing.ics",
        headers={**ICS_HEADERS, "If-Match": if_match},
        body=ICS_V1,
    )
    after_get = await bridge.request("GET", "/work/missing.ics")
    assert after_get.status in (200, 404)
    after_tok = await _get_sync_token(bridge, "/work/")
    assert (
        evaluate_raw(
            "precond_failed_condition_returns_412_and_preserves_state",
            policy=spec_policy,
            before={
                "exists": False,
                "body": None,
                "etag": None,
                "sync_token": before_tok,
            },
            operation={"method": "PUT", "header": "If-Match"},
            response={"status": resp.status},
            after={
                "exists": after_get.status == 200,
                "body": None if after_get.status == 404 else after_get.body,
                "etag": after_get.header("ETag"),
                "sync_token": after_tok,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-004")
@pytest.mark.parametrize(
    ("method", "header_name", "header_template"),
    [
        ("PUT", "If-Match", '"stale-etag"'),
        ("PUT", "If-Match", '"wrong1", "wrong2"'),
        ("PUT", "If-None-Match", "*"),
        ("PUT", "If-None-Match", "{etag}"),
        ("PUT", "If-None-Match", '"other", {etag}'),
        ("PUT", "If-None-Match", "W/{etag}"),
        ("DELETE", "If-Match", '"stale-etag"'),
        ("DELETE", "If-None-Match", "*"),
        ("DELETE", "If-None-Match", "{etag}"),
    ],
    ids=[
        "put-stale-if-match",
        "put-multi-stale-if-match",
        "put-if-none-match-star",
        "put-if-none-match-current-etag",
        "put-multi-if-none-match-current-etag",
        "put-if-none-match-weak-current-etag",
        "delete-stale-if-match",
        "delete-if-none-match-star",
        "delete-if-none-match-current-etag",
    ],
)
async def test_i_precond_004_existing_resource_precondition_failures(
    bridge: CalDavWireBridge,
    method: str,
    header_name: str,
    header_template: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-004: failed conditional headers on existing resource return 412 without mutation."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1)
    ).status == 201

    before_get = await bridge.request("GET", "/work/e1.ics")
    assert before_get.status == 200
    etag = before_get.header("ETag")
    assert etag is not None
    before_tok = await _get_sync_token(bridge, "/work/")

    header_val = header_template.format(etag=etag)
    headers = {header_name: header_val}
    if method == "PUT":
        headers = {**ICS_HEADERS, **headers}
    resp = await bridge.request(
        method,
        "/work/e1.ics",
        headers=headers,
        body=ICS_V2 if method == "PUT" else None,
    )
    after_get = await bridge.request("GET", "/work/e1.ics")
    assert after_get.status in (200, 404)
    after_tok = await _get_sync_token(bridge, "/work/")

    assert (
        evaluate_raw(
            "precond_failed_condition_returns_412_and_preserves_state",
            policy=spec_policy,
            before={
                "exists": True,
                "body": before_get.body,
                "etag": etag,
                "sync_token": before_tok,
            },
            operation={"method": method, "header": header_name},
            response={"status": resp.status},
            after={
                "exists": after_get.status == 200,
                "body": None if after_get.status == 404 else after_get.body,
                "etag": after_get.header("ETag"),
                "sync_token": after_tok,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-004")
async def test_i_precond_004_passing_precondition_complements(
    bridge: CalDavWireBridge,
) -> None:
    """Complement checks: satisfied If-Match / If-None-Match preconditions MUST succeed."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201

    # If-None-Match: * on missing resource succeeds (201)
    r1 = await bridge.request(
        "PUT",
        "/work/e1.ics",
        headers={**ICS_HEADERS, "If-None-Match": "*"},
        body=ICS_V1,
    )
    assert r1.status == 201
    get1 = await bridge.request("GET", "/work/e1.ics")
    assert get1.status == 200
    etag1 = get1.header("ETag")
    assert etag1 is not None

    # Multi-ETag If-Match containing current ETag succeeds (200/204)
    r2 = await bridge.request(
        "PUT",
        "/work/e1.ics",
        headers={**ICS_HEADERS, "If-Match": f'"wrong", {etag1}'},
        body=ICS_V2,
    )
    assert r2.status in (200, 204)

    # If-Match: * on existing resource succeeds (200/204)
    r3 = await bridge.request(
        "PUT",
        "/work/e1.ics",
        headers={**ICS_HEADERS, "If-Match": "*"},
        body=ICS_V3,
    )
    assert r3.status in (200, 204)

    # If-None-Match with non-matching ETag succeeds (200/204)
    r4 = await bridge.request(
        "PUT",
        "/work/e1.ics",
        headers={**ICS_HEADERS, "If-None-Match": '"different-etag"'},
        body=ICS_V1,
    )
    assert r4.status in (200, 204)


@pytest.mark.spec_invariant("I-PRECOND-004")
@pytest.mark.parametrize(
    ("header_name", "header_value"),
    [
        ("If-Match", '"any-etag"'),
        ("If-Match", "*"),
        ("If-None-Match", "*"),
    ],
    ids=["if-match-specific-etag", "if-match-star", "if-none-match-star"],
)
async def test_i_precond_004_delete_missing_with_if_match(
    bridge: CalDavWireBridge,
    header_name: str,
    header_value: str,
    spec_policy: PolicyConfig,
) -> None:
    """RFC 9110 §13.2.1: DELETE missing URL with If-Match or If-None-Match returns 404."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    before_tok = await _get_sync_token(bridge, "/work/")
    resp = await bridge.request(
        "DELETE",
        "/work/missing.ics",
        headers={header_name: header_value},
    )
    after_get = await bridge.request("GET", "/work/missing.ics")
    assert after_get.status in (200, 404)
    after_tok = await _get_sync_token(bridge, "/work/")
    assert (
        evaluate_raw(
            "precond_failed_condition_returns_412_and_preserves_state",
            policy=spec_policy,
            before={
                "exists": False,
                "body": None,
                "etag": None,
                "sync_token": before_tok,
            },
            operation={"method": "DELETE", "header": header_name},
            response={"status": resp.status},
            after={
                "exists": after_get.status == 200,
                "body": None if after_get.status == 404 else after_get.body,
                "etag": after_get.header("ETag"),
                "sync_token": after_tok,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-004")
@pytest.mark.parametrize(
    "path",
    ["/missing/", "/no-parent/missing.ics"],
    ids=["collection", "missing-parent"],
)
async def test_i_precond_004_delete_missing_collection_or_parent_with_if_match(
    bridge: CalDavWireBridge, path: str
) -> None:
    """RFC 9110 §13.2.1: DELETE missing collection or resource under missing parent returns 404."""
    resp = await bridge.request("DELETE", path, headers={"If-Match": "*"})
    assert resp.status == 404


@pytest.mark.spec_invariant("I-PRECOND-004")
@pytest.mark.parametrize("method", ["PUT", "DELETE"])
async def test_i_precond_004_weak_etag_in_if_match_rejected(
    bridge: CalDavWireBridge,
    method: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-004: weak ETag W/\"...\" in If-Match MUST fail strong comparison with 412."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    put_resp = await bridge.request(
        "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1
    )
    assert put_resp.status == 201
    etag = put_resp.header("ETag")
    assert etag is not None

    before_get = await bridge.request("GET", "/work/e1.ics")
    assert before_get.status == 200
    before_tok = await _get_sync_token(bridge, "/work/")
    headers = {"If-Match": f"W/{etag}"}
    if method == "PUT":
        headers = {**ICS_HEADERS, **headers}
    weak_resp = await bridge.request(
        method,
        "/work/e1.ics",
        headers=headers,
        body=ICS_V2 if method == "PUT" else None,
    )
    after_get = await bridge.request("GET", "/work/e1.ics")
    assert after_get.status in (200, 404)
    after_tok = await _get_sync_token(bridge, "/work/")
    assert (
        evaluate_raw(
            "precond_failed_condition_returns_412_and_preserves_state",
            policy=spec_policy,
            before={
                "exists": True,
                "body": before_get.body,
                "etag": before_get.header("ETag"),
                "sync_token": before_tok,
            },
            operation={"method": method, "header": "If-Match"},
            response={"status": weak_resp.status},
            after={
                "exists": after_get.status == 200,
                "body": None if after_get.status == 404 else after_get.body,
                "etag": after_get.header("ETag"),
                "sync_token": after_tok,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-005")
async def test_i_precond_005_uid_conflict_rejected(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig
) -> None:
    """I-PRECOND-005: duplicate UID in same collection MUST fail 403/409 with <C:no-uid-conflict/>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1)
    ).status == 201

    before_res = await _snapshot_collection_state(bridge, "/work/")
    before_tok = await _get_sync_token(bridge, "/work/")

    dup_resp = await bridge.request(
        "PUT", "/work/e2.ics", headers=ICS_HEADERS, body=ICS_V1
    )
    after_res = await _snapshot_collection_state(bridge, "/work/")
    after_tok = await _get_sync_token(bridge, "/work/")

    assert (
        evaluate_raw(
            "precond_caldav_domain_rejection_preserves_collection",
            policy=spec_policy,
            before={"resources": before_res, "sync_token": before_tok},
            operation={
                "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
            },
            response={"status": dup_resp.status, "body": dup_resp.body},
            after={"resources": after_res, "sync_token": after_tok},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-005")
async def test_i_precond_005_uid_change_on_overwrite_rejected(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-005: overwriting an existing resource with a different UID MUST fail 403/409."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1)
    ).status == 201

    before_res = await _snapshot_collection_state(bridge, "/work/")
    before_tok = await _get_sync_token(bridge, "/work/")

    bad_resp = await bridge.request(
        "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_OTHER_UID
    )
    after_res = await _snapshot_collection_state(bridge, "/work/")
    after_tok = await _get_sync_token(bridge, "/work/")

    assert (
        evaluate_raw(
            "precond_caldav_domain_rejection_preserves_collection",
            policy=spec_policy,
            before={"resources": before_res, "sync_token": before_tok},
            operation={
                "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
            },
            response={"status": bad_resp.status, "body": bad_resp.body},
            after={"resources": after_res, "sync_token": after_tok},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-005")
@pytest.mark.parametrize(
    ("path", "payload", "expected_error_tag"),
    [
        (
            "/work/method.ics",
            ICS_WITH_METHOD,
            "{urn:ietf:params:xml:ns:caldav}valid-calendar-object-resource",
        ),
        (
            "/work/mixed.ics",
            ICS_MIXED_COMPONENTS,
            "{urn:ietf:params:xml:ns:caldav}valid-calendar-object-resource",
        ),
        (
            "/work/multi-uid.ics",
            ICS_MULTI_UID,
            "{urn:ietf:params:xml:ns:caldav}valid-calendar-object-resource",
        ),
        (
            "/work/malformed.ics",
            b"NOT VALID ICALENDAR DATA",
            "{urn:ietf:params:xml:ns:caldav}valid-calendar-data",
        ),
        (
            "/work/missing-vtz.ics",
            (
                b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
                b"BEGIN:VEVENT\r\nUID:no-vtz@example.com\r\n"
                b"DTSTAMP:20260715T000000Z\r\n"
                b"DTSTART;TZID=X-Custom/NoVTimezone:20260715T100000\r\n"
                b"END:VEVENT\r\nEND:VCALENDAR\r\n"
            ),
            "{urn:ietf:params:xml:ns:caldav}valid-calendar-object-resource",
        ),
        (
            "/work/tz-case.ics",
            (
                b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
                b"BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
                b"BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n"
                b"TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
                b"END:VTIMEZONE\r\n"
                b"BEGIN:VEVENT\r\nUID:case-vtz@example.com\r\n"
                b"DTSTAMP:20260715T000000Z\r\n"
                b"DTSTART;TZID=america/new_york:20260715T100000\r\n"
                b"END:VEVENT\r\nEND:VCALENDAR\r\n"
            ),
            "{urn:ietf:params:xml:ns:caldav}valid-calendar-object-resource",
        ),
        (
            "/work/missing-ver.ics",
            (
                b"BEGIN:VCALENDAR\r\nPRODID:-//Spec//EN\r\n"
                b"BEGIN:VEVENT\r\nUID:no-ver@example.com\r\n"
                b"DTSTAMP:20260715T000000Z\r\n"
                b"DTSTART:20260715T100000Z\r\n"
                b"END:VEVENT\r\nEND:VCALENDAR\r\n"
            ),
            "{urn:ietf:params:xml:ns:caldav}valid-calendar-data",
        ),
        (
            "/work/ver-1.ics",
            ICS_V1.replace(b"VERSION:2.0", b"VERSION:1.0"),
            "{urn:ietf:params:xml:ns:caldav}supported-calendar-data",
        ),
        (
            "/work/nested-vtodo.ics",
            (
                b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
                b"BEGIN:VEVENT\r\nUID:nest-1@example.com\r\n"
                b"DTSTAMP:20260715T000000Z\r\nDTSTART:20260715T100000Z\r\n"
                b"BEGIN:VTODO\r\nUID:nest-1@example.com\r\nSUMMARY:Bad\r\nEND:VTODO\r\n"
                b"END:VEVENT\r\nEND:VCALENDAR\r\n"
            ),
            "{urn:ietf:params:xml:ns:caldav}valid-calendar-object-resource",
        ),
        (
            "/work/nested-valarm-journal.ics",
            (
                b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
                b"BEGIN:VJOURNAL\r\nUID:nest-j@example.com\r\n"
                b"DTSTAMP:20260715T000000Z\r\nDTSTART:20260715T100000Z\r\n"
                b"BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Bad\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n"
                b"END:VJOURNAL\r\nEND:VCALENDAR\r\n"
            ),
            "{urn:ietf:params:xml:ns:caldav}valid-calendar-object-resource",
        ),
    ],
    ids=[
        "method-property",
        "mixed-components",
        "multi-uid",
        "malformed-ical",
        "missing-vtimezone",
        "tzid-case-mismatch",
        "missing-version",
        "version-1-0",
        "nested-vtodo-in-vevent",
        "nested-valarm-in-vjournal",
    ],
)
async def test_i_precond_005_invalid_calendar_object_rejected(
    bridge: CalDavWireBridge,
    path: str,
    payload: bytes,
    expected_error_tag: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-005: invalid calendar object resources MUST fail 403/409 with DAV:error."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    before_res = await _snapshot_collection_state(bridge, "/work/")
    before_tok = await _get_sync_token(bridge, "/work/")

    bad_resp = await bridge.request("PUT", path, headers=ICS_HEADERS, body=payload)
    after_res = await _snapshot_collection_state(bridge, "/work/")
    after_tok = await _get_sync_token(bridge, "/work/")

    assert (
        evaluate_raw(
            "precond_caldav_domain_rejection_preserves_collection",
            policy=spec_policy,
            before={"resources": before_res, "sync_token": before_tok},
            operation={"expected_error_tag": expected_error_tag},
            response={"status": bad_resp.status, "body": bad_resp.body},
            after={"resources": after_res, "sync_token": after_tok},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-005")
async def test_i_precond_005_matching_and_escaped_vtimezone_accepted(
    bridge: CalDavWireBridge,
) -> None:
    """I-PRECOND-005 complement: matching VTIMEZONE (including escaped TZID) succeeds."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    escaped_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VTIMEZONE\r\nTZID:A\\,B\r\n"
        b"BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
        b"TZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
        b"END:VTIMEZONE\r\n"
        b"BEGIN:VEVENT\r\nUID:escaped-vtz@example.com\r\n"
        b"DTSTAMP:20260715T000000Z\r\n"
        b'DTSTART;TZID="A,B":20260715T100000\r\n'
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    resp = await bridge.request(
        "PUT", "/work/esc.ics", headers=ICS_HEADERS, body=escaped_ics
    )
    assert resp.status == 201


@pytest.mark.spec_invariant("I-PRECOND-005")
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_precond_005_copymove_rejects_seeded_missing_vtimezone(
    backend: StoreBackend,
    method: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-005: COPY/MOVE reject pre-seeded missing-VTIMEZONE resource and preserve source and dest."""
    store = MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    await store.create_collection(CollectionPath("/src"), kind=CollectionKind.CALENDAR)
    await store.create_collection(CollectionPath("/dst"), kind=CollectionKind.CALENDAR)
    bad_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:cm-no-vtz@example.com\r\n"
        b"DTSTAMP:20260715T000000Z\r\n"
        b"DTSTART;TZID=X-Custom/NoVTimezone:20260715T100000\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath("/src/no-vtz.ics"),
            etag="seed-vtz-etag",
            ics_data=bad_ics.decode("utf-8"),
            uid="cm-no-vtz@example.com",
        )
    )
    app = create_app(store, default_user="user")
    try:
        async with CalDavWireBridge(app=app) as wire_bridge:
            before_dst = await _snapshot_collection_state(wire_bridge, "/dst/")
            before_tok = await _get_sync_token(wire_bridge, "/dst/")
            resp = await wire_bridge.request(
                method, "/src/no-vtz.ics", headers={"Destination": "/dst/no-vtz.ics"}
            )
            after_dst = await _snapshot_collection_state(wire_bridge, "/dst/")
            after_tok = await _get_sync_token(wire_bridge, "/dst/")
            assert (
                evaluate_raw(
                    "precond_caldav_domain_rejection_preserves_collection",
                    policy=spec_policy,
                    before={"resources": before_dst, "sync_token": before_tok},
                    operation={
                        "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}valid-calendar-object-resource"
                    },
                    response={"status": resp.status, "body": resp.body},
                    after={"resources": after_dst, "sync_token": after_tok},
                )
                == []
            )
            src_probe = await wire_bridge.request("GET", "/src/no-vtz.ics")
            assert src_probe.status == 200
            assert src_probe.body == bad_ics
            assert src_probe.header("ETag") == '"seed-vtz-etag"'
    finally:
        await store.close()


@pytest.mark.spec_invariant("I-PRECOND-005")
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_precond_005_copymove_rejects_seeded_nested_component(
    backend: StoreBackend,
    method: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-005: COPY/MOVE reject pre-seeded nested non-VTIMEZONE component and preserve state."""
    store = MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    await store.create_collection(CollectionPath("/src"), kind=CollectionKind.CALENDAR)
    await store.create_collection(CollectionPath("/dst"), kind=CollectionKind.CALENDAR)
    bad_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:cm-nested@example.com\r\n"
        b"DTSTAMP:20260715T000000Z\r\nDTSTART:20260715T100000Z\r\n"
        b"BEGIN:VTODO\r\nUID:cm-nested@example.com\r\nSUMMARY:Bad\r\nEND:VTODO\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath("/src/nested.ics"),
            etag="seed-nest-etag",
            ics_data=bad_ics.decode("utf-8"),
            uid="cm-nested@example.com",
        )
    )
    app = create_app(store, default_user="user")
    try:
        async with CalDavWireBridge(app=app) as wire_bridge:
            before_dst = await _snapshot_collection_state(wire_bridge, "/dst/")
            before_tok = await _get_sync_token(wire_bridge, "/dst/")
            resp = await wire_bridge.request(
                method, "/src/nested.ics", headers={"Destination": "/dst/nested.ics"}
            )
            after_dst = await _snapshot_collection_state(wire_bridge, "/dst/")
            after_tok = await _get_sync_token(wire_bridge, "/dst/")
            assert (
                evaluate_raw(
                    "precond_caldav_domain_rejection_preserves_collection",
                    policy=spec_policy,
                    before={"resources": before_dst, "sync_token": before_tok},
                    operation={
                        "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}valid-calendar-object-resource"
                    },
                    response={"status": resp.status, "body": resp.body},
                    after={"resources": after_dst, "sync_token": after_tok},
                )
                == []
            )
            src_probe = await wire_bridge.request("GET", "/src/nested.ics")
            assert src_probe.status == 200
            assert src_probe.body == bad_ics
            assert src_probe.header("ETag") == '"seed-nest-etag"'
    finally:
        await store.close()


@pytest.mark.spec_invariant("I-PRECOND-006")
@pytest.mark.parametrize(
    (
        "method",
        "if_match_kind",
        "if_none_match_kind",
        "ius_offset",
        "ims_offset",
        "range_header",
    ),
    [
        ("PUT", None, None, -1, None, None),
        ("PUT", None, None, 0, None, None),
        ("PUT", None, None, 1, None, None),
        ("PUT", "match", None, -10, None, None),
        ("PUT", "stale", None, 10, None, None),
        ("PUT", None, None, None, 365 * 86400, None),
        ("PUT", None, None, "invalid", None, None),
        ("DELETE", None, None, -1, None, None),
        ("DELETE", None, None, 0, None, None),
        ("DELETE", None, None, None, 365 * 86400, None),
        ("GET", None, None, -1, None, None),
        ("GET", None, "match", -1, None, None),
        ("GET", "match", None, -10, None, None),
        ("GET", None, None, None, -1, None),
        ("GET", None, None, None, 0, None),
        ("GET", None, None, None, 365 * 86400, None),
        ("GET", None, None, None, 0, "bytes=0-4"),
        ("GET", None, "miss", None, 365 * 86400, None),
        ("GET", None, "match", None, -1, None),
        ("GET", None, None, None, "invalid", None),
        ("HEAD", None, None, -1, None, None),
        ("HEAD", None, None, None, -1, None),
        ("HEAD", None, None, None, 0, None),
        ("HEAD", None, None, None, 365 * 86400, None),
    ],
    ids=[
        "put-ius-stale-412",
        "put-ius-equal-204",
        "put-ius-newer-204",
        "put-if-match-overrides-stale-ius",
        "put-stale-if-match-overrides-fresh-ius",
        "put-ignores-ims",
        "put-ignores-invalid-ius",
        "delete-ius-stale-412",
        "delete-ius-equal-204",
        "delete-ignores-ims",
        "get-ius-stale-412",
        "get-ius-stale-before-matching-inm-412",
        "get-if-match-overrides-stale-ius",
        "get-ims-older-200",
        "get-ims-equal-304",
        "get-ims-future-304",
        "get-ims-equal-with-range-304",
        "get-inm-miss-overrides-future-ims-200",
        "get-inm-match-overrides-older-ims-304",
        "get-ignores-invalid-ims",
        "head-ius-stale-412",
        "head-ims-older-200",
        "head-ims-equal-304",
        "head-ims-future-304",
    ],
)
async def test_i_precond_006_conditional_date_matrix(
    bridge: CalDavWireBridge,
    method: str,
    if_match_kind: str | None,
    if_none_match_kind: str | None,
    ius_offset: int | str | None,
    ims_offset: int | str | None,
    range_header: str | None,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-006: live RFC 9110 §13.1.3/§13.1.4/§13.2.2 conditional-date matrix."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1)
    ).status == 201
    before_get = await bridge.request("GET", "/work/e1.ics")
    assert before_get.status == 200
    etag = before_get.header("ETag")
    lm = before_get.header("Last-Modified")
    assert etag is not None and lm is not None
    lm_dt = parsedate_to_datetime(lm)
    before_tok = await _get_sync_token(bridge, "/work/")

    tag_map = {"match": etag, "stale": '"stale"', "miss": '"other"', None: None}
    if_match = tag_map[if_match_kind]
    if_none_match = tag_map[if_none_match_kind]
    date_map = {
        "If-Unmodified-Since": (
            ius_offset
            if isinstance(ius_offset, str)
            else (
                format_datetime(lm_dt + timedelta(seconds=ius_offset), usegmt=True)
                if ius_offset is not None
                else None
            )
        ),
        "If-Modified-Since": (
            ims_offset
            if isinstance(ims_offset, str)
            else (
                format_datetime(lm_dt + timedelta(seconds=ims_offset), usegmt=True)
                if ims_offset is not None
                else None
            )
        ),
    }
    optional_headers = {
        "If-Match": if_match,
        "If-None-Match": if_none_match,
        **date_map,
        "Range": range_header,
    }
    headers = {k: v for k, v in optional_headers.items() if v is not None}
    if method == "PUT":
        headers = {**ICS_HEADERS, **headers}

    resp = await bridge.request(
        method,
        "/work/e1.ics",
        headers=headers,
        body=ICS_V2 if method == "PUT" else None,
    )
    after_get = await bridge.request("GET", "/work/e1.ics")
    assert after_get.status in (200, 404)
    after_tok = await _get_sync_token(bridge, "/work/")
    assert (
        evaluate_raw(
            "precond_conditional_date_evaluation",
            policy=spec_policy,
            before={
                "exists": True,
                "body": before_get.body,
                "etag": etag,
                "last_modified": lm,
                "sync_token": before_tok,
            },
            operation={
                "method": method,
                "if_match": if_match,
                "if_none_match": if_none_match,
                "if_unmodified_since": date_map["If-Unmodified-Since"],
                "if_modified_since": date_map["If-Modified-Since"],
            },
            response={
                "status": resp.status,
                "body_len": len(resp.body),
                "etag": resp.header("ETag"),
                "last_modified": resp.header("Last-Modified"),
                "cache_control": resp.header("Cache-Control"),
            },
            after={
                "exists": after_get.status == 200,
                "body": None if after_get.status == 404 else after_get.body,
                "etag": after_get.header("ETag"),
                "sync_token": after_tok,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-006")
@pytest.mark.parametrize("method", ["GET", "HEAD", "DELETE", "PUT"])
async def test_i_precond_006_unmapped_targets(
    bridge: CalDavWireBridge,
    method: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-006: unmapped GET/HEAD/DELETE return 404; unmapped PUT ignores stale date."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    ius = "Wed, 15 Jul 2020 10:00:00 GMT"
    ims = "Wed, 15 Jul 2030 10:00:00 GMT"
    headers = {"If-Unmodified-Since": ius, "If-Modified-Since": ims}
    if method == "PUT":
        headers = {**ICS_HEADERS, **headers}
    resp = await bridge.request(
        method,
        "/work/missing.ics",
        headers=headers,
        body=ICS_V1 if method == "PUT" else None,
    )
    after_get = await bridge.request("GET", "/work/missing.ics")
    assert after_get.status in (200, 404)
    assert (
        evaluate_raw(
            "precond_conditional_date_evaluation",
            policy=spec_policy,
            before={
                "exists": False,
                "body": None,
                "etag": None,
                "last_modified": None,
            },
            operation={
                "method": method,
                "if_match": None,
                "if_none_match": None,
                "if_unmodified_since": ius,
                "if_modified_since": ims,
            },
            response={
                "status": resp.status,
                "body_len": len(resp.body),
                "etag": resp.header("ETag"),
                "last_modified": resp.header("Last-Modified"),
                "cache_control": resp.header("Cache-Control"),
            },
            after={
                "exists": after_get.status == 200,
                "body": None if after_get.status == 404 else after_get.body,
                "etag": after_get.header("ETag"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-PRECOND-006")
async def test_i_precond_006_obsolete_dates_and_duplicate_headers(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-006: obsolete HTTP-date formats yield 304; duplicate date headers are ignored."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1)
    ).status == 201
    before_get = await bridge.request("GET", "/work/e1.ics")
    assert before_get.status == 200
    lm = before_get.header("Last-Modified")
    etag = before_get.header("ETag")
    assert lm is not None and etag is not None
    lm_dt = parsedate_to_datetime(lm)

    rfc850 = lm_dt.strftime("%A, %d-%b-%y %H:%M:%S GMT")
    asctime = (
        f"{lm_dt.strftime('%a %b')} {lm_dt.day:2d} {lm_dt.strftime('%H:%M:%S %Y')}"
    )
    stale_rfc850 = (lm_dt - timedelta(seconds=1)).strftime("%A, %d-%b-%y %H:%M:%S GMT")
    for method, header_name, hdr_val in (
        ("GET", "If-Modified-Since", rfc850),
        ("GET", "If-Modified-Since", asctime),
        ("PUT", "If-Unmodified-Since", stale_rfc850),
    ):
        req_headers = (
            {**ICS_HEADERS, header_name: hdr_val}
            if method == "PUT"
            else {header_name: hdr_val}
        )
        resp = await bridge.request(
            method,
            "/work/e1.ics",
            headers=req_headers,
            body=ICS_V2 if method == "PUT" else None,
        )
        assert (
            evaluate_raw(
                "precond_conditional_date_evaluation",
                policy=spec_policy,
                before={
                    "exists": True,
                    "body": before_get.body,
                    "etag": etag,
                    "last_modified": lm,
                },
                operation={
                    "method": method,
                    "if_match": None,
                    "if_none_match": None,
                    "if_unmodified_since": (
                        hdr_val if header_name == "If-Unmodified-Since" else None
                    ),
                    "if_modified_since": (
                        hdr_val if header_name == "If-Modified-Since" else None
                    ),
                },
                response={
                    "status": resp.status,
                    "body_len": len(resp.body),
                    "etag": resp.header("ETag"),
                    "last_modified": resp.header("Last-Modified"),
                    "cache_control": resp.header("Cache-Control"),
                },
                after={"exists": True, "body": before_get.body, "etag": etag},
            )
            == []
        )

    dup_ims = await bridge.request(
        "GET",
        "/work/e1.ics",
        headers=[("If-Modified-Since", lm), ("If-Modified-Since", lm)],
    )
    assert dup_ims.status == 200
    comma_ims = await bridge.request(
        "GET", "/work/e1.ics", headers={"If-Modified-Since": f"{lm}, {lm}"}
    )
    assert comma_ims.status == 200
    dup_ius = await bridge.request(
        "PUT",
        "/work/e1.ics",
        headers=[
            *ICS_HEADERS.items(),
            ("If-Unmodified-Since", stale_rfc850),
            ("If-Unmodified-Since", stale_rfc850),
        ],
        body=ICS_V1,
    )
    assert dup_ius.status in (200, 204)


@pytest.mark.spec_invariant("I-PRECOND-006")
@pytest.mark.parametrize("method", ["GET", "HEAD", "PUT", "DELETE"])
@pytest.mark.parametrize("caller_kind", ["anonymous", "bob"])
@pytest.mark.parametrize("target", ["/work/e1.ics", "/work/missing.ics"])
async def test_i_precond_006_acl_before_conditional_dates(
    multi_user_bridge: CalDavWireBridge,
    method: str,
    caller_kind: str,
    target: str,
) -> None:
    """RFC 4918 §8.5: unauthorized callers get 403 on mapped and unmapped targets alike."""
    alice = user_headers("alice")
    caller = {} if caller_kind == "anonymous" else user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/work/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/work/e1.ics", headers={**ICS_HEADERS, **alice}, body=ICS_V1
        )
    ).status == 201
    headers = {
        **caller,
        "If-Unmodified-Since": "Wed, 15 Jul 2020 10:00:00 GMT",
        "If-Modified-Since": "Wed, 15 Jul 2030 10:00:00 GMT",
    }
    if method == "PUT":
        headers = {**ICS_HEADERS, **headers}
    resp = await multi_user_bridge.request(
        method,
        target,
        headers=headers,
        body=ICS_V2 if method == "PUT" else None,
    )
    assert resp.status == 403
    assert resp.header("ETag") is None
    assert resp.header("Last-Modified") is None


@pytest.mark.spec_invariant("I-PRECOND-006")
async def test_i_precond_006_copymove_and_proppatch_dates(
    bridge: CalDavWireBridge,
) -> None:
    """COPY, MOVE, and PROPPATCH enforce If-Unmodified-Since without mutation and ignore If-Modified-Since."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/dst/")).status == 201
    assert (
        await bridge.request("PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1)
    ).status == 201
    stale = "Wed, 15 Jul 2020 10:00:00 GMT"
    future = "Wed, 15 Jul 2030 10:00:00 GMT"
    proppatch_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:test:">'
        b"<D:set><D:prop><X:note>hi</X:note></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    propfind_note = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:X="urn:test:">'
        b"<D:prop><X:note/></D:prop></D:propfind>"
    )

    assert (
        await bridge.request(
            "COPY",
            "/work/e1.ics",
            headers={"Destination": "/work/c1.ics", "If-Unmodified-Since": stale},
        )
    ).status == 412
    assert (await bridge.request("GET", "/work/c1.ics")).status == 404
    assert (
        await bridge.request(
            "MOVE",
            "/work/e1.ics",
            headers={"Destination": "/work/m1.ics", "If-Unmodified-Since": stale},
        )
    ).status == 412
    assert (await bridge.request("GET", "/work/m1.ics")).status == 404
    assert (await bridge.request("GET", "/work/e1.ics")).body == ICS_V1
    assert (
        await bridge.request(
            "PROPPATCH",
            "/work/e1.ics",
            headers={**XML_HEADERS, "If-Unmodified-Since": stale},
            body=proppatch_body,
        )
    ).status == 412
    pf_before = await bridge.request(
        "PROPFIND",
        "/work/e1.ics",
        headers={"Depth": "0", **XML_HEADERS},
        body=propfind_note,
    )
    assert (
        _extract_200_prop(
            parse_multistatus_verbatim(pf_before.body).entries[0], "{urn:test:}note"
        )
        is None
    )
    assert (
        await bridge.request(
            "PROPPATCH",
            "/work/e1.ics",
            headers={**XML_HEADERS, "If-Modified-Since": future},
            body=proppatch_body,
        )
    ).status == 207
    pf_after = await bridge.request(
        "PROPFIND",
        "/work/e1.ics",
        headers={"Depth": "0", **XML_HEADERS},
        body=propfind_note,
    )
    assert (
        _extract_200_prop(
            parse_multistatus_verbatim(pf_after.body).entries[0], "{urn:test:}note"
        )
        == "hi"
    )
    assert (
        await bridge.request(
            "COPY",
            "/work/e1.ics",
            headers={"Destination": "/dst/c2.ics", "If-Modified-Since": future},
        )
    ).status == 201
    assert (
        await bridge.request(
            "MOVE",
            "/work/e1.ics",
            headers={"Destination": "/work/m2.ics", "If-Modified-Since": future},
        )
    ).status == 201


def _ics(uid: str, summary: str) -> bytes:
    return (
        f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        f"BEGIN:VEVENT\r\nUID:{uid}\r\n"
        f"DTSTAMP:20260715T000000Z\r\n"
        f"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        f"SUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    ).encode()


_VALIDATOR_STORES = {
    "memory": lambda _tmp: MemoryStore(),
    "sqlite": lambda _tmp: SQLiteStore(":memory:"),
    "filesystem": lambda tmp: FilesystemStore(tmp / "caldav"),
}


@pytest.mark.spec_invariant("I-PRECOND-007")
@pytest.mark.parametrize("backend", ["memory", "sqlite", "filesystem"])
async def test_i_precond_007_last_modified_validator_lifecycle(
    backend: str,
    tmp_path: Path,
    spec_policy: PolicyConfig,
) -> None:
    """I-PRECOND-007: Last-Modified advances on PUT/DELETE+PUT/COPY/MOVE changes and stays stable on unchanged PUT."""
    store = _VALIDATOR_STORES[backend](tmp_path)
    app = create_app(store, default_user="user")
    unchanged_v1 = _ics("lm-unchanged@example.com", "Unchanged V1")
    changed_v1 = _ics("lm-changed@example.com", "Changed V1")
    changed_v2 = _ics("lm-changed@example.com", "Changed V2")
    recreate_v1 = _ics("lm-recreate@example.com", "Recreate V1")
    copy_dst_v1 = _ics("lm-copy@example.com", "Copy V1")
    copy_src_v2 = _ics("lm-copy@example.com", "Copy V2")
    move_dst_v1 = _ics("lm-move@example.com", "Move V1")
    move_src_v2 = _ics("lm-move@example.com", "Move V2")
    try:
        async with CalDavWireBridge(app=app) as wire_bridge:
            assert (await wire_bridge.request("MKCALENDAR", "/work/")).status == 201
            assert (await wire_bridge.request("MKCALENDAR", "/src/")).status == 201
            initial: dict[str, tuple[bytes, str]] = {}
            for path, payload in (
                ("/work/unchanged.ics", unchanged_v1),
                ("/work/changed.ics", changed_v1),
                ("/work/recreate.ics", recreate_v1),
                ("/work/copy-dst.ics", copy_dst_v1),
                ("/work/move-dst.ics", move_dst_v1),
                ("/src/copy-src.ics", copy_src_v2),
                ("/src/move-src.ics", move_src_v2),
            ):
                assert (
                    await wire_bridge.request(
                        "PUT", path, headers=ICS_HEADERS, body=payload
                    )
                ).status == 201
                g = await wire_bridge.request("GET", path)
                assert g.status == 200
                lm = g.header("Last-Modified")
                assert lm is not None
                initial[path] = (g.body, lm)

            await asyncio.sleep(1.1)

            assert (
                await wire_bridge.request(
                    "PUT", "/work/unchanged.ics", headers=ICS_HEADERS, body=unchanged_v1
                )
            ).status in (200, 204)
            assert (
                await wire_bridge.request(
                    "PUT", "/work/changed.ics", headers=ICS_HEADERS, body=changed_v2
                )
            ).status in (200, 204)
            assert (
                await wire_bridge.request("DELETE", "/work/recreate.ics")
            ).status == 204
            assert (
                await wire_bridge.request(
                    "PUT", "/work/recreate.ics", headers=ICS_HEADERS, body=recreate_v1
                )
            ).status == 201
            assert (
                await wire_bridge.request(
                    "COPY",
                    "/src/copy-src.ics",
                    headers={"Destination": "/work/copy-dst.ics", "Overwrite": "T"},
                )
            ).status == 204
            assert (
                await wire_bridge.request(
                    "MOVE",
                    "/src/move-src.ics",
                    headers={"Destination": "/work/move-dst.ics", "Overwrite": "T"},
                )
            ).status == 204

            for path, in_place in (
                ("/work/unchanged.ics", True),
                ("/work/changed.ics", True),
                ("/work/recreate.ics", False),
                ("/work/copy-dst.ics", False),
                ("/work/move-dst.ics", False),
            ):
                after_get = await wire_bridge.request("GET", path)
                assert after_get.status == 200
                after_lm = after_get.header("Last-Modified")
                pf = await wire_bridge.request(
                    "PROPFIND",
                    path,
                    headers={"Depth": "0", **XML_HEADERS},
                    body=(
                        b'<?xml version="1.0" encoding="utf-8"?>'
                        b'<D:propfind xmlns:D="DAV:"><D:prop><D:getlastmodified/></D:prop></D:propfind>'
                    ),
                )
                assert pf.status == 207
                assert (
                    _extract_200_prop(
                        parse_multistatus_verbatim(pf.body).entries[0],
                        "{DAV:}getlastmodified",
                    )
                    == after_lm
                )
                before_body, before_lm = initial[path]
                assert (
                    evaluate_raw(
                        "precond_last_modified_validator_lifecycle",
                        policy=spec_policy,
                        before={"body": before_body, "last_modified": before_lm},
                        operation={"in_place": in_place},
                        after={"body": after_get.body, "last_modified": after_lm},
                    )
                    == []
                )
    finally:
        await store.close()
