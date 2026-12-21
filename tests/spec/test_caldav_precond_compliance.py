"""Live wire compliance suite for `I-PRECOND-001` .. `I-PRECOND-005`.

Runs clean-room RFC precondition invariants against `CalDavRouter` over real HTTP
via the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
Confirmed defects in `icaldav` are tracked as explicit `@pytest.mark.xfail(strict=True)`
burndown entries rather than silently normalized away.
"""

from __future__ import annotations

import pytest

from .caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimMultiStatusEntry,
    VerbatimProperty,
    parse_multistatus_verbatim,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import ICALDAV_SERVER_POLICY

ICS_HEADERS = {"Content-Type": "text/calendar; charset=utf-8"}

ICS_V1 = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:precond-1@example.com\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
    b"SUMMARY:Version 1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

ICS_V2 = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:precond-1@example.com\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
    b"SUMMARY:Version 2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

ICS_V3 = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:precond-1@example.com\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
    b"SUMMARY:Version 3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

ICS_OTHER_UID = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:precond-other@example.com\r\n"
    b"DTSTART:20260715T120000Z\r\nDTEND:20260715T130000Z\r\n"
    b"SUMMARY:Other UID\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

ICS_WITH_METHOD = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"METHOD:PUBLISH\r\n"
    b"BEGIN:VEVENT\r\nUID:method-event@example.com\r\n"
    b"DTSTART:20260715T140000Z\r\nDTEND:20260715T150000Z\r\n"
    b"SUMMARY:Invalid Method\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

ICS_MIXED_COMPONENTS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:mixed-1@example.com\r\n"
    b"DTSTART:20260715T140000Z\r\nSUMMARY:Event\r\nEND:VEVENT\r\n"
    b"BEGIN:VTODO\r\nUID:mixed-1@example.com\r\n"
    b"SUMMARY:Todo\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
)

ICS_MULTI_UID = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:multi-a@example.com\r\n"
    b"DTSTART:20260715T140000Z\r\nSUMMARY:A\r\nEND:VEVENT\r\n"
    b"BEGIN:VEVENT\r\nUID:multi-b@example.com\r\n"
    b"DTSTART:20260715T150000Z\r\nSUMMARY:B\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

BACKENDS: tuple[StoreBackend, ...] = ("memory", "sqlite")


def _is_200_status(status: str | None) -> bool:
    if status is None:
        return False
    parts = status.split()
    return len(parts) >= 2 and parts[1] == "200"


def _extract_200_prop(entry: VerbatimMultiStatusEntry, clark_tag: str) -> str | None:
    """Extract a single #PCDATA property across all `200 OK` propstat blocks strictly."""
    matches: list[VerbatimProperty] = []
    for ps in entry.propstats:
        if _is_200_status(ps.status):
            matches.extend(ps.props_by_tag(clark_tag))
    assert len(matches) <= 1, f"Duplicate {clark_tag} across 200 propstats: {matches!r}"
    if not matches:
        return None
    assert (
        matches[0].child_tags == ()
    ), f"Expected #PCDATA for {clark_tag}, got child elements {matches[0].child_tags!r}"
    return matches[0].text


async def _get_sync_token(bridge: CalDavWireBridge, collection: str) -> str:
    resp = await bridge.request(
        "PROPFIND",
        collection,
        headers={"Depth": "0"},
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>'
        ),
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    assert len(ms.entries) == 1
    assert ms.entries[0].href == collection
    token = _extract_200_prop(ms.entries[0], "{DAV:}sync-token")
    assert (
        token is not None and token != ""
    ), f"Expected non-empty 200 OK DAV:sync-token on {collection}, got {token!r}"
    return token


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
    resp = await bridge.request("PROPFIND", path, headers={"Depth": "0"}, body=body)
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
        headers={"Depth": "1"},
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


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_precond_001_strong_etag_and_getetag_consistency(
    backend: StoreBackend,
) -> None:
    """I-PRECOND-001: GET ETag is strong and matches PROPFIND (explicit & allprop, create & update)."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        for expected_status, body in ((201, ICS_V1), (204, ICS_V2)):
            put_resp = await bridge.request(
                "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=body
            )
            assert put_resp.status == expected_status

            get_resp = await bridge.request("GET", "/work/e1.ics")
            assert get_resp.status == 200
            for allprop in (False, True):
                pf_etag = await _get_propfind_etag(
                    bridge, "/work/e1.ics", allprop=allprop
                )
                assert (
                    evaluate_raw(
                        "precond_strong_etag_and_getetag_consistency",
                        policy=ICALDAV_SERVER_POLICY,
                        response={
                            "get_etag": get_resp.header("ETag"),
                            "propfind_getetag": pf_etag,
                        },
                    )
                    == []
                )

        # Also exercise full collection snapshot helper in a non-xfail test
        assert await _snapshot_collection_state(bridge, "/work/") == {
            "/work/e1.ics": (get_resp.header("ETag"), ICS_V2)
        }


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_precond_002_etag_not_reused_on_update_or_recreate(
    backend: StoreBackend,
) -> None:
    """I-PRECOND-002: distinct representations get distinct ETags (including across DELETE+recreate)."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1
            )
        ).status == 201
        get_v1 = await bridge.request("GET", "/work/e1.ics")
        assert get_v1.status == 200

        # Direct in-place update
        assert (
            await bridge.request(
                "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V2
            )
        ).status == 204
        get_v2 = await bridge.request("GET", "/work/e1.ics")
        assert get_v2.status == 200
        assert (
            evaluate_raw(
                "precond_etag_not_reused_for_different_body",
                policy=ICALDAV_SERVER_POLICY,
                before={"body": get_v1.body, "etag": get_v1.header("ETag")},
                operation={"in_place": True},
                after={"body": get_v2.body, "etag": get_v2.header("ETag")},
            )
            == []
        )

        # Delete + recreate with a distinct third body (catches counter-reset-to-"1" bugs)
        assert (await bridge.request("DELETE", "/work/e1.ics")).status == 204
        assert (
            await bridge.request(
                "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V3
            )
        ).status == 201
        get_v3 = await bridge.request("GET", "/work/e1.ics")
        assert get_v3.status == 200
        for prior in (get_v1, get_v2):
            assert (
                evaluate_raw(
                    "precond_etag_not_reused_for_different_body",
                    policy=ICALDAV_SERVER_POLICY,
                    before={"body": prior.body, "etag": prior.header("ETag")},
                    operation={"in_place": False},
                    after={"body": get_v3.body, "etag": get_v3.header("ETag")},
                )
                == []
            )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_precond_002_identical_put_keeps_etag_stable(
    backend: StoreBackend,
) -> None:
    """Policy IdenticalPutEtagMode.STABLE: in-place identical-byte PUT keeps strong ETag stable."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1
            )
        ).status == 201
        get1 = await bridge.request("GET", "/work/e1.ics")
        assert get1.status == 200

        assert (
            await bridge.request(
                "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1
            )
        ).status == 204
        get2 = await bridge.request("GET", "/work/e1.ics")
        assert get2.status == 200

        assert (
            evaluate_raw(
                "precond_etag_not_reused_for_different_body",
                policy=ICALDAV_SERVER_POLICY,
                before={"body": get1.body, "etag": get1.header("ETag")},
                operation={"in_place": True},
                after={"body": get2.body, "etag": get2.header("ETag")},
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_precond_003_put_etag_octet_equality(backend: StoreBackend) -> None:
    """I-PRECOND-003: PUT strong ETag matches GET ETag and octet-equal stored bytes (create & update)."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        for expected_status, body in ((201, ICS_V1), (204, ICS_V2)):
            put_resp = await bridge.request(
                "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=body
            )
            assert put_resp.status == expected_status
            get_resp = await bridge.request("GET", "/work/e1.ics")
            assert get_resp.status == 200

            violations = evaluate_raw(
                "precond_put_etag_octet_equality",
                policy=ICALDAV_SERVER_POLICY,
                operation={"request_body": body},
                response={
                    "status": put_resp.status,
                    "put_etag": put_resp.header("ETag"),
                },
                after={"body": get_resp.body, "etag": get_resp.header("ETag")},
            )
            assert violations == []


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("if_match", ["*", '"any-etag"'], ids=["star", "specific-etag"])
async def test_i_precond_004_put_missing_with_if_match(
    backend: StoreBackend, if_match: str
) -> None:
    """I-PRECOND-004: PUT with If-Match on unmapped URL returns 412 without creating resource."""
    async with CalDavWireBridge(backend=backend) as bridge:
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
                policy=ICALDAV_SERVER_POLICY,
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


@pytest.mark.parametrize("backend", BACKENDS)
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
    backend: StoreBackend,
    method: str,
    header_name: str,
    header_template: str,
) -> None:
    """I-PRECOND-004: failed conditional headers on existing resource return 412 without mutation."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1
            )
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
                policy=ICALDAV_SERVER_POLICY,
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


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_precond_004_passing_precondition_complements(
    backend: StoreBackend,
) -> None:
    """Complement checks: satisfied If-Match / If-None-Match preconditions MUST succeed."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201

        # If-None-Match: * on missing resource succeeds (201)
        r1 = await bridge.request(
            "PUT",
            "/work/e1.ics",
            headers={**ICS_HEADERS, "If-None-Match": "*"},
            body=ICS_V1,
        )
        assert r1.status == 201
        etag1 = r1.header("ETag")
        assert etag1 is not None

        # Multi-ETag If-Match containing current ETag succeeds (204)
        r2 = await bridge.request(
            "PUT",
            "/work/e1.ics",
            headers={**ICS_HEADERS, "If-Match": f'"wrong", {etag1}'},
            body=ICS_V2,
        )
        assert r2.status == 204

        # If-Match: * on existing resource succeeds (204)
        r3 = await bridge.request(
            "PUT",
            "/work/e1.ics",
            headers={**ICS_HEADERS, "If-Match": "*"},
            body=ICS_V3,
        )
        assert r3.status == 204

        # If-None-Match with non-matching ETag succeeds (204)
        r4 = await bridge.request(
            "PUT",
            "/work/e1.ics",
            headers={**ICS_HEADERS, "If-None-Match": '"different-etag"'},
            body=ICS_V1,
        )
        assert r4.status == 204


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("if_match", ['"any-etag"', "*"], ids=["specific-etag", "star"])
async def test_i_precond_004_delete_missing_with_if_match(
    backend: StoreBackend, if_match: str
) -> None:
    """Policy DeleteMissingIfMatchMode.RETURN_412: DELETE missing URL with If-Match -> 412."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        before_tok = await _get_sync_token(bridge, "/work/")
        resp = await bridge.request(
            "DELETE",
            "/work/missing.ics",
            headers={"If-Match": if_match},
        )
        after_get = await bridge.request("GET", "/work/missing.ics")
        assert after_get.status in (200, 404)
        after_tok = await _get_sync_token(bridge, "/work/")
        assert (
            evaluate_raw(
                "precond_failed_condition_returns_412_and_preserves_state",
                policy=ICALDAV_SERVER_POLICY,
                before={
                    "exists": False,
                    "body": None,
                    "etag": None,
                    "sync_token": before_tok,
                },
                operation={"method": "DELETE", "header": "If-Match"},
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


@pytest.mark.xfail(
    strict=True,
    reason="I-PRECOND-004 burndown: _normalize_etag strips W/ so If-Match accepts weak ETags",
)
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("method", ["PUT", "DELETE"])
async def test_i_precond_004_weak_etag_in_if_match_rejected(
    backend: StoreBackend, method: str
) -> None:
    """I-PRECOND-004: weak ETag W/\"...\" in If-Match MUST fail strong comparison with 412."""
    async with CalDavWireBridge(backend=backend) as bridge:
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
                policy=ICALDAV_SERVER_POLICY,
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


@pytest.mark.xfail(
    strict=True,
    reason="I-PRECOND-005 burndown: PUT does not enforce CALDAV:no-uid-conflict (duplicate UID in collection)",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_precond_005_uid_conflict_rejected(backend: StoreBackend) -> None:
    """I-PRECOND-005: duplicate UID in same collection MUST fail 403/409 with <C:no-uid-conflict/>."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1
            )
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
                policy=ICALDAV_SERVER_POLICY,
                before={"resources": before_res, "sync_token": before_tok},
                operation={
                    "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
                },
                response={"status": dup_resp.status, "body": dup_resp.body},
                after={"resources": after_res, "sync_token": after_tok},
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-PRECOND-005 burndown: PUT does not reject overwriting an existing resource with a different UID",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_precond_005_uid_change_on_overwrite_rejected(
    backend: StoreBackend,
) -> None:
    """I-PRECOND-005: overwriting an existing resource with a different UID MUST fail 403/409."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/e1.ics", headers=ICS_HEADERS, body=ICS_V1
            )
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
                policy=ICALDAV_SERVER_POLICY,
                before={"resources": before_res, "sync_token": before_tok},
                operation={
                    "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
                },
                response={"status": bad_resp.status, "body": bad_resp.body},
                after={"resources": after_res, "sync_token": after_tok},
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-PRECOND-005 burndown: PUT does not validate RFC 4791 §4.1 / §5.3.2.1 calendar object validity",
)
@pytest.mark.parametrize("backend", BACKENDS)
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
    ],
    ids=["method-property", "mixed-components", "multi-uid", "malformed-ical"],
)
async def test_i_precond_005_invalid_calendar_object_rejected(
    backend: StoreBackend,
    path: str,
    payload: bytes,
    expected_error_tag: str,
) -> None:
    """I-PRECOND-005: invalid calendar object resources MUST fail 403/409 with DAV:error."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        before_res = await _snapshot_collection_state(bridge, "/work/")
        before_tok = await _get_sync_token(bridge, "/work/")

        bad_resp = await bridge.request("PUT", path, headers=ICS_HEADERS, body=payload)
        after_res = await _snapshot_collection_state(bridge, "/work/")
        after_tok = await _get_sync_token(bridge, "/work/")

        assert (
            evaluate_raw(
                "precond_caldav_domain_rejection_preserves_collection",
                policy=ICALDAV_SERVER_POLICY,
                before={"resources": before_res, "sync_token": before_tok},
                operation={"expected_error_tag": expected_error_tag},
                response={"status": bad_resp.status, "body": bad_resp.body},
                after={"resources": after_res, "sync_token": after_tok},
            )
            == []
        )
