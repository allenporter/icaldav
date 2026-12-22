"""Concurrent linearizability verification against `ReferenceCalDavOracle`.

Runs conflicting HTTP requests concurrently via `asyncio.gather` against both
`memory` and `sqlite` backends and verifies that the observed responses and final
state match at least one valid sequential linearization of `ReferenceCalDavOracle`.
"""

from __future__ import annotations

import asyncio
import itertools

import pytest

from .caldav_bridge import CalDavWireBridge
from .invariant_registry import is_strong_etag
from .reference_oracle import ReferenceCalDavOracle
from .wire_helpers import (
    ICS_HEADERS,
    get_sync_token,
    make_ics,
    sync_delta,
)


_PUT_TOCTOU_RACE = pytest.mark.xfail(
    strict=True,
    reason=(
        "Confirmed TOCTOU lost-update race in ResourceHandler.handle_put: "
        "concurrent If-None-Match:* and If-Match preconditions are checked "
        "before save_resource without per-resource/collection serialization"
    ),
)


@_PUT_TOCTOU_RACE
async def test_concurrent_if_none_match_star_creation_is_linearizable(
    bridge: CalDavWireBridge,
) -> None:
    """Concurrent PUTs with `If-None-Match: *` MUST admit exactly one 201 winner and N-1 412s."""
    assert (await bridge.request("MKCALENDAR", "/race/")).status == 201

    for round_idx in range(5):
        uid = f"uid-race-create-{round_idx}"
        href = f"/race/item-{round_idx}.ics"
        writers = [(f"writer-{i}", make_ics(uid, f"Writer-{i}")) for i in range(4)]

        # Compute all valid sequential linearizations from ReferenceCalDavOracle
        valid_outcomes: set[tuple[tuple[int, ...], bytes]] = set()
        for perm in itertools.permutations(range(len(writers))):
            oracle = ReferenceCalDavOracle()
            oracle.mkcalendar("/race/")
            statuses = [0] * len(writers)
            for idx in perm:
                _, body = writers[idx]
                res = oracle.put(
                    "/race/",
                    href,
                    body,
                    uid=uid,
                    if_none_match="*",
                )
                statuses[idx] = res.status
            final_body = oracle.get("/race/", href).body
            assert final_body is not None
            valid_outcomes.add((tuple(statuses), final_body))

        responses = await asyncio.gather(
            *(
                bridge.request(
                    "PUT",
                    href,
                    headers={**ICS_HEADERS, "If-None-Match": "*"},
                    body=body,
                )
                for _, body in writers
            )
        )
        observed_statuses = tuple(r.status for r in responses)
        final_get = await bridge.request("GET", href)
        assert final_get.status == 200
        assert is_strong_etag(final_get.header("ETag"))
        assert (observed_statuses, final_get.body) in valid_outcomes, (
            f"Non-linearizable concurrent If-None-Match:* outcome (round {round_idx}): "
            f"statuses={observed_statuses!r}"
        )


@_PUT_TOCTOU_RACE
async def test_concurrent_if_match_cas_update_is_linearizable(
    bridge: CalDavWireBridge,
) -> None:
    """Concurrent CAS PUTs with the same `If-Match` ETag MUST admit exactly one 204 winner."""
    assert (await bridge.request("MKCALENDAR", "/cas/")).status == 201

    for round_idx in range(5):
        uid = f"uid-cas-{round_idx}"
        href = f"/cas/item-{round_idx}.ics"
        init_body = make_ics(uid, "Initial")
        init_resp = await bridge.request(
            "PUT", href, headers=ICS_HEADERS, body=init_body
        )
        assert init_resp.status == 201
        init_etag = init_resp.header("ETag")
        assert is_strong_etag(init_etag)
        assert init_etag is not None

        writers = [(f"cas-{i}", make_ics(uid, f"Update-{i}")) for i in range(4)]

        valid_outcomes: set[tuple[tuple[int, ...], bytes]] = set()
        for perm in itertools.permutations(range(len(writers))):
            oracle = ReferenceCalDavOracle()
            oracle.mkcalendar("/cas/")
            o_init = oracle.put("/cas/", href, init_body, uid=uid)
            assert o_init.etag is not None
            statuses = [0] * len(writers)
            for idx in perm:
                _, body = writers[idx]
                res = oracle.put(
                    "/cas/",
                    href,
                    body,
                    uid=uid,
                    if_match=o_init.etag,
                )
                statuses[idx] = res.status
            final_body = oracle.get("/cas/", href).body
            assert final_body is not None
            valid_outcomes.add((tuple(statuses), final_body))

        responses = await asyncio.gather(
            *(
                bridge.request(
                    "PUT",
                    href,
                    headers={**ICS_HEADERS, "If-Match": init_etag},
                    body=body,
                )
                for _, body in writers
            )
        )
        observed_statuses = tuple(r.status for r in responses)
        final_get = await bridge.request("GET", href)
        assert final_get.status == 200
        assert final_get.header("ETag") != init_etag
        assert (observed_statuses, final_get.body) in valid_outcomes, (
            f"Non-linearizable concurrent If-Match CAS outcome (round {round_idx}): "
            f"statuses={observed_statuses!r}"
        )


async def test_concurrent_mutations_and_sync_converge_to_live_state(
    bridge: CalDavWireBridge,
) -> None:
    """Concurrent PUTs, DELETE, and sync-collection reads MUST converge cleanly after quiescence."""
    assert (await bridge.request("MKCALENDAR", "/sync-race/")).status == 201
    seed_body = make_ics("uid-seed", "Seed")
    assert (
        await bridge.request(
            "PUT", "/sync-race/seed.ics", headers=ICS_HEADERS, body=seed_body
        )
    ).status == 201
    t0 = await get_sync_token(bridge, "/sync-race/")

    # Execute concurrent puts, delete of seed.ics, and mid-flight sync-collection
    results = await asyncio.gather(
        bridge.request(
            "PUT",
            "/sync-race/a.ics",
            headers=ICS_HEADERS,
            body=make_ics("uid-a", "A"),
        ),
        bridge.request(
            "PUT",
            "/sync-race/b.ics",
            headers=ICS_HEADERS,
            body=make_ics("uid-b", "B"),
        ),
        bridge.request("DELETE", "/sync-race/seed.ics"),
        sync_delta(bridge, "/sync-race/", t0),
    )
    assert results[0].status == 201
    assert results[1].status == 201
    assert results[2].status == 204
    mid_changed, mid_removed = results[3]
    assert set(mid_changed) <= {"/sync-race/a.ics", "/sync-race/b.ics"}
    assert set(mid_removed) <= {"/sync-race/seed.ics"}

    # After quiescence, syncing from t0 MUST report exact net changes (a.ics, b.ics) and tombstone (seed.ics)
    changed, removed = await sync_delta(bridge, "/sync-race/", t0)
    assert set(changed) == {"/sync-race/a.ics", "/sync-race/b.ics"}
    assert set(removed) == {"/sync-race/seed.ics"}
