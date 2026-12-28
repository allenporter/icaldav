"""Live wire compliance suite for `I-PUT-001` (RFC 4918 §9.7.1, §9.7.2)."""

from __future__ import annotations

import pytest

from ..caldav_bridge import CalDavWireBridge
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    ICS_HEADERS,
    NS_X,
    XML_HEADERS,
    get_dead_props,
    make_ics,
)

_EMPTY_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
)


@pytest.mark.spec_invariant("I-PUT-001")
@pytest.mark.parametrize(
    ("create_method", "coll_path"),
    [("MKCALENDAR", "/cal-put-item/"), ("MKCOL", "/ord-put-item/")],
    ids=["calendar", "ordinary"],
)
async def test_i_put_001_create_and_replace_preserves_dead_props(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    create_method: str,
    coll_path: str,
) -> None:
    """I-PUT-001: PUT returns 201 on create, 204 on replace, updates entity, and preserves dead props."""
    assert (await bridge.request(create_method, coll_path)).status == 201
    res_path = f"{coll_path}item.ics"
    ics_v1 = make_ics("put-1", "First")
    ics_v2 = make_ics("put-1", "Second")

    created = await bridge.request("PUT", res_path, headers=ICS_HEADERS, body=ics_v1)
    get_v1 = await bridge.request("GET", res_path)
    assert (
        evaluate_raw(
            "put_resource_and_collection_semantics",
            policy=spec_policy,
            operation={
                "kind": "put_create_and_replace",
                "existed": False,
                "expected_body": ics_v1.decode("utf-8"),
            },
            response={"status": created.status},
            after={
                "get_status": get_v1.status,
                "get_body": get_v1.body.decode("utf-8"),
            },
        )
        == []
    )

    patch_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:tag>keep-me</X:tag></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    assert (
        await bridge.request(
            "PROPPATCH", res_path, headers=XML_HEADERS, body=patch_body
        )
    ).status == 207
    before_props = await get_dead_props(bridge, res_path, ["tag"])

    replaced = await bridge.request("PUT", res_path, headers=ICS_HEADERS, body=ics_v2)
    get_v2 = await bridge.request("GET", res_path)
    after_props = await get_dead_props(bridge, res_path, ["tag"])

    assert (
        evaluate_raw(
            "put_resource_and_collection_semantics",
            policy=spec_policy,
            before={"dead_props": before_props},
            operation={
                "kind": "put_create_and_replace",
                "existed": True,
                "expected_body": ics_v2.decode("utf-8"),
            },
            response={"status": replaced.status},
            after={
                "get_status": get_v2.status,
                "get_body": get_v2.body.decode("utf-8"),
                "dead_props": after_props,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-PUT-001")
async def test_i_put_001_missing_parent_returns_409_without_autocreate(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig
) -> None:
    """I-PUT-001: PUT under a missing parent collection returns 409 without creating parent or target."""
    resp = await bridge.request(
        "PUT", "/no-parent/item.ics", headers=ICS_HEADERS, body=make_ics("mp-1", "Miss")
    )
    parent_exists = (
        await bridge.request(
            "PROPFIND",
            "/no-parent/",
            headers={"Depth": "0", **XML_HEADERS},
            body=_EMPTY_PROPFIND,
        )
    ).status == 207
    target_exists = (await bridge.request("GET", "/no-parent/item.ics")).status == 200

    assert (
        evaluate_raw(
            "put_resource_and_collection_semantics",
            policy=spec_policy,
            operation={"kind": "put_missing_parent"},
            response={"status": resp.status},
            after={
                "parent_exists": parent_exists,
                "target_exists": target_exists,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-PUT-001")
@pytest.mark.parametrize(
    ("create_method", "coll_path"),
    [("MKCALENDAR", "/cal-put/"), ("MKCOL", "/ord-put/")],
    ids=["calendar", "ordinary"],
)
async def test_i_put_001_existing_collection_follows_policy(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    create_method: str,
    coll_path: str,
) -> None:
    """I-PUT-001: PUT on an existing collection returns 405 under REJECT_405."""
    assert (await bridge.request(create_method, coll_path)).status == 201
    resp = await bridge.request(
        "PUT", coll_path, headers=ICS_HEADERS, body=make_ics("col-1", "Col")
    )
    assert (
        evaluate_raw(
            "put_resource_and_collection_semantics",
            policy=spec_policy,
            operation={"kind": "put_existing_collection"},
            response={"status": resp.status},
        )
        == []
    )
