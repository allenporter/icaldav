"""Live wire compliance suite for `I-MKCALENDAR-001` (RFC 4791 §5.3.1)."""

from __future__ import annotations

import pytest

from .caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import (
    ICS_HEADERS,
    XML_HEADERS,
    extract_dav_error_tag,
    make_ics,
    require_http_status_code,
    user_headers,
)

_RESOURCETYPE_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
)
_VALID_VTZ = (
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    "BEGIN:VTIMEZONE\r\nTZID:Etc/UTC\r\n"
    "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
    "TZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
    "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
)


async def _collection_exists(bridge: CalDavWireBridge, path: str) -> bool:
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={"Depth": "0", **XML_HEADERS},
        body=_RESOURCETYPE_PROPFIND,
    )
    return resp.status == 207


async def _propfind_resourcetype(bridge: CalDavWireBridge, path: str) -> list[str]:
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={"Depth": "0", **XML_HEADERS},
        body=_RESOURCETYPE_PROPFIND,
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    for ps in ms.entries[0].propstats:
        if require_http_status_code(ps.status) == 200:
            rt = ps.props_by_tag("{DAV:}resourcetype")
            if rt:
                return list(rt[0].child_tags)
    raise AssertionError(f"DAV:resourcetype missing on {path!r}")


def _extract_failed_propstats(body: bytes) -> tuple[dict[str, int], str | None]:
    ms = parse_multistatus_verbatim(body)
    statuses: dict[str, int] = {}
    first_err: str | None = None
    for ps in ms.entries[0].propstats:
        code = require_http_status_code(ps.status)
        if code != 200:
            for prop in ps.props:
                statuses[prop.tag] = code
            if first_err is None and ps.errors:
                first_err = extract_dav_error_tag(ps.errors[0].encode())
    return statuses, first_err


@pytest.mark.spec_invariant("I-MKCALENDAR-001")
async def test_i_mkcalendar_001_create_with_props_and_mapped_targets(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-MKCALENDAR-001: unmapped MKCALENDAR persists DAV:set props (201, no-cache); mapped returns 405."""
    mk_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:set><D:prop>"
        "<D:displayname>Team</D:displayname>"
        '<C:supported-calendar-component-set><C:comp name="VEVENT"/></C:supported-calendar-component-set>'
        f"<C:calendar-timezone>{_VALID_VTZ}</C:calendar-timezone>"
        "</D:prop></D:set></C:mkcalendar>"
    ).encode()
    created = await bridge.request(
        "MKCALENDAR", "/cal/", headers=XML_HEADERS, body=mk_body
    )
    rt = await _propfind_resourcetype(bridge, "/cal/")
    assert (
        evaluate_raw(
            "mkcalendar_lifecycle_and_preconditions",
            policy=spec_policy,
            operation={"kind": "create_ok"},
            response={
                "status": created.status,
                "cache_control": created.header("Cache-Control"),
            },
            after={"exists": True, "resourcetype": rt},
        )
        == []
    )

    pf = await bridge.request(
        "PROPFIND",
        "/cal/",
        headers={"Depth": "0", **XML_HEADERS},
        body=(
            b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:prop><D:displayname/><C:supported-calendar-component-set/><C:calendar-timezone/></D:prop>"
            b"</D:propfind>"
        ),
    )
    assert pf.status == 207
    ok_tags = {
        p.tag
        for ps in parse_multistatus_verbatim(pf.body).entries[0].propstats
        if require_http_status_code(ps.status) == 200
        for p in ps.props
    }
    assert "{DAV:}displayname" in ok_tags
    assert "{urn:ietf:params:xml:ns:caldav}supported-calendar-component-set" in ok_tags
    assert "{urn:ietf:params:xml:ns:caldav}calendar-timezone" in ok_tags

    assert (await bridge.request("MKCOL", "/plain/")).status == 201
    ev_body = make_ics("mk-keep", "Keep")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ev_body)
    ).status == 201
    for target in ("/", "/principals/", "/plain/", "/cal/", "/cal/ev.ics"):
        dup = await bridge.request("MKCALENDAR", target)
        still_there = await bridge.request("GET", "/cal/ev.ics")
        assert (
            evaluate_raw(
                "mkcalendar_lifecycle_and_preconditions",
                policy=spec_policy,
                operation={"kind": "mapped_target"},
                response={
                    "status": dup.status,
                    "cache_control": dup.header("Cache-Control"),
                    "error_tag": extract_dav_error_tag(dup.body),
                    "has_allow": bool(dup.header("Allow")),
                },
                after={
                    "unchanged": still_there.status == 200
                    and still_there.body == ev_body
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-MKCALENDAR-001")
@pytest.mark.parametrize(
    "path",
    ["/cal/nested/", "/principals/nobody/cal/", "/.well-known/other/"],
    ids=["nested-in-calendar", "under-principals", "under-well-known"],
)
async def test_i_mkcalendar_001_disallowed_locations(
    bridge: CalDavWireBridge,
    path: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-MKCALENDAR-001: disallowed locations return 403 <C:calendar-collection-location-ok/>."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request("MKCALENDAR", path)
    assert (
        evaluate_raw(
            "mkcalendar_lifecycle_and_preconditions",
            policy=spec_policy,
            operation={
                "kind": "disallowed_location",
                "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}calendar-collection-location-ok",
            },
            response={
                "status": resp.status,
                "cache_control": resp.header("Cache-Control"),
                "error_tag": extract_dav_error_tag(resp.body),
            },
            after={"exists": await _collection_exists(bridge, path)},
        )
        == []
    )


@pytest.mark.spec_invariant("I-MKCALENDAR-001")
@pytest.mark.parametrize(
    ("prop_xml", "failed_tag", "expected_prop_status", "expected_error_tag"),
    [
        (
            "<D:displayname>Will Roll Back</D:displayname>"
            "<C:calendar-timezone>NOT-A-VTIMEZONE</C:calendar-timezone>",
            "{urn:ietf:params:xml:ns:caldav}calendar-timezone",
            403,
            "{urn:ietf:params:xml:ns:caldav}valid-calendar-data",
        ),
        (
            "<D:displayname>Will Roll Back</D:displayname>"
            '<C:supported-calendar-component-set><C:comp name="BOGUS"/></C:supported-calendar-component-set>',
            "{urn:ietf:params:xml:ns:caldav}supported-calendar-component-set",
            409,
            None,
        ),
    ],
    ids=["invalid-timezone-403", "invalid-component-set-409"],
)
async def test_i_mkcalendar_001_invalid_props_roll_back(
    bridge: CalDavWireBridge,
    prop_xml: str,
    failed_tag: str,
    expected_prop_status: int,
    expected_error_tag: str | None,
    spec_policy: PolicyConfig,
) -> None:
    """I-MKCALENDAR-001: failed DAV:set instruction returns 207 with 424 sibling, no-cache, and rolls back."""
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:set><D:prop>{prop_xml}</D:prop></D:set>"
        "</C:mkcalendar>"
    ).encode()
    resp = await bridge.request(
        "MKCALENDAR", "/rolled-back/", headers=XML_HEADERS, body=body
    )
    failed_statuses, err_tag = _extract_failed_propstats(resp.body)
    assert failed_statuses.get("{DAV:}displayname") == 424
    assert (
        evaluate_raw(
            "mkcalendar_lifecycle_and_preconditions",
            policy=spec_policy,
            operation={
                "kind": "invalid_props_rollback",
                "expected_prop_status": expected_prop_status,
                "expected_error_tag": expected_error_tag,
            },
            response={
                "status": resp.status,
                "cache_control": resp.header("Cache-Control"),
                "prop_status": failed_statuses.get(failed_tag),
                "error_tag": err_tag,
            },
            after={"exists": await _collection_exists(bridge, "/rolled-back/")},
        )
        == []
    )


@pytest.mark.spec_invariant("I-MKCALENDAR-001")
@pytest.mark.parametrize(
    "bad_body",
    [
        b"<not-xml",
        b'<D:propfind xmlns:D="DAV:"/>',
    ],
    ids=["malformed-xml", "wrong-root-element"],
)
async def test_i_mkcalendar_001_rejects_invalid_body(
    bridge: CalDavWireBridge,
    bad_body: bytes,
) -> None:
    """I-MKCALENDAR-001: malformed or non-mkcalendar XML body returns 400 + no-cache and creates nothing."""
    resp = await bridge.request(
        "MKCALENDAR", "/bad-body/", headers=XML_HEADERS, body=bad_body
    )
    assert resp.status == 400
    assert resp.header("Cache-Control") == "no-cache"
    assert not await _collection_exists(bridge, "/bad-body/")


@pytest.mark.spec_invariant("I-MKCALENDAR-001")
@pytest.mark.parametrize("user", [None, "bob"], ids=["anonymous", "non-owner"])
async def test_i_mkcalendar_001_requires_bind_privilege(
    multi_user_bridge: CalDavWireBridge,
    user: str | None,
    spec_policy: PolicyConfig,
) -> None:
    """I-MKCALENDAR-001: anonymous and non-owner lacking DAV:bind receive 403 <D:need-privileges> and no-cache."""
    unauth = await multi_user_bridge.request(
        "MKCALENDAR", "/unauth-cal/", headers=user_headers(user)
    )
    assert (
        evaluate_raw(
            "mkcalendar_lifecycle_and_preconditions",
            policy=spec_policy,
            operation={
                "kind": "disallowed_location",
                "expected_error_tag": "{DAV:}need-privileges",
            },
            response={
                "status": unauth.status,
                "cache_control": unauth.header("Cache-Control"),
                "error_tag": extract_dav_error_tag(unauth.body),
            },
            after={
                "exists": await _collection_exists(multi_user_bridge, "/unauth-cal/")
            },
        )
        == []
    )
