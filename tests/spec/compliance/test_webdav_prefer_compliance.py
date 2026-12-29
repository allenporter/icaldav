"""Live wire compliance suite for `I-PREFER-001` .. `I-PREFER-004` (RFC 8144)."""

from __future__ import annotations

from typing import Any

import pytest

from ..caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimMultiStatusEntry,
    WireResponse,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    BACKENDS,
    ICS_HEADERS,
    XML_HEADERS,
    make_ics,
    require_http_status_code,
    user_headers,
)

_PF_DISPLAYNAME_AND_MISSING = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:" xmlns:X="urn:example:prefer">'
    b"<D:prop><D:displayname/><X:does-not-exist/></D:prop>"
    b"</D:propfind>"
)
_PF_ONLY_MISSING = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:" xmlns:X="urn:example:prefer">'
    b"<D:prop><X:does-not-exist/></D:prop>"
    b"</D:propfind>"
)
_PF_ACL_AND_MISSING = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:" xmlns:X="urn:example:prefer">'
    b"<D:allprop/><D:include><D:acl/><X:does-not-exist/></D:include>"
    b"</D:propfind>"
)
_PF_DISPLAYNAME = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>'
)
_REPORT_MULTIGET_MIXED = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"'
    b' xmlns:X="urn:example:prefer">'
    b"<D:prop><D:getetag/><X:does-not-exist/></D:prop>"
    b"<D:href>/cal/e1.ics</D:href>"
    b"<D:href>/cal/missing.ics</D:href>"
    b"</C:calendar-multiget>"
)
_REPORT_FREEBUSY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b'<C:time-range start="20260715T000000Z" end="20260716T000000Z"/>'
    b"</C:free-busy-query>"
)
_REPORT_CALENDAR_QUERY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:prop><D:getetag/></D:prop>"
    b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
    b"</C:calendar-query>"
)
_REPORT_EXPAND_PROPERTY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:expand-property xmlns:D="DAV:">'
    b'<D:property name="resourcetype"/>'
    b"</D:expand-property>"
)
_PP_SET_DEAD = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:prefer">'
    b"<D:set><D:prop><X:note>hello</X:note></D:prop></D:set>"
    b"</D:propertyupdate>"
)
_PP_SET_PROTECTED = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:">'
    b"<D:set><D:prop><D:getetag>fake</D:getetag></D:prop></D:set>"
    b"</D:propertyupdate>"
)
_MKCOL_EXTENDED = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:mkcol xmlns:D="DAV:">'
    b"<D:set><D:prop>"
    b"<D:resourcetype><D:collection/></D:resourcetype>"
    b"<D:displayname>Extended Col</D:displayname>"
    b"</D:prop></D:set>"
    b"</D:mkcol>"
)
_MKCOL_EXTENDED_PROTECTED_FAIL = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:mkcol xmlns:D="DAV:">'
    b"<D:set><D:prop>"
    b"<D:resourcetype><D:collection/></D:resourcetype>"
    b"<D:getetag>forbidden</D:getetag>"
    b"</D:prop></D:set>"
    b"</D:mkcol>"
)
_MKCALENDAR_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:set><D:prop><D:displayname>Prefer Cal</D:displayname></D:prop></D:set>"
    b"</C:mkcalendar>"
)


def _preference_applied(resp: WireResponse) -> str | None:
    values = resp.headers_all("Preference-Applied")
    return ", ".join(values) if values else None


def _classify_no_propstat_entry(
    entry: VerbatimMultiStatusEntry,
) -> tuple[bool, bool, str | None]:
    """Return `(zero_without_status, has_status_200, resource_404_href)`."""
    if not entry.statuses:
        return True, False, None
    code = require_http_status_code(entry.statuses[0])
    if code == 200:
        return False, True, None
    if code == 404 and entry.href is not None:
        return False, False, entry.href
    return False, False, None


def _extract_multistatus_obs(resp: WireResponse) -> dict[str, Any]:
    """Extract zero-fixup I-PREFER-001 observation fields from a 207 response."""
    ms = parse_multistatus_verbatim(resp.body)
    has_404_propstat = False
    has_empty_200_propstat = False
    has_response_level_200_status = False
    zero_propstat_without_status = False
    preserved: set[int] = set()
    resource_404_hrefs: list[str] = []

    for entry in ms.entries:
        if not entry.propstats:
            no_status, is_200, r404 = _classify_no_propstat_entry(entry)
            zero_propstat_without_status = zero_propstat_without_status or no_status
            has_response_level_200_status = has_response_level_200_status or is_200
            if r404 is not None:
                resource_404_hrefs.append(r404)
            continue
        if entry.statuses:
            _, is_200, _ = _classify_no_propstat_entry(entry)
            has_response_level_200_status = has_response_level_200_status or is_200
        for ps in entry.propstats:
            code = require_http_status_code(ps.status)
            if code == 404:
                has_404_propstat = True
            else:
                preserved.add(code)
                has_empty_200_propstat = has_empty_200_propstat or (
                    code == 200 and not ps.props
                )

    return {
        "has_404_propstat": has_404_propstat,
        "has_empty_200_propstat": has_empty_200_propstat,
        "has_response_level_200_status": has_response_level_200_status,
        "preference_applied": _preference_applied(resp),
        "preserved_propstat_statuses": sorted(preserved),
        "resource_level_404_hrefs": sorted(resource_404_hrefs),
        "status": resp.status,
        "zero_propstat_without_status": zero_propstat_without_status,
    }


def _extract_depth_noroot_obs(resp: WireResponse) -> dict[str, Any]:
    """Extract zero-fixup I-PREFER-004 observation fields from a 207 response."""
    ms = parse_multistatus_verbatim(resp.body)
    hrefs = [entry.href for entry in ms.entries if entry.href is not None]
    has_404_propstat = any(
        require_http_status_code(ps.status) == 404
        for entry in ms.entries
        for ps in entry.propstats
    )
    return {
        "has_404_propstat": has_404_propstat,
        "preference_applied": _preference_applied(resp),
        "response_hrefs": hrefs,
        "status": resp.status,
    }


# ---------------------------------------------------------------------------
# I-PREFER-001: RFC 8144 §2.1 return=minimal on PROPFIND & 207 REPORTs
# ---------------------------------------------------------------------------


@pytest.mark.spec_invariant("I-PREFER-001")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "prefer_value",
    [
        "return=minimal",
        'RETURN="minimal"; foo=bar',
        "return=minimal, return=representation",
    ],
)
async def test_prefer_001_propfind_return_minimal_omits_404(
    backend: StoreBackend,
    prefer_value: str,
) -> None:
    """PROPFIND with Prefer: return=minimal omits 404 propstat and preserves 200 propstat."""
    async with CalDavWireBridge(backend=backend) as bridge:
        mk = await bridge.request("MKCALENDAR", "/cal/")
        assert mk.status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "0", "Prefer": prefer_value},
            body=_PF_DISPLAYNAME_AND_MISSING,
        )
        violations = evaluate_raw(
            "prefer_return_minimal_multistatus",
            policy=PolicyConfig(),
            operation={
                "expected_preserved_propstat_statuses": [200],
                "kind": "minimal_multistatus",
            },
            response=_extract_multistatus_obs(resp),
        )
        assert not violations, f"I-PREFER-001 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_001_propfind_all_404_zero_propstat_substitution(
    backend: StoreBackend,
) -> None:
    """PROPFIND requesting only missing properties with return=minimal substitutes empty 200 propstat."""
    async with CalDavWireBridge(backend=backend) as bridge:
        mk = await bridge.request("MKCALENDAR", "/cal/")
        assert mk.status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "0", "Prefer": "return=minimal"},
            body=_PF_ONLY_MISSING,
        )
        violations = evaluate_raw(
            "prefer_return_minimal_multistatus",
            policy=PolicyConfig(),
            operation={
                "expect_zero_propstat_fallback": True,
                "kind": "minimal_multistatus",
            },
            response=_extract_multistatus_obs(resp),
        )
        assert not violations, f"I-PREFER-001 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-001")
async def test_prefer_001_propfind_return_minimal_preserves_403_propstat(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """PROPFIND with return=minimal omits 404 propstat while preserving 403 propstat."""
    alice = user_headers("alice")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**alice, **ICS_HEADERS},
            body=make_ics("u-acl", "ACL Event"),
        )
    ).status == 201
    alice_ace = (
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    )
    acl_cal = (
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        + alice_ace
        + b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege>"
        b"<D:privilege><D:read-acl/></D:privilege></D:grant></D:ace></D:acl>"
    )
    acl_ev = (
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        + alice_ace
        + b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL", "/cal/", headers=user_headers("alice", xml=True), body=acl_cal
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL", "/cal/ev.ics", headers=user_headers("alice", xml=True), body=acl_ev
        )
    ).status == 200
    resp = await multi_user_bridge.request(
        "PROPFIND",
        "/cal/",
        headers={
            **user_headers("bob", xml=True),
            "Depth": "1",
            "Prefer": "return=minimal",
        },
        body=_PF_ACL_AND_MISSING,
    )
    violations = evaluate_raw(
        "prefer_return_minimal_multistatus",
        policy=PolicyConfig(),
        operation={
            "expected_preserved_propstat_statuses": [403],
            "kind": "minimal_multistatus",
        },
        response=_extract_multistatus_obs(resp),
    )
    assert not violations, f"I-PREFER-001 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_001_calendar_multiget_preserves_resource_level_404(
    backend: StoreBackend,
) -> None:
    """calendar-multiget with return=minimal omits 404 propstats but keeps resource-level 404 response."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        put = await bridge.request(
            "PUT", "/cal/e1.ics", headers=ICS_HEADERS, body=make_ics("u1", "One")
        )
        assert put.status == 201
        resp = await bridge.request(
            "REPORT",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "1", "Prefer": "return=minimal"},
            body=_REPORT_MULTIGET_MIXED,
        )
        violations = evaluate_raw(
            "prefer_return_minimal_multistatus",
            policy=PolicyConfig(),
            operation={
                "expected_preserved_propstat_statuses": [200],
                "expected_resource_level_404_hrefs": ["/cal/missing.ics"],
                "kind": "minimal_multistatus",
            },
            response=_extract_multistatus_obs(resp),
        )
        assert not violations, f"I-PREFER-001 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_001_non_207_report_unaffected_control(
    backend: StoreBackend,
) -> None:
    """Passing control: non-207 free-busy-query REPORT ignores return=minimal and omits Preference-Applied."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "REPORT",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "1", "Prefer": "return=minimal"},
            body=_REPORT_FREEBUSY,
        )
        violations = evaluate_raw(
            "prefer_return_minimal_multistatus",
            policy=PolicyConfig(),
            operation={"kind": "non_207_report_unaffected"},
            response={
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-001 control violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_001_first_wins_representation_before_minimal_control(
    backend: StoreBackend,
) -> None:
    """Passing control: RFC 7240 first-wins keeps return=representation over return=minimal on PROPFIND."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={
                **XML_HEADERS,
                "Depth": "0",
                "Prefer": "return=representation, return=minimal",
            },
            body=_PF_DISPLAYNAME_AND_MISSING,
        )
        obs = _extract_multistatus_obs(resp)
        assert obs["status"] == 207
        assert obs["has_404_propstat"] is True
        assert obs["preference_applied"] is None


@pytest.mark.spec_invariant("I-PREFER-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_001_unknown_preference_ignored_control(
    backend: StoreBackend,
) -> None:
    """Passing control: RFC 7240 unknown preference token is ignored without 400 or Preference-Applied."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "0", "Prefer": "unknown-pref=1"},
            body=_PF_DISPLAYNAME,
        )
        assert resp.status == 207
        assert _preference_applied(resp) is None


# ---------------------------------------------------------------------------
# I-PREFER-002: RFC 8144 §2.2 PROPPATCH & §2.3 MKCOL/MKCALENDAR return=minimal
# ---------------------------------------------------------------------------


@pytest.mark.spec_invariant("I-PREFER-002")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_002_proppatch_success_return_minimal(
    backend: StoreBackend,
) -> None:
    """Successful PROPPATCH with Prefer: return=minimal returns 204 empty body + Preference-Applied."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPPATCH",
            "/cal/",
            headers={**XML_HEADERS, "Prefer": "return=minimal"},
            body=_PP_SET_DEAD,
        )
        violations = evaluate_raw(
            "prefer_return_minimal_mutations",
            policy=PolicyConfig(),
            operation={"kind": "minimal_proppatch_success"},
            response={
                "body_is_empty": len(resp.body) == 0,
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-002 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-002")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_002_proppatch_failure_preserves_207_control(
    backend: StoreBackend,
) -> None:
    """Passing control: failing PROPPATCH preserves 207 Multi-Status without Preference-Applied."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPPATCH",
            "/cal/",
            headers={**XML_HEADERS, "Prefer": "return=minimal"},
            body=_PP_SET_PROTECTED,
        )
        violations = evaluate_raw(
            "prefer_return_minimal_mutations",
            policy=PolicyConfig(),
            operation={"kind": "minimal_proppatch_failure"},
            response={
                "body_is_empty": len(resp.body) == 0,
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-002 control violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-002")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("MKCALENDAR", "/cal-pref/", _MKCALENDAR_BODY),
        ("MKCOL", "/col-pref/", _MKCOL_EXTENDED),
    ],
)
async def test_prefer_002_mkcol_and_mkcalendar_return_minimal(
    backend: StoreBackend,
    method: str,
    path: str,
    body: bytes,
) -> None:
    """MKCALENDAR and extended MKCOL with return=minimal return 201 empty body + Preference-Applied."""
    async with CalDavWireBridge(backend=backend) as bridge:
        resp = await bridge.request(
            method,
            path,
            headers={**XML_HEADERS, "Prefer": "return=minimal"},
            body=body,
        )
        violations = evaluate_raw(
            "prefer_return_minimal_mutations",
            policy=PolicyConfig(),
            operation={"kind": "minimal_mkcol_or_mkcalendar"},
            response={
                "body_is_empty": len(resp.body) == 0,
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-002 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-002")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_002_mkcol_failure_preserves_error_body_control(
    backend: StoreBackend,
) -> None:
    """Passing control: failing extended MKCOL with return=minimal preserves error body and omits Preference-Applied."""
    async with CalDavWireBridge(backend=backend) as bridge:
        resp = await bridge.request(
            "MKCOL",
            "/col-fail/",
            headers={**XML_HEADERS, "Prefer": "return=minimal"},
            body=_MKCOL_EXTENDED_PROTECTED_FAIL,
        )
        assert resp.status == 403
        assert len(resp.body) > 0
        assert _preference_applied(resp) is None


# ---------------------------------------------------------------------------
# I-PREFER-003: RFC 8144 §3.1 success & §3.2 conditional 412 return=representation
# ---------------------------------------------------------------------------


@pytest.mark.spec_invariant("I-PREFER-003")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_003_put_create_return_representation(
    backend: StoreBackend,
) -> None:
    """PUT creating a resource with return=representation returns 201 + entity + strong ETag."""
    payload = make_ics("u-create", "Created Event")
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PUT",
            "/cal/e1.ics",
            headers={**ICS_HEADERS, "Prefer": "return=representation"},
            body=payload,
        )
        violations = evaluate_raw(
            "prefer_return_representation",
            policy=PolicyConfig(),
            operation={
                "expected_body": payload.decode(),
                "expected_content_location": "/cal/e1.ics",
                "expected_status": 201,
                "kind": "return_representation_success",
            },
            response={
                "body": resp.body.decode(),
                "content_location": resp.header("Content-Location"),
                "etag": resp.header("ETag"),
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-003 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-003")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_003_put_update_return_representation(
    backend: StoreBackend,
) -> None:
    """PUT updating a resource with return=representation returns 200 (never 204) + entity."""
    v1 = make_ics("u-upd", "Version 1")
    v2 = make_ics("u-upd", "Version 2")
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await bridge.request("PUT", "/cal/e1.ics", headers=ICS_HEADERS, body=v1)
        ).status == 201
        resp = await bridge.request(
            "PUT",
            "/cal/e1.ics",
            headers={**ICS_HEADERS, "Prefer": "return=representation"},
            body=v2,
        )
        violations = evaluate_raw(
            "prefer_return_representation",
            policy=PolicyConfig(),
            operation={
                "expected_body": v2.decode(),
                "expected_content_location": "/cal/e1.ics",
                "expected_status": 200,
                "kind": "return_representation_success",
            },
            response={
                "body": resp.body.decode(),
                "content_location": resp.header("Content-Location"),
                "etag": resp.header("ETag"),
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-003 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-003")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_003_post_add_member_return_representation(
    backend: StoreBackend,
) -> None:
    """POST Add-Member with return=representation returns 201 + entity + Location + strong ETag."""
    payload = make_ics("u-post", "Posted Event")
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "POST",
            "/cal/",
            headers={**ICS_HEADERS, "Prefer": "return=representation"},
            body=payload,
        )
        location = resp.header("Location")
        assert location is not None
        violations = evaluate_raw(
            "prefer_return_representation",
            policy=PolicyConfig(),
            operation={
                "expected_body": payload.decode(),
                "expected_content_location": location,
                "expected_status": 201,
                "kind": "return_representation_success",
            },
            response={
                "body": resp.body.decode(),
                "content_location": resp.header("Content-Location"),
                "etag": resp.header("ETag"),
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-003 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-003")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
async def test_prefer_003_copy_and_move_return_representation(
    backend: StoreBackend,
    method: str,
) -> None:
    """Single-resource COPY/MOVE with return=representation returns 201 + entity + strong ETag."""
    payload = make_ics("u-cm", "Copied or Moved")
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        assert (await bridge.request("MKCALENDAR", "/dest/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/e1.ics", headers=ICS_HEADERS, body=payload
            )
        ).status == 201
        resp = await bridge.request(
            method,
            "/cal/e1.ics",
            headers={
                "Destination": bridge.make_url("/dest/e1.ics"),
                "Prefer": "return=representation",
            },
        )
        violations = evaluate_raw(
            "prefer_return_representation",
            policy=PolicyConfig(),
            operation={
                "expected_body": payload.decode(),
                "expected_content_location": "/dest/e1.ics",
                "expected_status": 201,
                "kind": "return_representation_success",
            },
            response={
                "body": resp.body.decode(),
                "content_location": resp.header("Content-Location"),
                "etag": resp.header("ETag"),
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-003 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-003")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
async def test_prefer_003_copy_and_move_overwrite_return_representation(
    backend: StoreBackend,
    method: str,
) -> None:
    """Single-resource COPY/MOVE overwriting an existing destination returns 200 (never 204) + entity."""
    src_payload = make_ics("u-cm-ov", "Updated Copy or Move")
    old_payload = make_ics("u-cm-ov", "Old Dest")
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        assert (await bridge.request("MKCALENDAR", "/dest/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/e1.ics", headers=ICS_HEADERS, body=src_payload
            )
        ).status == 201
        assert (
            await bridge.request(
                "PUT", "/dest/e1.ics", headers=ICS_HEADERS, body=old_payload
            )
        ).status == 201
        resp = await bridge.request(
            method,
            "/cal/e1.ics",
            headers={
                "Destination": bridge.make_url("/dest/e1.ics"),
                "Overwrite": "T",
                "Prefer": "return=representation",
            },
        )
        violations = evaluate_raw(
            "prefer_return_representation",
            policy=PolicyConfig(),
            operation={
                "expected_body": src_payload.decode(),
                "expected_content_location": "/dest/e1.ics",
                "expected_status": 200,
                "kind": "return_representation_success",
            },
            response={
                "body": resp.body.decode(),
                "content_location": resp.header("Content-Location"),
                "etag": resp.header("ETag"),
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-003 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-003")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("cond_header", "cond_value"),
    [
        ("If-Match", '"stale-etag"'),
        ("If-None-Match", "*"),
    ],
)
async def test_prefer_003_conditional_412_existing_return_representation(
    backend: StoreBackend,
    cond_header: str,
    cond_value: str,
) -> None:
    """Failed conditional PUT (412) on existing resource with return=representation returns current entity."""
    existing = make_ics("u-412", "Existing State")
    incoming = make_ics("u-412", "Stale Update")
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/e1.ics", headers=ICS_HEADERS, body=existing
            )
        ).status == 201
        resp = await bridge.request(
            "PUT",
            "/cal/e1.ics",
            headers={
                **ICS_HEADERS,
                cond_header: cond_value,
                "Prefer": "return=representation",
            },
            body=incoming,
        )
        violations = evaluate_raw(
            "prefer_return_representation",
            policy=PolicyConfig(),
            operation={
                "expected_body": existing.decode(),
                "expected_content_location": "/cal/e1.ics",
                "kind": "return_representation_412_existing",
            },
            response={
                "body": resp.body.decode(),
                "content_location": resp.header("Content-Location"),
                "etag": resp.header("ETag"),
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-003 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-003")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_003_conditional_412_missing_control(
    backend: StoreBackend,
) -> None:
    """Passing control: 412 on non-existent resource returns no representation and omits Preference-Applied."""
    incoming = make_ics("u-miss", "Missing Resource")
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PUT",
            "/cal/missing.ics",
            headers={
                **ICS_HEADERS,
                "If-Match": '"any-etag"',
                "Prefer": "return=representation",
            },
            body=incoming,
        )
        violations = evaluate_raw(
            "prefer_return_representation",
            policy=PolicyConfig(),
            operation={"kind": "return_representation_412_missing"},
            response={
                "body": resp.body.decode(),
                "content_location": resp.header("Content-Location"),
                "etag": resp.header("ETag"),
                "preference_applied": _preference_applied(resp),
                "status": resp.status,
            },
        )
        assert not violations, f"I-PREFER-003 control violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-003")
async def test_prefer_003_acl_denied_412_no_leak_control(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """Passing control: ACL-denied conditional PUT with return=representation returns 403 without leaking entity."""
    alice = user_headers("alice")
    secret_payload = make_ics("u-secret-412", "Secret Event")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/secret.ics",
            headers={**alice, **ICS_HEADERS},
            body=secret_payload,
        )
    ).status == 201
    resp = await multi_user_bridge.request(
        "PUT",
        "/cal/secret.ics",
        headers={
            **user_headers("bob"),
            **ICS_HEADERS,
            "If-Match": '"stale-etag"',
            "Prefer": "return=representation",
        },
        body=make_ics("u-secret-412", "Attempted Overwrite"),
    )
    assert resp.status == 403
    assert b"Secret Event" not in resp.body
    assert resp.header("ETag") is None
    assert _preference_applied(resp) is None


@pytest.mark.spec_invariant("I-PREFER-003")
async def test_prefer_003_acl_write_or_unbind_without_read_no_leak_control(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """Passing control: write-only/unbind-only caller without DAV:read never leaks entity on 412."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    secret_payload = make_ics("u-secret-noread", "Top Secret Body")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/secret.ics",
            headers={**alice, **ICS_HEADERS},
            body=secret_payload,
        )
    ).status == 201
    alice_ace = (
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    )
    bob_unbind_cal = (
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        + alice_ace
        + b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:unbind/></D:privilege></D:grant></D:ace></D:acl>"
    )
    bob_write_only_res = (
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        + alice_ace
        + b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:write-content/></D:privilege></D:grant></D:ace></D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/",
            headers=user_headers("alice", xml=True),
            body=bob_unbind_cal,
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/secret.ics",
            headers=user_headers("alice", xml=True),
            body=bob_write_only_res,
        )
    ).status == 200

    put_412 = await multi_user_bridge.request(
        "PUT",
        "/cal/secret.ics",
        headers={
            **bob,
            **ICS_HEADERS,
            "If-Match": '"stale-etag"',
            "Prefer": "return=representation",
        },
        body=make_ics("u-secret-noread", "Overwrite Attempt"),
    )
    assert put_412.status == 412
    assert b"Top Secret Body" not in put_412.body
    assert put_412.header("ETag") is None
    assert _preference_applied(put_412) is None

    del_412 = await multi_user_bridge.request(
        "DELETE",
        "/cal/secret.ics",
        headers={
            **bob,
            "If-Match": '"stale-etag"',
            "Prefer": "return=representation",
        },
    )
    assert del_412.status == 412
    assert b"Top Secret Body" not in del_412.body
    assert del_412.header("ETag") is None
    assert _preference_applied(del_412) is None


@pytest.mark.spec_invariant("I-PREFER-003")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_003_binary_412_preserves_content_type_without_charset(
    backend: StoreBackend,
) -> None:
    """Conditional 412 return=representation on binary resource omits '; charset=utf-8'."""
    raw_bytes = b"\x00\x01\x02binary-payload"
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCOL", "/files/")).status == 201
        assert (
            await bridge.request(
                "PUT",
                "/files/blob.bin",
                headers={"Content-Type": "application/octet-stream"},
                body=raw_bytes,
            )
        ).status == 201
        resp = await bridge.request(
            "PUT",
            "/files/blob.bin",
            headers={
                "Content-Type": "application/octet-stream",
                "If-Match": '"stale"',
                "Prefer": "return=representation",
            },
            body=b"new",
        )
        assert resp.status == 412
        assert resp.body == raw_bytes
        assert resp.header("Content-Type") == "application/octet-stream"
        assert _preference_applied(resp) == "return=representation"


# ---------------------------------------------------------------------------
# I-PREFER-004: RFC 8144 §4 depth-noroot
# ---------------------------------------------------------------------------


@pytest.mark.spec_invariant("I-PREFER-004")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_004_propfind_depth1_excludes_root(
    backend: StoreBackend,
) -> None:
    """PROPFIND Depth: 1 with depth-noroot omits the collection root and returns only children."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/e1.ics", headers=ICS_HEADERS, body=make_ics("u1", "One")
            )
        ).status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "1", "Prefer": "depth-noroot"},
            body=_PF_DISPLAYNAME,
        )
        violations = evaluate_raw(
            "prefer_depth_noroot",
            policy=PolicyConfig(),
            operation={
                "expected_child_hrefs": ["/cal/e1.ics"],
                "kind": "depth_noroot_depth1",
                "root_href": "/cal/",
            },
            response=_extract_depth_noroot_obs(resp),
        )
        assert not violations, f"I-PREFER-004 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-004")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_004_propfind_depth1_empty_collection_returns_empty_multistatus(
    backend: StoreBackend,
) -> None:
    """PROPFIND Depth: 1 with depth-noroot on an empty collection returns 207 with zero responses."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "1", "Prefer": "depth-noroot"},
            body=_PF_DISPLAYNAME,
        )
        violations = evaluate_raw(
            "prefer_depth_noroot",
            policy=PolicyConfig(),
            operation={
                "expected_child_hrefs": [],
                "kind": "depth_noroot_depth1",
                "root_href": "/cal/",
            },
            response=_extract_depth_noroot_obs(resp),
        )
        assert not violations, f"I-PREFER-004 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-004")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_004_report_depth1_excludes_root(
    backend: StoreBackend,
) -> None:
    """DAV:expand-property REPORT with Depth: 1 and depth-noroot omits the collection root."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/e1.ics", headers=ICS_HEADERS, body=make_ics("u1", "One")
            )
        ).status == 201
        resp = await bridge.request(
            "REPORT",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "1", "Prefer": "depth-noroot"},
            body=_REPORT_EXPAND_PROPERTY,
        )
        violations = evaluate_raw(
            "prefer_depth_noroot",
            policy=PolicyConfig(),
            operation={
                "expected_child_hrefs": ["/cal/e1.ics"],
                "kind": "depth_noroot_depth1",
                "root_href": "/cal/",
            },
            response=_extract_depth_noroot_obs(resp),
        )
        assert not violations, f"I-PREFER-004 violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-004")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_004_propfind_depth0_ignores_depth_noroot_control(
    backend: StoreBackend,
) -> None:
    """Passing control: PROPFIND Depth: 0 retains root and omits Preference-Applied: depth-noroot."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "0", "Prefer": "depth-noroot"},
            body=_PF_DISPLAYNAME,
        )
        violations = evaluate_raw(
            "prefer_depth_noroot",
            policy=PolicyConfig(),
            operation={
                "kind": "depth_noroot_depth0_ignored",
                "root_href": "/cal/",
            },
            response=_extract_depth_noroot_obs(resp),
        )
        assert not violations, f"I-PREFER-004 control violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-004")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_004_report_default_depth0_ignores_depth_noroot_control(
    backend: StoreBackend,
) -> None:
    """Passing control: REPORT with omitted Depth (defaults to 0) retains root and omits Preference-Applied."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "REPORT",
            "/cal/",
            headers={**XML_HEADERS, "Prefer": "depth-noroot"},
            body=_REPORT_EXPAND_PROPERTY,
        )
        violations = evaluate_raw(
            "prefer_depth_noroot",
            policy=PolicyConfig(),
            operation={
                "kind": "depth_noroot_depth0_ignored",
                "root_href": "/cal/",
            },
            response=_extract_depth_noroot_obs(resp),
        )
        assert not violations, f"I-PREFER-004 control violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-004")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_prefer_004_leaf_calendar_query_ignores_depth_noroot_control(
    backend: StoreBackend,
) -> None:
    """Passing control: calendar-query on a leaf resource retains the leaf and omits Preference-Applied."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await bridge.request(
                "PUT",
                "/cal/e1.ics",
                headers=ICS_HEADERS,
                body=make_ics("u-leaf", "Leaf"),
            )
        ).status == 201
        resp = await bridge.request(
            "REPORT",
            "/cal/e1.ics",
            headers={**XML_HEADERS, "Prefer": "depth-noroot"},
            body=_REPORT_CALENDAR_QUERY,
        )
        violations = evaluate_raw(
            "prefer_depth_noroot",
            policy=PolicyConfig(),
            operation={
                "kind": "depth_noroot_depth0_ignored",
                "root_href": "/cal/e1.ics",
            },
            response=_extract_depth_noroot_obs(resp),
        )
        assert not violations, f"I-PREFER-004 control violations: {violations}"


@pytest.mark.spec_invariant("I-PREFER-004")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "prefer_headers",
    [
        [("Prefer", "depth-noroot, return=minimal")],
        [("Prefer", "depth-noroot"), ("Prefer", "return=minimal")],
    ],
)
async def test_prefer_004_combined_depth_noroot_and_return_minimal(
    backend: StoreBackend,
    prefer_headers: list[tuple[str, str]],
) -> None:
    """PROPFIND Depth: 1 with both depth-noroot and return=minimal honors both preferences."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/e1.ics", headers=ICS_HEADERS, body=make_ics("u1", "One")
            )
        ).status == 201
        headers = [
            *XML_HEADERS.items(),
            ("Depth", "1"),
            *prefer_headers,
        ]
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers=headers,
            body=_PF_DISPLAYNAME_AND_MISSING,
        )
        violations = evaluate_raw(
            "prefer_depth_noroot",
            policy=PolicyConfig(),
            operation={
                "expected_child_hrefs": ["/cal/e1.ics"],
                "kind": "depth_noroot_combined_minimal",
                "root_href": "/cal/",
            },
            response=_extract_depth_noroot_obs(resp),
        )
        assert not violations, f"I-PREFER-004 violations: {violations}"
