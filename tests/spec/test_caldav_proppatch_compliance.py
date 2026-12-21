"""Live wire compliance suite for `I-PROPPATCH-001` .. `I-PROPPATCH-002` (RFC 4918 §9.2, §4.3, §8.6, §14.23, §14.26).

Runs clean-room RFC 4918 PROPPATCH invariants against `CalDavRouter` over real HTTP
via the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
Confirmed defects in `icaldav` are tracked as explicit `@pytest.mark.xfail(strict=True)`
burndown entries rather than silently normalized away.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from .caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    parse_multistatus_verbatim,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import ICALDAV_SERVER_POLICY

ICS_HEADERS = {"Content-Type": "text/calendar; charset=utf-8"}
XML_HEADERS = {"Content-Type": "application/xml; charset=utf-8"}
BACKENDS: tuple[StoreBackend, ...] = ("memory", "sqlite")

NS_X = "urn:example:spec"
DAV_GETETAG = "{DAV:}getetag"
DAV_SYNC_TOKEN = "{DAV:}sync-token"
DAV_CANNOT_MODIFY = "{DAV:}cannot-modify-protected-property"


def _make_ics(uid: str, summary: str) -> bytes:
    return (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Spec//EN\r\n"
        "BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\n"
        "DTSTART:20260715T100000Z\r\n"
        "DTEND:20260715T110000Z\r\n"
        f"SUMMARY:{summary}\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    ).encode("utf-8")


def _parse_status_code(status_line: str | None) -> int:
    assert status_line is not None
    parts = status_line.split()
    assert len(parts) >= 2 and parts[1].isdigit(), f"Bad DAV:status: {status_line!r}"
    return int(parts[1])


def _extract_prop_statuses(body: bytes) -> dict[str, int]:
    ms = parse_multistatus_verbatim(body)
    assert len(ms.entries) == 1
    result: dict[str, int] = {}
    for ps in ms.entries[0].propstats:
        code = _parse_status_code(ps.status)
        for prop in ps.props:
            if prop.tag in result and result[prop.tag] != code:
                raise AssertionError(
                    f"Conflicting PROPPATCH statuses for {prop.tag!r}: {result[prop.tag]} vs {code}"
                )
            result[prop.tag] = code
    return result


async def _propfind_dead_prop_statuses(
    bridge: CalDavWireBridge, path: str, prop_names: list[str]
) -> tuple[dict[str, str], dict[str, int]]:
    """PROPFIND the named `{NS_X}` dead properties; return `({tag: text} for 200 OK, {tag: status_code})`."""
    props_xml = "".join(f"<X:{name}/>" for name in prop_names)
    body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:prop>{props_xml}</D:prop>"
        f"</D:propfind>"
    ).encode("utf-8")
    resp = await bridge.request(
        "PROPFIND", path, headers={"Depth": "0", **XML_HEADERS}, body=body
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    assert len(ms.entries) == 1
    found: dict[str, str] = {}
    statuses: dict[str, int] = {}
    for ps in ms.entries[0].propstats:
        code = _parse_status_code(ps.status)
        for prop in ps.props:
            statuses[prop.tag] = code
            if code == 200:
                found[prop.tag] = prop.text
    return found, statuses


async def _propfind_dead_props(
    bridge: CalDavWireBridge, path: str, prop_names: list[str]
) -> dict[str, str]:
    found, _ = await _propfind_dead_prop_statuses(bridge, path, prop_names)
    return found


async def _get_sync_token(bridge: CalDavWireBridge, collection: str) -> str:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>'
    )
    resp = await bridge.request(
        "PROPFIND", collection, headers={"Depth": "0", **XML_HEADERS}, body=body
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    for ps in ms.entries[0].propstats:
        if _parse_status_code(ps.status) == 200:
            matches = ps.props_by_tag(DAV_SYNC_TOKEN)
            if matches:
                assert matches[0].text
                return matches[0].text
    raise AssertionError("DAV:sync-token not found in PROPFIND response")


async def _sync_collection_hrefs(
    bridge: CalDavWireBridge, collection: str, token: str
) -> tuple[int, list[str]]:
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:sync-collection xmlns:D="DAV:">'
        f"<D:sync-token>{token}</D:sync-token>"
        "<D:sync-level>1</D:sync-level>"
        "<D:prop><D:getetag/></D:prop>"
        "</D:sync-collection>"
    ).encode("utf-8")
    resp = await bridge.request(
        "REPORT", collection, headers={"Depth": "0", **XML_HEADERS}, body=body
    )
    if resp.status != 207:
        return resp.status, []
    ms = parse_multistatus_verbatim(resp.body)
    hrefs = [e.href for e in ms.entries if e.href is not None]
    return resp.status, hrefs


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "target", ["/work/", "/work/ev.ics"], ids=["collection", "member"]
)
async def test_i_proppatch_001_set_empty_and_remove_nonexistent(
    backend: StoreBackend, target: str
) -> None:
    """I-PROPPATCH-001 (passing control): set dead prop, set empty prop, and remove non-existent prop (200 OK)."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
            )
        ).status == 201

        # 1. Set a text property and an empty property
        set_body = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:set><D:prop><X:color>blue</X:color><X:empty/></D:prop></D:set>"
            f"</D:propertyupdate>"
        ).encode("utf-8")
        res = await bridge.request(
            "PROPPATCH", target, headers=XML_HEADERS, body=set_body
        )
        dead_after, pf_statuses = await _propfind_dead_prop_statuses(
            bridge, target, ["color", "empty", "never-set"]
        )
        # RFC 4918 §4.3: empty property exists (200 OK, "") distinct from absent property (404)
        assert pf_statuses[f"{{{NS_X}}}empty"] == 200
        assert pf_statuses[f"{{{NS_X}}}never-set"] == 404
        assert (
            evaluate_raw(
                "proppatch_atomicity_and_ordering",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "success_state",
                    "expected_props": [f"{{{NS_X}}}color", f"{{{NS_X}}}empty"],
                    "expected_dead_props": {
                        f"{{{NS_X}}}color": "blue",
                        f"{{{NS_X}}}empty": "",
                    },
                },
                response={
                    "status": res.status,
                    "prop_statuses": _extract_prop_statuses(res.body)
                    if res.status == 207
                    else {},
                },
                after={"dead_props": dead_after},
            )
            == []
        )

        # 2. Removing a non-existent dead property MUST succeed (200 OK, not 404),
        # and removing an existing property makes it 404 on subsequent PROPFIND.
        rem_body = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:remove><D:prop><X:does-not-exist/><X:color/></D:prop></D:remove>"
            f"</D:propertyupdate>"
        ).encode("utf-8")
        res_rem = await bridge.request(
            "PROPPATCH", target, headers=XML_HEADERS, body=rem_body
        )
        dead_after_rem, pf_statuses_rem = await _propfind_dead_prop_statuses(
            bridge, target, ["color", "empty"]
        )
        assert pf_statuses_rem[f"{{{NS_X}}}color"] == 404
        assert pf_statuses_rem[f"{{{NS_X}}}empty"] == 200
        assert (
            evaluate_raw(
                "proppatch_atomicity_and_ordering",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "success_state",
                    "expected_props": [
                        f"{{{NS_X}}}does-not-exist",
                        f"{{{NS_X}}}color",
                    ],
                    "expected_dead_props": {
                        f"{{{NS_X}}}empty": "",
                    },
                },
                response={
                    "status": res_rem.status,
                    "prop_statuses": _extract_prop_statuses(res_rem.body)
                    if res_rem.status == 207
                    else {},
                },
                after={"dead_props": dead_after_rem},
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("target", "protected_xml", "protected_tag"),
    [
        ("/work/ev.ics", "<D:getetag>fake</D:getetag>", DAV_GETETAG),
        ("/work/", "<D:sync-token>urn:fake</D:sync-token>", DAV_SYNC_TOKEN),
    ],
    ids=["member-getetag", "collection-sync-token"],
)
async def test_i_proppatch_001_atomic_rollback_on_protected_property(
    backend: StoreBackend, target: str, protected_xml: str, protected_tag: str
) -> None:
    """I-PROPPATCH-001 (passing control): protected prop gets 403, sibling gets 424, state unchanged."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
            )
        ).status == 201

        seed_body = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:set><D:prop><X:label>initial</X:label></D:prop></D:set>"
            f"</D:propertyupdate>"
        ).encode("utf-8")
        assert (
            await bridge.request(
                "PROPPATCH", target, headers=XML_HEADERS, body=seed_body
            )
        ).status == 207
        before_props = await _propfind_dead_props(bridge, target, ["label"])

        fail_body = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:set><D:prop><X:label>mutated</X:label>{protected_xml}</D:prop></D:set>"
            f"</D:propertyupdate>"
        ).encode("utf-8")
        res = await bridge.request(
            "PROPPATCH", target, headers=XML_HEADERS, body=fail_body
        )
        after_props = await _propfind_dead_props(bridge, target, ["label"])
        assert (
            evaluate_raw(
                "proppatch_atomicity_and_ordering",
                policy=ICALDAV_SERVER_POLICY,
                before={"dead_props": before_props},
                operation={
                    "kind": "atomic_failure",
                    "failed_props": [protected_tag],
                    "sibling_props": [f"{{{NS_X}}}label"],
                },
                response={
                    "status": res.status,
                    "prop_statuses": _extract_prop_statuses(res.body)
                    if res.status == 207
                    else {},
                },
                after={"dead_props": after_props},
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="RFC 4918 §9.2.1 SHOULD burndown: 403 propstat omits <D:error><D:cannot-modify-protected-property/></D:error>",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_proppatch_001_protected_property_error_precondition_element(
    backend: StoreBackend,
) -> None:
    """RFC 4918 §9.2.1 & §16: 403 propstat SHOULD include <D:error><D:cannot-modify-protected-property/>."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
            )
        ).status == 201
        body = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:">'
            b"<D:set><D:prop><D:getetag>fake</D:getetag></D:prop></D:set>"
            b"</D:propertyupdate>"
        )
        res = await bridge.request(
            "PROPPATCH", "/work/ev.ics", headers=XML_HEADERS, body=body
        )
        assert res.status == 207
        ms = parse_multistatus_verbatim(res.body)
        ps_403 = [
            ps for ps in ms.entries[0].propstats if _parse_status_code(ps.status) == 403
        ]
        assert len(ps_403) == 1
        error_child_tags = {
            child.tag
            for err_xml in ps_403[0].errors
            for child in ET.fromstring(err_xml)
        }
        assert DAV_CANNOT_MODIFY in error_child_tags


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_proppatch_001_document_order_set_then_set_and_set_then_remove(
    backend: StoreBackend,
) -> None:
    """I-PROPPATCH-001 (passing control): <D:set>v1 then <D:set>v2 leaves v2; <D:set> then <D:remove> leaves absent."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
            )
        ).status == 201

        ordered = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:set><D:prop><X:seq>v1</X:seq><X:ephemeral>temp</X:ephemeral></D:prop></D:set>"
            f"<D:set><D:prop><X:seq>v2</X:seq></D:prop></D:set>"
            f"<D:remove><D:prop><X:ephemeral/></D:prop></D:remove>"
            f"</D:propertyupdate>"
        ).encode("utf-8")
        res = await bridge.request(
            "PROPPATCH", "/work/ev.ics", headers=XML_HEADERS, body=ordered
        )
        after_props, statuses = await _propfind_dead_prop_statuses(
            bridge, "/work/ev.ics", ["seq", "ephemeral"]
        )
        assert statuses[f"{{{NS_X}}}ephemeral"] == 404
        assert (
            evaluate_raw(
                "proppatch_atomicity_and_ordering",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "success_state",
                    "expected_props": [f"{{{NS_X}}}seq", f"{{{NS_X}}}ephemeral"],
                    "expected_dead_props": {f"{{{NS_X}}}seq": "v2"},
                },
                response={
                    "status": res.status,
                    "prop_statuses": _extract_prop_statuses(res.body)
                    if res.status == 207
                    else {},
                },
                after={"dead_props": after_props},
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-PROPPATCH-001 burndown: store applies all set_props before remove_props instead of document order",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_proppatch_001_document_order_remove_then_set(
    backend: StoreBackend,
) -> None:
    """I-PROPPATCH-001: <D:remove> followed by <D:set> for the same property MUST leave the set value."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await bridge.request(
                "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
            )
        ).status == 201

        seed = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:set><D:prop><X:step>v1</X:step></D:prop></D:set>"
            f"</D:propertyupdate>"
        ).encode("utf-8")
        assert (
            await bridge.request(
                "PROPPATCH", "/work/ev.ics", headers=XML_HEADERS, body=seed
            )
        ).status == 207

        ordered = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:remove><D:prop><X:step/></D:prop></D:remove>"
            f"<D:set><D:prop><X:step>v2</X:step></D:prop></D:set>"
            f"</D:propertyupdate>"
        ).encode("utf-8")
        res = await bridge.request(
            "PROPPATCH", "/work/ev.ics", headers=XML_HEADERS, body=ordered
        )
        after_props = await _propfind_dead_props(bridge, "/work/ev.ics", ["step"])
        assert (
            evaluate_raw(
                "proppatch_atomicity_and_ordering",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "success_state",
                    "expected_props": [f"{{{NS_X}}}step"],
                    "expected_dead_props": {f"{{{NS_X}}}step": "v2"},
                },
                response={
                    "status": res.status,
                    "prop_statuses": _extract_prop_statuses(res.body)
                    if res.status == 207
                    else {},
                },
                after={"dead_props": after_props},
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="I-PROPPATCH-002 burndown: dead-property serializer XML-escapes child elements and drops xml:lang",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_proppatch_002_dead_property_xml_infoset_and_xml_lang(
    backend: StoreBackend,
) -> None:
    """I-PROPPATCH-002: structured XML children and xml:lang MUST survive PROPPATCH -> PROPFIND."""
    expected_prop_xml = (
        f'<X:author xmlns:X="{NS_X}" xml:lang="en">'
        f'<X:name role="primary">Alice</X:name>'
        f"</X:author>"
    )
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        patch_body = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:set><D:prop>{expected_prop_xml}</D:prop></D:set>"
            f"</D:propertyupdate>"
        ).encode("utf-8")
        assert (
            await bridge.request(
                "PROPPATCH", "/work/", headers=XML_HEADERS, body=patch_body
            )
        ).status == 207

        pf_body = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propfind xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:prop><X:author/></D:prop>"
            f"</D:propfind>"
        ).encode("utf-8")
        pf = await bridge.request(
            "PROPFIND", "/work/", headers={"Depth": "0", **XML_HEADERS}, body=pf_body
        )
        assert pf.status == 207
        ms = parse_multistatus_verbatim(pf.body)
        actual_status = 404
        actual_xml = ""
        for ps in ms.entries[0].propstats:
            matches = ps.props_by_tag(f"{{{NS_X}}}author")
            if matches:
                actual_status = _parse_status_code(ps.status)
                actual_xml = matches[0].xml
        assert (
            evaluate_raw(
                "proppatch_persistence_and_etag_sync",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "infoset_roundtrip",
                    "expected_xml": expected_prop_xml,
                },
                response={"status": actual_status, "actual_xml": actual_xml},
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_proppatch_002_member_etag_and_collection_sync_delta(
    backend: StoreBackend,
) -> None:
    """I-PROPPATCH-002 (passing control): member PROPPATCH obeys ETag policy; collection PROPPATCH emits empty member delta."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
        put = await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
        )
        assert put.status == 201
        etag_before = put.header("ETag")
        token_before = await _get_sync_token(bridge, "/work/")

        # Member dead-property PROPPATCH
        patch_member = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:set><D:prop><X:note>hello</X:note></D:prop></D:set>"
            f"</D:propertyupdate>"
        ).encode("utf-8")
        assert (
            await bridge.request(
                "PROPPATCH", "/work/ev.ics", headers=XML_HEADERS, body=patch_member
            )
        ).status == 207

        get_after = await bridge.request("GET", "/work/ev.ics")
        assert get_after.status == 200
        sync_status_member, reported_after_member = await _sync_collection_hrefs(
            bridge, "/work/", token_before
        )
        assert sync_status_member == 207
        assert (
            evaluate_raw(
                "proppatch_persistence_and_etag_sync",
                policy=ICALDAV_SERVER_POLICY,
                before={"etag": etag_before},
                operation={"kind": "member_etag_sync", "member_href": "/work/ev.ics"},
                after={
                    "etag": get_after.header("ETag"),
                    "sync_reported_hrefs": reported_after_member,
                },
            )
            == []
        )

        # Collection-level PROPPATCH must not emit spurious member changes/tombstones
        token_before_col = await _get_sync_token(bridge, "/work/")
        patch_col = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:">'
            b"<D:set><D:prop><D:displayname>Renamed Work</D:displayname></D:prop></D:set>"
            b"</D:propertyupdate>"
        )
        assert (
            await bridge.request(
                "PROPPATCH", "/work/", headers=XML_HEADERS, body=patch_col
            )
        ).status == 207
        sync_status, reported_after_col = await _sync_collection_hrefs(
            bridge, "/work/", token_before_col
        )
        assert (
            evaluate_raw(
                "proppatch_persistence_and_etag_sync",
                policy=ICALDAV_SERVER_POLICY,
                operation={"kind": "collection_sync_delta"},
                after={
                    "sync_status": sync_status,
                    "sync_reported_hrefs": reported_after_col,
                },
            )
            == []
        )
