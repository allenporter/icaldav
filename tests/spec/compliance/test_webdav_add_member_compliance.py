"""Live wire compliance suite for `I-ADDMEMBER-001` .. `I-ADDMEMBER-004` (RFC 5995)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Mapping

import pytest

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app as create_caldav_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import MemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, PrincipalInfo
from icaldav.webdav.protocol import DAV, DavProp, HttpHeader, qname
from icaldav.webdav.server.auth import dict_basic_verifier
from icaldav.webdav.server.router import create_app as create_webdav_app
from icaldav.webdav.store import MemoryPropertyStore, WebDavStorage
from icaldav.webdav.store.memory import MemoryWebDavStore

from ..caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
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
)

_DAV_ADD_MEMBER_TAG = qname(DAV, DavProp.ADD_MEMBER)
_DAV_SLPS_TAG = "{DAV:}supported-live-property-set"
_DAV_HREF_TAG = "{DAV:}href"
_CALDAV_NS = "urn:ietf:params:xml:ns:caldav"

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)
_AUTH_CFG = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({"alice": "secret"}),
    allow_anonymous=False,
    require_tls_for_basic=False,
)
_ALICE_AUTH = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}

_PF_ADD_MEMBER = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:add-member/></D:prop></D:propfind>'
)
_PF_SLPS = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:supported-live-property-set/></D:prop></D:propfind>'
)
_PF_ALLPROP = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)
_PF_ALLPROP_INCLUDE_ADD_MEMBER = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/>'
    b"<D:include><D:add-member/></D:include></D:propfind>"
)
_PF_ALLPROP_INCLUDE_SLPS = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/>'
    b"<D:include><D:supported-live-property-set/></D:include></D:propfind>"
)
_PF_PROPNAME = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
)
_PP_SET_ADD_MEMBER = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
    b"<D:add-member><D:href>/elsewhere/</D:href></D:add-member>"
    b"</D:prop></D:set></D:propertyupdate>"
)
_PP_REMOVE_ADD_MEMBER = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop>'
    b"<D:add-member/></D:prop></D:remove></D:propertyupdate>"
)
_PP_SET_SLPS = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
    b"<D:supported-live-property-set/>"
    b"</D:prop></D:set></D:propertyupdate>"
)
_LOCK_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:">'
    b"<D:lockscope><D:exclusive/></D:lockscope>"
    b"<D:locktype><D:write/></D:locktype>"
    b"<D:owner><D:href>mailto:alice@example.com</D:href></D:owner>"
    b"</D:lockinfo>"
)
_VTODO_ICS = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//Test//EN\r\n"
    "BEGIN:VTODO\r\n"
    "UID:todo-5995-1\r\n"
    "DTSTAMP:20260401T000000Z\r\n"
    "SUMMARY:Not a VEVENT\r\n"
    "END:VTODO\r\n"
    "END:VCALENDAR\r\n"
)
_MKCAL_VEVENT_ONLY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:set><D:prop>"
    b'<C:supported-calendar-component-set><C:comp name="VEVENT"/></C:supported-calendar-component-set>'
    b"</D:prop></D:set></C:mkcalendar>"
)


def _make_caldav_store(backend: StoreBackend) -> CalendarStore:
    if backend == "memory":
        return MemoryStore()
    return SQLiteStore(":memory:")


def _extract_prop_status_and_xml(body: bytes, prop_tag: str) -> tuple[int, str, str]:
    """Return `(status_code, serialized_prop_xml, error_xml)` for `prop_tag` from first entry."""
    ms = parse_multistatus_verbatim(body)
    if not ms.entries:
        return 0, "", ""
    for ps in ms.entries[0].propstats:
        matches = ps.props_by_tag(prop_tag)
        if matches and ps.status is not None:
            code = require_http_status_code(ps.status)
            err_xml = ps.errors[0] if ps.errors else ""
            return code, matches[0].xml, err_xml
    return 0, "", ""


def _prop_present_200(body: bytes, prop_tag: str) -> bool:
    code, _, _ = _extract_prop_status_and_xml(body, prop_tag)
    return code == 200


def _extract_add_member_href(prop_xml: str) -> str:
    root = ET.fromstring(prop_xml)
    href_el = root.find(_DAV_HREF_TAG)
    assert href_el is not None and href_el.text is not None
    return href_el.text


async def _member_count(
    bridge: CalDavWireBridge,
    collection_path: str,
    headers: Mapping[str, str] | None = None,
) -> int:
    pf = await bridge.request(
        "PROPFIND",
        collection_path,
        headers={**XML_HEADERS, HttpHeader.DEPTH: "1", **(headers or {})},
        body=_PF_PROPNAME,
    )
    assert pf.status == 207
    ms = parse_multistatus_verbatim(pf.body)
    return max(0, len(ms.entries) - 1)


@pytest.mark.spec_invariant("I-ADDMEMBER-001")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_addmember_001_caldav_uri_and_post_create(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-ADDMEMBER-001: RFC 5995 §3.1 same-server Add-Member URI and POST creation on CalDAV."""
    app = create_caldav_app(_make_caldav_store(backend), default_user="alice")
    async with CalDavWireBridge(app=app) as bridge:
        mk = await bridge.request("MKCALENDAR", "/cal-5995/")
        assert mk.status == 201

        pf = await bridge.request(
            "PROPFIND",
            "/cal-5995/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_ADD_MEMBER,
        )
        assert pf.status == 207
        status, prop_xml, _ = _extract_prop_status_and_xml(pf.body, _DAV_ADD_MEMBER_TAG)
        assert status == 200
        add_member_href = _extract_add_member_href(prop_xml)

        opt = await bridge.request("OPTIONS", add_member_href)
        assert opt.status == 200
        collection_url = bridge.make_url("/cal-5995/")

        violations = evaluate_raw(
            "add_member_uri_and_post_creation",
            operation={
                "kind": "validate_add_member_uri",
                "collection_uri": collection_url,
                "add_member_href": add_member_href,
            },
            response={"allow_header": opt.header(HttpHeader.ALLOW) or ""},
            policy=spec_policy,
        )
        assert not violations, violations

        payload_bytes = make_ics("uid-5995-1", "RFC 5995 Create")
        post = await bridge.request(
            "POST",
            add_member_href,
            headers=ICS_HEADERS,
            body=payload_bytes,
        )
        location = post.header(HttpHeader.LOCATION) or ""
        get_resp = await bridge.request("GET", location)

        violations = evaluate_raw(
            "add_member_uri_and_post_creation",
            operation={
                "kind": "post_add_member_create",
                "collection_uri": collection_url,
                "add_member_href": add_member_href,
                "expected_body": payload_bytes.decode("utf-8"),
            },
            response={"status": post.status, "location": location},
            after={
                "get_status": get_resp.status,
                "get_body": get_resp.body.decode("utf-8"),
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-ADDMEMBER-001")
async def test_i_addmember_001_ordinary_webdav_collection(
    spec_policy: PolicyConfig,
) -> None:
    """I-ADDMEMBER-001: RFC 5995 §3.1 on an ordinary WebDAV collection."""
    storage = WebDavStorage(
        files=MemoryWebDavStore(),
        properties=MemoryPropertyStore(),
    )
    app = create_webdav_app(storage)
    async with CalDavWireBridge(app=app) as bridge:
        mk = await bridge.request("MKCOL", "/ord-5995/")
        assert mk.status == 201

        pf = await bridge.request(
            "PROPFIND",
            "/ord-5995/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_ADD_MEMBER,
        )
        assert pf.status == 207
        _, prop_xml, _ = _extract_prop_status_and_xml(pf.body, _DAV_ADD_MEMBER_TAG)
        add_member_href = _extract_add_member_href(prop_xml)

        payload = "Sample RFC 5995 plain text body."
        post = await bridge.request(
            "POST",
            add_member_href,
            headers={HttpHeader.CONTENT_TYPE: "text/plain; charset=utf-8"},
            body=payload.encode("utf-8"),
        )
        location = post.header(HttpHeader.LOCATION) or ""
        get_resp = await bridge.request("GET", location)

        violations = evaluate_raw(
            "add_member_uri_and_post_creation",
            operation={
                "kind": "post_add_member_create",
                "collection_uri": bridge.make_url("/ord-5995/"),
                "add_member_href": add_member_href,
                "expected_body": payload,
            },
            response={"status": post.status, "location": location},
            after={
                "get_status": get_resp.status,
                "get_body": get_resp.body.decode("utf-8"),
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-ADDMEMBER-002")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_addmember_002_collection_property_matrix(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-ADDMEMBER-002: RFC 5995 §3.2.1 DTD, PROPFIND matrix, and PROPPATCH set/remove protection."""
    app = create_caldav_app(_make_caldav_store(backend), default_user="alice")
    async with CalDavWireBridge(app=app) as bridge:
        mk = await bridge.request("MKCALENDAR", "/cal-prop/")
        assert mk.status == 201

        pf_prop = await bridge.request(
            "PROPFIND",
            "/cal-prop/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_ADD_MEMBER,
        )
        pf_all = await bridge.request(
            "PROPFIND",
            "/cal-prop/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_ALLPROP,
        )
        pf_inc = await bridge.request(
            "PROPFIND",
            "/cal-prop/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_ALLPROP_INCLUDE_ADD_MEMBER,
        )
        pf_name = await bridge.request(
            "PROPFIND",
            "/cal-prop/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_PROPNAME,
        )
        pp_set = await bridge.request(
            "PROPPATCH", "/cal-prop/", headers=XML_HEADERS, body=_PP_SET_ADD_MEMBER
        )
        pp_rem = await bridge.request(
            "PROPPATCH", "/cal-prop/", headers=XML_HEADERS, body=_PP_REMOVE_ADD_MEMBER
        )

        prop_status, prop_xml, _ = _extract_prop_status_and_xml(
            pf_prop.body, _DAV_ADD_MEMBER_TAG
        )
        inc_status, _, _ = _extract_prop_status_and_xml(
            pf_inc.body, _DAV_ADD_MEMBER_TAG
        )
        set_status, _, set_err = _extract_prop_status_and_xml(
            pp_set.body, _DAV_ADD_MEMBER_TAG
        )
        rem_status, _, rem_err = _extract_prop_status_and_xml(
            pp_rem.body, _DAV_ADD_MEMBER_TAG
        )

        violations = evaluate_raw(
            "add_member_property_semantics",
            operation={
                "kind": "collection_add_member_prop",
                "collection_uri": bridge.make_url("/cal-prop/"),
            },
            response={
                "propfind_prop_status": prop_status,
                "propfind_prop_xml": prop_xml,
                "in_allprop": _prop_present_200(pf_all.body, _DAV_ADD_MEMBER_TAG),
                "allprop_include_status": inc_status,
                "in_propname": _prop_present_200(pf_name.body, _DAV_ADD_MEMBER_TAG),
                "proppatch_set_status": set_status,
                "proppatch_set_error_xml": set_err,
                "proppatch_remove_status": rem_status,
                "proppatch_remove_error_xml": rem_err,
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-ADDMEMBER-002")
@pytest.mark.parametrize(
    ("target_path", "resource_kind"),
    [
        ("/cal-omit/e1.ics", "leaf_resource"),
        ("/principals/alice/", "principal"),
        ("/principals/", "principal_collection"),
    ],
)
async def test_i_addmember_002_non_collection_and_principal_omitted(
    target_path: str,
    resource_kind: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ADDMEMBER-002: DAV:add-member is omitted on leaf resources and virtual principal areas."""
    principals = MemoryPrincipalStore([_ALICE])
    app = create_caldav_app(
        MemoryStore(),
        principal_store=principals,
        auth=_AUTH_CFG,
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        mk = await bridge.request("MKCALENDAR", "/cal-omit/", headers=_ALICE_AUTH)
        assert mk.status == 201
        put = await bridge.request(
            "PUT",
            "/cal-omit/e1.ics",
            headers={**ICS_HEADERS, **_ALICE_AUTH},
            body=make_ics("uid-omit-1", "Leaf"),
        )
        assert put.status == 201

        pf_prop = await bridge.request(
            "PROPFIND",
            target_path,
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0", **_ALICE_AUTH},
            body=_PF_ADD_MEMBER,
        )
        pf_all = await bridge.request(
            "PROPFIND",
            target_path,
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0", **_ALICE_AUTH},
            body=_PF_ALLPROP,
        )
        pf_name = await bridge.request(
            "PROPFIND",
            target_path,
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0", **_ALICE_AUTH},
            body=_PF_PROPNAME,
        )
        prop_status, _, _ = _extract_prop_status_and_xml(
            pf_prop.body, _DAV_ADD_MEMBER_TAG
        )

        violations = evaluate_raw(
            "add_member_property_semantics",
            operation={
                "kind": "non_collection_add_member_omitted",
                "resource_kind": resource_kind,
            },
            response={
                "propfind_prop_status": prop_status,
                "in_allprop": _prop_present_200(pf_all.body, _DAV_ADD_MEMBER_TAG),
                "in_propname": _prop_present_200(pf_name.body, _DAV_ADD_MEMBER_TAG),
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-ADDMEMBER-003")
@pytest.mark.parametrize(
    ("scenario", "payload", "expected_tag"),
    [
        (
            "invalid_calendar_data",
            b"NOT A VALID ICALENDAR PAYLOAD",
            f"{{{_CALDAV_NS}}}valid-calendar-data",
        ),
        (
            "uid_conflict",
            make_ics("uid-existing-1", "Duplicate UID"),
            f"{{{_CALDAV_NS}}}no-uid-conflict",
        ),
        (
            "unsupported_component",
            _VTODO_ICS.encode("utf-8"),
            f"{{{_CALDAV_NS}}}supported-calendar-component",
        ),
    ],
)
async def test_i_addmember_003_caldav_payload_precondition_parity(
    scenario: str,
    payload: bytes,
    expected_tag: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ADDMEMBER-003: RFC 5995 §3.1 CalDAV PUT creation preconditions apply identically to POST."""
    app = create_caldav_app(MemoryStore(), default_user="alice")
    async with CalDavWireBridge(app=app) as bridge:
        mk = await bridge.request(
            "MKCALENDAR",
            "/cal-precond/",
            headers=XML_HEADERS,
            body=_MKCAL_VEVENT_ONLY,
        )
        assert mk.status == 201
        seed = await bridge.request(
            "PUT",
            "/cal-precond/seed.ics",
            headers=ICS_HEADERS,
            body=make_ics("uid-existing-1", "Seed"),
        )
        assert seed.status == 201

        before_count = await _member_count(bridge, "/cal-precond/")
        put_resp = await bridge.request(
            "PUT", "/cal-precond/probe.ics", headers=ICS_HEADERS, body=payload
        )
        post_resp = await bridge.request(
            "POST", "/cal-precond/", headers=ICS_HEADERS, body=payload
        )
        after_count = await _member_count(bridge, "/cal-precond/")

        violations = evaluate_raw(
            "add_member_put_precondition_parity",
            operation={
                "kind": "put_post_precondition_parity",
                "scenario": scenario,
                "expected_error_tag": expected_tag,
            },
            response={
                "put_status": put_resp.status,
                "put_body": put_resp.body.decode("utf-8"),
                "post_status": post_resp.status,
                "post_body": post_resp.body.decode("utf-8"),
            },
            after={
                "member_count_before": before_count,
                "member_count_after": after_count,
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-ADDMEMBER-003")
async def test_i_addmember_003_max_resource_size_parity(
    spec_policy: PolicyConfig,
) -> None:
    """I-ADDMEMBER-003: max-resource-size precondition applies identically to PUT and POST."""
    app = create_caldav_app(MemoryStore(), default_user="alice", max_resource_size=256)
    async with CalDavWireBridge(app=app) as bridge:
        mk = await bridge.request("MKCALENDAR", "/cal-size/")
        assert mk.status == 201

        oversized = make_ics("uid-big-1", "X" * 512)
        before_count = await _member_count(bridge, "/cal-size/")
        put_resp = await bridge.request(
            "PUT", "/cal-size/big.ics", headers=ICS_HEADERS, body=oversized
        )
        post_resp = await bridge.request(
            "POST", "/cal-size/", headers=ICS_HEADERS, body=oversized
        )
        after_count = await _member_count(bridge, "/cal-size/")

        violations = evaluate_raw(
            "add_member_put_precondition_parity",
            operation={
                "kind": "put_post_precondition_parity",
                "scenario": "max_resource_size",
                "expected_error_tag": f"{{{_CALDAV_NS}}}max-resource-size",
            },
            response={
                "put_status": put_resp.status,
                "put_body": put_resp.body.decode("utf-8"),
                "post_status": post_resp.status,
                "post_body": post_resp.body.decode("utf-8"),
            },
            after={
                "member_count_before": before_count,
                "member_count_after": after_count,
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-ADDMEMBER-003")
async def test_i_addmember_003_quota_and_lock_parity(
    spec_policy: PolicyConfig,
) -> None:
    """I-ADDMEMBER-003: quota-not-exceeded and lock-token-submitted parity between PUT and POST."""
    app = create_caldav_app(MemoryStore(), default_user="alice", quota_bytes=200)
    async with CalDavWireBridge(app=app) as bridge:
        mk = await bridge.request("MKCALENDAR", "/cal-quota/")
        assert mk.status == 201

        payload = make_ics("uid-q-1", "Q" * 300)
        before_count = await _member_count(bridge, "/cal-quota/")
        put_resp = await bridge.request(
            "PUT", "/cal-quota/q.ics", headers=ICS_HEADERS, body=payload
        )
        post_resp = await bridge.request(
            "POST", "/cal-quota/", headers=ICS_HEADERS, body=payload
        )
        after_count = await _member_count(bridge, "/cal-quota/")

        violations = evaluate_raw(
            "add_member_put_precondition_parity",
            operation={
                "kind": "put_post_precondition_parity",
                "scenario": "quota_exceeded",
                "expected_error_tag": "{DAV:}quota-not-exceeded",
            },
            response={
                "put_status": put_resp.status,
                "put_body": put_resp.body.decode("utf-8"),
                "post_status": post_resp.status,
                "post_body": post_resp.body.decode("utf-8"),
            },
            after={
                "member_count_before": before_count,
                "member_count_after": after_count,
            },
            policy=spec_policy,
        )
        assert not violations, violations

        lock = await bridge.request(
            "LOCK",
            "/cal-quota/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "infinity"},
            body=_LOCK_BODY,
        )
        assert lock.status == 200
        small_payload = make_ics("uid-l-1", "Lock")
        put_locked = await bridge.request(
            "PUT", "/cal-quota/l.ics", headers=ICS_HEADERS, body=small_payload
        )
        post_locked = await bridge.request(
            "POST", "/cal-quota/", headers=ICS_HEADERS, body=small_payload
        )
        after_lock_count = await _member_count(bridge, "/cal-quota/")

        violations = evaluate_raw(
            "add_member_put_precondition_parity",
            operation={
                "kind": "put_post_precondition_parity",
                "scenario": "locked_no_token",
                "expected_error_tag": "{DAV:}lock-token-submitted",
            },
            response={
                "put_status": put_locked.status,
                "put_body": put_locked.body.decode("utf-8"),
                "post_status": post_locked.status,
                "post_body": post_locked.body.decode("utf-8"),
            },
            after={
                "member_count_before": after_count,
                "member_count_after": after_lock_count,
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-ADDMEMBER-004")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_addmember_004_collection_supported_live_property_set(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-ADDMEMBER-004: Collections expose DAV:supported-live-property-set reporting DAV:add-member."""
    app = create_caldav_app(_make_caldav_store(backend), default_user="alice")
    async with CalDavWireBridge(app=app) as bridge:
        mk = await bridge.request("MKCALENDAR", "/cal-slps/")
        assert mk.status == 201

        pf_prop = await bridge.request(
            "PROPFIND",
            "/cal-slps/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_SLPS,
        )
        pf_all = await bridge.request(
            "PROPFIND",
            "/cal-slps/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_ALLPROP,
        )
        pf_inc = await bridge.request(
            "PROPFIND",
            "/cal-slps/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_ALLPROP_INCLUDE_SLPS,
        )
        pf_name = await bridge.request(
            "PROPFIND",
            "/cal-slps/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_PROPNAME,
        )
        pp_set = await bridge.request(
            "PROPPATCH", "/cal-slps/", headers=XML_HEADERS, body=_PP_SET_SLPS
        )

        prop_status, prop_xml, _ = _extract_prop_status_and_xml(
            pf_prop.body, _DAV_SLPS_TAG
        )
        inc_status, _, _ = _extract_prop_status_and_xml(pf_inc.body, _DAV_SLPS_TAG)
        pp_status, _, pp_err = _extract_prop_status_and_xml(pp_set.body, _DAV_SLPS_TAG)

        violations = evaluate_raw(
            "supported_live_property_set_semantics",
            operation={
                "kind": "collection_supported_live_property_set",
                "expected_properties": [_DAV_ADD_MEMBER_TAG],
            },
            response={
                "propfind_prop_status": prop_status,
                "propfind_prop_xml": prop_xml,
                "in_allprop": _prop_present_200(pf_all.body, _DAV_SLPS_TAG),
                "allprop_include_status": inc_status,
                "in_propname": _prop_present_200(pf_name.body, _DAV_SLPS_TAG),
                "proppatch_status": pp_status,
                "proppatch_error_xml": pp_err,
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-ADDMEMBER-004")
@pytest.mark.parametrize(
    ("target_path", "resource_kind"),
    [
        ("/cal-slps-nc/e1.ics", "leaf_resource"),
        ("/principals/alice/", "principal"),
    ],
)
async def test_i_addmember_004_non_collection_supported_live_property_set(
    target_path: str,
    resource_kind: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ADDMEMBER-004: Non-collections and principals omit DAV:add-member from DAV:supported-live-property-set."""
    principals = MemoryPrincipalStore([_ALICE])
    app = create_caldav_app(
        MemoryStore(),
        principal_store=principals,
        auth=_AUTH_CFG,
        owner_href=_ALICE.principal_path,
    )
    async with CalDavWireBridge(app=app) as bridge:
        mk = await bridge.request("MKCALENDAR", "/cal-slps-nc/", headers=_ALICE_AUTH)
        assert mk.status == 201
        put = await bridge.request(
            "PUT",
            "/cal-slps-nc/e1.ics",
            headers={**ICS_HEADERS, **_ALICE_AUTH},
            body=make_ics("uid-slps-1", "Leaf"),
        )
        assert put.status == 201

        pf_prop = await bridge.request(
            "PROPFIND",
            target_path,
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0", **_ALICE_AUTH},
            body=_PF_SLPS,
        )
        prop_status, prop_xml, _ = _extract_prop_status_and_xml(
            pf_prop.body, _DAV_SLPS_TAG
        )

        violations = evaluate_raw(
            "supported_live_property_set_semantics",
            operation={
                "kind": "non_collection_supported_live_property_set",
                "resource_kind": resource_kind,
                "forbidden_properties": [_DAV_ADD_MEMBER_TAG],
            },
            response={
                "propfind_prop_status": prop_status,
                "propfind_prop_xml": prop_xml,
            },
            policy=spec_policy,
        )
        assert not violations, violations


@pytest.mark.spec_invariant("I-ADDMEMBER-004")
async def test_i_addmember_004_ordinary_webdav_collection_slps(
    spec_policy: PolicyConfig,
) -> None:
    """I-ADDMEMBER-004: Ordinary WebDAV collections expose DAV:supported-live-property-set with DAV:add-member."""
    storage = WebDavStorage(
        files=MemoryWebDavStore(),
        properties=MemoryPropertyStore(),
    )
    app = create_webdav_app(storage)
    async with CalDavWireBridge(app=app) as bridge:
        mk = await bridge.request("MKCOL", "/ord-slps/")
        assert mk.status == 201

        pf_prop = await bridge.request(
            "PROPFIND",
            "/ord-slps/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_SLPS,
        )
        pf_all = await bridge.request(
            "PROPFIND",
            "/ord-slps/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_ALLPROP,
        )
        pf_inc = await bridge.request(
            "PROPFIND",
            "/ord-slps/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_ALLPROP_INCLUDE_SLPS,
        )
        pf_name = await bridge.request(
            "PROPFIND",
            "/ord-slps/",
            headers={**XML_HEADERS, HttpHeader.DEPTH: "0"},
            body=_PF_PROPNAME,
        )
        pp_set = await bridge.request(
            "PROPPATCH", "/ord-slps/", headers=XML_HEADERS, body=_PP_SET_SLPS
        )

        prop_status, prop_xml, _ = _extract_prop_status_and_xml(
            pf_prop.body, _DAV_SLPS_TAG
        )
        inc_status, _, _ = _extract_prop_status_and_xml(pf_inc.body, _DAV_SLPS_TAG)
        pp_status, _, pp_err = _extract_prop_status_and_xml(pp_set.body, _DAV_SLPS_TAG)

        violations = evaluate_raw(
            "supported_live_property_set_semantics",
            operation={
                "kind": "collection_supported_live_property_set",
                "expected_properties": [_DAV_ADD_MEMBER_TAG],
            },
            response={
                "propfind_prop_status": prop_status,
                "propfind_prop_xml": prop_xml,
                "in_allprop": _prop_present_200(pf_all.body, _DAV_SLPS_TAG),
                "allprop_include_status": inc_status,
                "in_propname": _prop_present_200(pf_name.body, _DAV_SLPS_TAG),
                "proppatch_status": pp_status,
                "proppatch_error_xml": pp_err,
            },
            policy=spec_policy,
        )
        assert not violations, violations
