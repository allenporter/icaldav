"""Live wire compliance suite for `I-ACL-003` (RFC 3744 §8.1 ACL Method & Preconditions).

Runs clean-room RFC 3744 §8.1 invariants against `CalDavRouter` over real HTTP via the
zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    SupportedPrivilege,
    deserialize_acl,
    serialize_acl,
)
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp
from icaldav.webdav.server.policy import WebDavExtensions
from icaldav.webdav.server.router import WebDavRouter
from icaldav.webdav.store.types import CollectionPath, PropertyTag

from .caldav_bridge import CalDavWireBridge
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import BACKENDS, ICS_HEADERS, XML_HEADERS
from .wire_helpers import fetch_acl_aces as _fetch_acl_aces
from .wire_helpers import parse_acl_aces as _parse_acl_aces

# --- Codec self-tests (zero-fixup canaries per tests/spec/AGENTS.md) ---


def test_acl_codec_parses_valid_principals_and_splits_immutable() -> None:
    """Codec preserves <D:property> child tag and separates protected/inherited ACEs."""
    xml = (
        '<D:acl xmlns:D="DAV:">'
        "<D:ace><D:principal><D:property><D:owner/></D:property></D:principal>"
        "<D:grant><D:privilege><D:all/></D:privilege></D:grant><D:protected/></D:ace>"
        "<D:ace><D:principal><D:all/></D:principal>"
        "<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        "</D:acl>"
    )
    mutable, immutable = _parse_acl_aces(xml)
    assert mutable == [
        {
            "principal": "all",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}read"],
        }
    ]
    assert immutable == [
        {
            "principal": "property:{DAV:}owner",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
            "protected": True,
            "inherited": False,
        }
    ]


@pytest.mark.parametrize(
    "bad_xml",
    [
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href> /p/ </D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:bogus/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:principal><D:self/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:invert><D:principal><D:all/></D:principal><D:principal><D:self/></D:principal></D:invert><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant><D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege/></D:grant></D:ace></D:acl>',
    ],
)
def test_acl_codec_rejects_malformed_wire_xml(bad_xml: str) -> None:
    """Zero-fixup canary: malformed ACE XML fails loudly instead of normalizing."""
    with pytest.raises(AssertionError):
        _parse_acl_aces(bad_xml)


# --- Live compliance tests ---


async def test_control_default_acl_readable_via_propfind(
    bridge: CalDavWireBridge,
) -> None:
    """Passing control: PROPFIND DAV:acl returns default owner DAV:all ACE."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    aces, immutable = await _fetch_acl_aces(bridge, "/cal/")
    assert immutable == []
    assert aces == [
        {
            "principal": "/principals/user/",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
        }
    ]


@pytest.mark.spec_invariant("I-ACL-003")
async def test_i_acl_003_replace_aces_exact_order(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig
) -> None:
    """I-ACL-003: ACL replaces non-protected ACEs with exact ordered grant/deny/invert list."""
    acl_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:authenticated/></D:principal>"
        b"<D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:invert><D:principal><D:href>/principals/user/</D:href></D:principal></D:invert>"
        b"<D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace>"
        b"</D:acl>"
    )
    expected = [
        {
            "principal": "/principals/user/",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
        },
        {
            "principal": "authenticated",
            "invert": False,
            "action": "grant",
            "privileges": ["{urn:ietf:params:xml:ns:caldav}read-free-busy"],
        },
        {
            "principal": "/principals/user/",
            "invert": True,
            "action": "deny",
            "privileges": ["{DAV:}write"],
        },
    ]
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
    resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=acl_body)
    after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
    violations = evaluate_raw(
        "acl_method_replace_and_preconditions",
        policy=spec_policy,
        before={"acl_aces": before, "immutable_aces": before_imm},
        operation={"kind": "replace_aces", "requested_aces": expected},
        response={"status": resp.status},
        after={"acl_aces": after, "immutable_aces": after_imm},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-003")
async def test_i_acl_003_empty_acl_clears_mutable_aces(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-003: Empty <DAV:acl/> clears all mutable ACEs on a calendar object resource."""
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:acl-empty-1\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    empty_acl = b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:"/>'
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201
    before, before_imm = await _fetch_acl_aces(bridge, "/cal/ev.ics")
    resp = await bridge.request(
        "ACL", "/cal/ev.ics", headers=XML_HEADERS, body=empty_acl
    )
    assert resp.status == 200
    # After clearing all mutable ACEs (with no protected ACEs), ACL evaluation fails
    # closed so PROPFIND <D:acl/> is denied with 403 <D:need-privileges>.
    pf_after = await bridge.request(
        "PROPFIND",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>',
    )
    assert pf_after.status == 403
    assert b"need-privileges" in pf_after.body
    assert bridge._store is not None
    raw_after = await bridge._store.get_acl("/cal/ev.ics")
    stored_aces = deserialize_acl(raw_after) if raw_after is not None else []
    observed_mutable = [
        ace for ace in stored_aces if not ace.protected and ace.inherited_href is None
    ]
    observed_immutable = [
        ace for ace in stored_aces if ace.protected or ace.inherited_href is not None
    ]
    violations = evaluate_raw(
        "acl_method_replace_and_preconditions",
        policy=spec_policy,
        before={"acl_aces": before, "immutable_aces": before_imm},
        operation={"kind": "replace_aces", "requested_aces": []},
        response={"status": resp.status},
        after={"acl_aces": observed_mutable, "immutable_aces": observed_immutable},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-003")
async def test_i_acl_003_missing_resource_returns_404(bridge: CalDavWireBridge) -> None:
    """I-ACL-003: ACL on a non-existent resource returns 404 Not Found."""
    empty_acl = b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:"/>'
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request(
        "ACL", "/cal/missing.ics", headers=XML_HEADERS, body=empty_acl
    )
    assert resp.status == 404


@pytest.mark.spec_invariant("I-ACL-003")
async def test_i_acl_003_malformed_ace_returns_400_and_preserves_acl(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-003: Malformed ACE (both grant and deny) returns 400 and leaves ACL unchanged."""
    bad_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        b"<D:deny><D:privilege><D:write/></D:privilege></D:deny>"
        b"</D:ace></D:acl>"
    )
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
    resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=bad_acl)
    after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
    violations = evaluate_raw(
        "acl_method_replace_and_preconditions",
        policy=spec_policy,
        before={"acl_aces": before, "immutable_aces": before_imm},
        operation={"kind": "syntax_error"},
        response={"status": resp.status},
        after={"acl_aces": after, "immutable_aces": after_imm},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-003")
async def test_i_acl_003_unsupported_privilege_returns_precondition_error(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-003: Unsupported privilege fails with 403/409 <D:not-supported-privilege/> atomically."""
    bad_priv_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:" xmlns:X="urn:example:custom">'
        b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
        b"<D:grant><D:privilege><X:nonexistent/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
    resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=bad_priv_acl)
    after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
    violations = evaluate_raw(
        "acl_method_replace_and_preconditions",
        policy=spec_policy,
        before={"acl_aces": before, "immutable_aces": before_imm},
        operation={
            "kind": "precondition_failure",
            "expected_error": "{DAV:}not-supported-privilege",
        },
        response={"status": resp.status, "body": resp.body},
        after={"acl_aces": after, "immutable_aces": after_imm},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-003")
async def test_i_acl_003_unrecognized_principal_returns_precondition_error(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-003: Unrecognized principal href fails with 403/409 <D:recognized-principal/> atomically."""
    bad_principal_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/nobody/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
    resp = await bridge.request(
        "ACL", "/cal/", headers=XML_HEADERS, body=bad_principal_acl
    )
    after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
    violations = evaluate_raw(
        "acl_method_replace_and_preconditions",
        policy=spec_policy,
        before={"acl_aces": before, "immutable_aces": before_imm},
        operation={
            "kind": "precondition_failure",
            "expected_error": "{DAV:}recognized-principal",
        },
        response={"status": resp.status, "body": resp.body},
        after={"acl_aces": after, "immutable_aces": after_imm},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-013")
async def test_i_acl_013_deny_ace_accepted_under_policy(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-013: ACL accepts grant+deny ACEs under full grant/deny server policy."""
    acl_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:unauthenticated/></D:principal>"
        b"<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>"
        b"</D:acl>"
    )
    expected = [
        {
            "principal": "/principals/user/",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
        },
        {
            "principal": "unauthenticated",
            "invert": False,
            "action": "deny",
            "privileges": ["{DAV:}read"],
        },
    ]
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
    resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=acl_body)
    after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
    violations = evaluate_raw(
        "acl_method_deny_and_invert_policies",
        policy=spec_policy,
        before={"acl_aces": before, "immutable_aces": before_imm},
        operation={"kind": "deny_ace", "requested_aces": expected},
        response={"status": resp.status, "body": resp.body},
        after={"acl_aces": after, "immutable_aces": after_imm},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-013")
async def test_i_acl_013_invert_ace_accepted_under_policy(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-013: ACL accepts <DAV:invert> ACEs under invert-supporting server policy."""
    acl_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:invert><D:principal><D:href>/principals/user/</D:href></D:principal></D:invert>"
        b"<D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace>"
        b"</D:acl>"
    )
    expected = [
        {
            "principal": "/principals/user/",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
        },
        {
            "principal": "/principals/user/",
            "invert": True,
            "action": "deny",
            "privileges": ["{DAV:}write"],
        },
    ]
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
    resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=acl_body)
    after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
    violations = evaluate_raw(
        "acl_method_deny_and_invert_policies",
        policy=spec_policy,
        before={"acl_aces": before, "immutable_aces": before_imm},
        operation={"kind": "invert_ace", "requested_aces": expected},
        response={"status": resp.status, "body": resp.body},
        after={"acl_aces": after, "immutable_aces": after_imm},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-003")
async def test_i_acl_003_allowed_principal_rejects_unsupported_property(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-003: Unsupported DAV:property principal fails with 403 <D:allowed-principal/> atomically."""
    bad_prop_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:property><D:displayname/></D:property></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
    resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=bad_prop_acl)
    after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
    assert (
        evaluate_raw(
            "acl_method_replace_and_preconditions",
            policy=spec_policy,
            before={"acl_aces": before, "immutable_aces": before_imm},
            operation={
                "kind": "precondition_failure",
                "expected_error": "{DAV:}allowed-principal",
            },
            response={"status": resp.status, "body": resp.body},
            after={"acl_aces": after, "immutable_aces": after_imm},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-003")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_003_no_abstract_privilege_rejected(
    backend: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-003: Abstract privilege in custom supported-privilege tree fails with 403 <D:no-abstract/>."""
    store = MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    principals = InMemoryPrincipalStore()
    abstract_tree = (
        SupportedPrivilege(
            tag=PropertyTag(DAV, DavPrivilege.ALL),
            description="Abstract all",
            abstract=True,
            children=(
                SupportedPrivilege(
                    tag=PropertyTag(DAV, DavPrivilege.READ),
                    description="Read",
                ),
                SupportedPrivilege(
                    tag=PropertyTag(DAV, DavPrivilege.WRITE_ACL),
                    description="Write ACL",
                ),
                SupportedPrivilege(
                    tag=PropertyTag(DAV, DavPrivilege.READ_ACL),
                    description="Read ACL",
                ),
                SupportedPrivilege(
                    tag=PropertyTag(DAV, DavPrivilege.BIND),
                    description="Bind",
                ),
            ),
        ),
    )
    app = WebDavRouter(
        store,
        acl_store=store,
        principal_store=principals,
        default_user="user",
        extensions=WebDavExtensions(supported_privileges=abstract_tree),
    ).create_app()
    abstract_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with CalDavWireBridge(app=app) as wire:
        await store.create_collection(CollectionPath(path="/col"))
        await store.set_acl(
            "/col/",
            serialize_acl(
                [
                    AccessControlEntry(
                        principal_href="/principals/user/",
                        grant=(
                            PropertyTag(DAV, DavPrivilege.READ_ACL),
                            PropertyTag(DAV, DavPrivilege.WRITE_ACL),
                        ),
                    )
                ]
            ),
        )
        before, before_imm = await _fetch_acl_aces(wire, "/col/")
        resp = await wire.request(
            "ACL", "/col/", headers=XML_HEADERS, body=abstract_acl
        )
        after, after_imm = await _fetch_acl_aces(wire, "/col/")
        assert (
            evaluate_raw(
                "acl_method_replace_and_preconditions",
                policy=spec_policy,
                before={"acl_aces": before, "immutable_aces": before_imm},
                operation={
                    "kind": "precondition_failure",
                    "expected_error": "{DAV:}no-abstract",
                },
                response={"status": resp.status, "body": resp.body},
                after={"acl_aces": after, "immutable_aces": after_imm},
            )
            == []
        )


@pytest.mark.spec_invariant("I-ACL-023")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_023_protected_ace_ordering_and_conflict_rejection(
    backend: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-023: Protected ACEs stay ahead of mutable ACEs and reject conflicting ACL updates."""
    store = MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    principals = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
                display_name="Alice",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/",
                email="mailto:bob@example.com",
                display_name="Bob",
            ),
        ]
    )
    protected_owner = AccessControlEntry(
        principal_kind=PrincipalMatchKind.PROPERTY,
        principal_property=PropertyTag(DAV, DavProp.OWNER),
        grant=(PropertyTag(DAV, DavPrivilege.ALL),),
        protected=True,
    )
    app = create_app(
        store,
        principal_store=principals,
        default_user="alice",
        owner_href="/principals/alice/",
    )
    async with CalDavWireBridge(app=app) as wire:
        assert (await wire.request("MKCALENDAR", "/cal/")).status == 201
        await store.set_acl("/cal/", serialize_acl([protected_owner]))
        before, before_imm = await _fetch_acl_aces(wire, "/cal/")

        # 1. Empty ACL preserves protected ACE.
        empty_resp = await wire.request(
            "ACL",
            "/cal/",
            headers=XML_HEADERS,
            body=b'<D:acl xmlns:D="DAV:"/>',
        )
        after_empty, after_empty_imm = await _fetch_acl_aces(wire, "/cal/")
        pf_empty = await wire.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "0"},
            body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>',
        )
        empty_flags = [
            ace.find("{DAV:}protected") is not None
            for ace in ET.fromstring(pf_empty.body).iter("{DAV:}ace")
        ]
        assert (
            evaluate_raw(
                "acl_protected_ace_conflict",
                policy=spec_policy,
                before={"acl_aces": before, "immutable_aces": before_imm},
                operation={"kind": "preserve_protected", "requested_aces": []},
                response={"status": empty_resp.status},
                after={
                    "acl_aces": after_empty,
                    "immutable_aces": after_empty_imm,
                    "protected_before_mutable": empty_flags
                    == sorted(empty_flags, reverse=True),
                },
            )
            == []
        )

        # 2. RFC 3744 §8.1.3: denying owner href DAV:write conflicts with protected DAV:owner grant.
        conflict_resp = await wire.request(
            "ACL",
            "/cal/",
            headers=XML_HEADERS,
            body=(
                b'<D:acl xmlns:D="DAV:">'
                b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
                b"<D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace>"
                b"</D:acl>"
            ),
        )
        after_conflict, after_conflict_imm = await _fetch_acl_aces(wire, "/cal/")
        assert (
            evaluate_raw(
                "acl_protected_ace_conflict",
                policy=spec_policy,
                before={"acl_aces": after_empty, "immutable_aces": after_empty_imm},
                operation={"kind": "conflict_rejected"},
                response={"status": conflict_resp.status, "body": conflict_resp.body},
                after={
                    "acl_aces": after_conflict,
                    "immutable_aces": after_conflict_imm,
                },
            )
            == []
        )

        # 3. Non-conflicting grant for bob succeeds and keeps protected ACE first in raw ACL order.
        bob_read = (
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
            b"</D:acl>"
        )
        ok_resp = await wire.request("ACL", "/cal/", headers=XML_HEADERS, body=bob_read)
        after_ok, after_ok_imm = await _fetch_acl_aces(wire, "/cal/")
        pf_ok = await wire.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "0"},
            body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>',
        )
        ok_flags = [
            ace.find("{DAV:}protected") is not None
            for ace in ET.fromstring(pf_ok.body).iter("{DAV:}ace")
        ]
        assert ok_flags == [True, False]
        assert (
            evaluate_raw(
                "acl_protected_ace_conflict",
                policy=spec_policy,
                before={"acl_aces": after_empty, "immutable_aces": after_empty_imm},
                operation={
                    "kind": "non_conflicting_accepted",
                    "requested_aces": [
                        {
                            "principal": "/principals/bob/",
                            "invert": False,
                            "action": "grant",
                            "privileges": ["{DAV:}read"],
                        }
                    ],
                },
                response={"status": ok_resp.status},
                after={
                    "acl_aces": after_ok,
                    "immutable_aces": after_ok_imm,
                    "protected_before_mutable": ok_flags
                    == sorted(ok_flags, reverse=True),
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-ACL-024")
async def test_i_acl_024_foreign_extensions_ignored_and_unknown_dav_rejected(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-024: ACL ignores foreign-namespace extensions and rejects unknown DAV: elements."""
    ext_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:" xmlns:X="urn:example:ext">'
        b"<X:ignored-top><D:ace/></X:ignored-top>"
        b"<D:ace>"
        b"<X:note>custom</X:note>"
        b"<D:principal><X:p/><D:href>/principals/user/</D:href></D:principal>"
        b"<D:grant><X:g/><D:privilege><D:all><X:empty-ext/></D:all></D:privilege></D:grant>"
        b"</D:ace>"
        b"<D:ace>"
        b"<D:invert><X:inv/><D:principal><D:all><X:a-ext/></D:all></D:principal></D:invert>"
        b"<D:deny><X:d/><D:privilege><D:read><X:r-ext/></D:read></D:privilege></D:deny>"
        b"</D:ace>"
        b"</D:acl>"
    )
    expected = [
        {
            "principal": "/principals/user/",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
        },
        {
            "principal": "all",
            "invert": True,
            "action": "deny",
            "privileges": ["{DAV:}read"],
        },
    ]
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
    ok_resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=ext_acl)
    after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
    assert (
        evaluate_raw(
            "acl_xml_ignore_extensions",
            policy=spec_policy,
            before={"acl_aces": before, "immutable_aces": before_imm},
            operation={
                "kind": "foreign_extension_ignored",
                "requested_aces": expected,
            },
            response={"status": ok_resp.status},
            after={"acl_aces": after, "immutable_aces": after_imm},
        )
        == []
    )

    bad_dav_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:bogus/><D:principal><D:all/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    bad_resp = await bridge.request(
        "ACL", "/cal/", headers=XML_HEADERS, body=bad_dav_acl
    )
    after_bad, after_bad_imm = await _fetch_acl_aces(bridge, "/cal/")
    assert (
        evaluate_raw(
            "acl_xml_ignore_extensions",
            policy=spec_policy,
            before={"acl_aces": after, "immutable_aces": after_imm},
            operation={"kind": "unknown_dav_rejected"},
            response={"status": bad_resp.status},
            after={"acl_aces": after_bad, "immutable_aces": after_bad_imm},
        )
        == []
    )
