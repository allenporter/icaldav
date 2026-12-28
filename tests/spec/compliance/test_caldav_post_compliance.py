"""Live wire compliance suite for `I-POST-001` (RFC 4918 §9.5, §7 & RFC 3744 §3.9)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Mapping
from pathlib import Path

import pytest
from aiohttp import web

from icaldav.protocol import CALSERVER, CalServerProp
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, PrincipalInfo
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    HttpHeader,
    qname,
)
from icaldav.webdav.server.auth import dict_basic_verifier
from icaldav.webdav.server.router import WebDavRouter
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.memory_sidecars import MemoryAclStore
from icaldav.webdav.store.types import CollectionPath

from ..caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import ICS_HEADERS, XML_HEADERS, make_ics

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)
_BOB = PrincipalInfo(
    user_id="bob",
    principal_path="/principals/bob/",
    calendar_home_path="/",
    email="mailto:bob@example.com",
    display_name="Bob",
)
_STRICT_AUTH = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({"alice": "secret", "bob": "pw"}),
    allow_anonymous=False,
    require_tls_for_basic=False,
)
_ALICE_AUTH = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}
_BOB_AUTH = {"Authorization": "Basic Ym9iOnB3"}

_PROPFIND_ADD_MEMBER = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:add-member/></D:prop></D:propfind>'
)
_PROPFIND_ALLPROP = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)
_PROPFIND_ALLPROP_INCLUDE = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/>'
    b"<D:include><D:add-member/></D:include></D:propfind>"
)
_PROPFIND_PROPNAME = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
)
_PROPFIND_SYNC_AND_CTAG = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:" xmlns:CS="http://calendarserver.org/ns/">'
    b"<D:prop><D:sync-token/><CS:getctag/></D:prop></D:propfind>"
)
_PROPPATCH_SET_ADD_MEMBER = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
    b"<D:add-member><D:href>/elsewhere/</D:href></D:add-member>"
    b"</D:prop></D:set></D:propertyupdate>"
)
_PROPPATCH_REMOVE_ADD_MEMBER = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop>'
    b"<D:add-member/></D:prop></D:remove></D:propertyupdate>"
)
_LOCK_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>'
    b"<D:locktype><D:write/></D:locktype></D:lockinfo>"
)
_ACL_PARENT_BIND_ONLY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl xmlns:D="DAV:">'
    b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:bind/></D:privilege></D:grant></D:ace>"
    b"</D:acl>"
)
_ACL_READ_WRITE_NO_BIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl xmlns:D="DAV:">'
    b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:read/></D:privilege>"
    b"<D:privilege><D:write-content/></D:privilege></D:grant></D:ace>"
    b"</D:acl>"
)


def _prop_200(xml_bytes: bytes, tag: str) -> tuple[bool, str]:
    ms = parse_multistatus_verbatim(xml_bytes)
    for ps in ms.entries[0].propstats:
        if parse_http_status_code(ps.status) == 200:
            found = ps.props_by_tag(tag)
            if found:
                return True, found[0].text
    return False, ""


def _add_member_href_200(xml_bytes: bytes) -> tuple[bool, str]:
    ms = parse_multistatus_verbatim(xml_bytes)
    for ps in ms.entries[0].propstats:
        if parse_http_status_code(ps.status) == 200:
            found = ps.props_by_tag(qname(DAV, DavProp.ADD_MEMBER))
            if found:
                elem = ET.fromstring(found[0].xml)
                return True, (elem.findtext(qname(DAV, "href")) or "")
    return False, ""


async def _fetch_sync_and_ctag(
    bridge: CalDavWireBridge,
    coll_path: str,
) -> tuple[str | None, str | None]:
    pf = await bridge.request(
        "PROPFIND",
        coll_path,
        headers={"Depth": "0", **XML_HEADERS},
        body=_PROPFIND_SYNC_AND_CTAG,
    )
    assert pf.status == 207
    _, sync_tok = _prop_200(pf.body, qname(DAV, DavProp.SYNC_TOKEN))
    _, ctag = _prop_200(pf.body, qname(CALSERVER, CalServerProp.GETCTAG))
    return (sync_tok or None), (ctag or None)


async def _member_count(
    bridge: CalDavWireBridge,
    coll_path: str,
    *,
    headers: Mapping[str, str] | None = None,
) -> int:
    req_headers = {"Depth": "1", **XML_HEADERS, **(headers or {})}
    pf = await bridge.request(
        "PROPFIND", coll_path, headers=req_headers, body=_PROPFIND_SYNC_AND_CTAG
    )
    assert pf.status == 207
    return len(parse_multistatus_verbatim(pf.body).entries) - 1


def _open_store(backend: StoreBackend, tmp_path: Path) -> CalendarStore:
    if backend == "memory":
        return MemoryStore()
    return SQLiteStore(str(tmp_path / "post_bp.db"))


@pytest.mark.spec_invariant("I-POST-001")
@pytest.mark.parametrize("backend", ["memory", "sqlite"])
@pytest.mark.parametrize(
    ("create_method", "coll_path"),
    [("MKCALENDAR", "/cal-post-disc/"), ("MKCOL", "/ord-post-disc/")],
    ids=["calendar", "ordinary"],
)
@pytest.mark.parametrize(
    "patch_body",
    [_PROPPATCH_SET_ADD_MEMBER, _PROPPATCH_REMOVE_ADD_MEMBER],
    ids=["set", "remove"],
)
async def test_i_post_001_discovery_allprop_include_allow_and_proppatch(
    spec_policy: PolicyConfig,
    backend: StoreBackend,
    create_method: str,
    coll_path: str,
    patch_body: bytes,
) -> None:
    """I-POST-001: collections expose protected DAV:add-member excluded from allprop and advertise POST."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request(create_method, coll_path)).status == 201
        pf_prop = await bridge.request(
            "PROPFIND",
            coll_path,
            headers={"Depth": "0", **XML_HEADERS},
            body=_PROPFIND_ADD_MEMBER,
        )
        in_prop, add_href = _add_member_href_200(pf_prop.body)
        assert in_prop is True

        pf_all = await bridge.request(
            "PROPFIND",
            coll_path,
            headers={"Depth": "0", **XML_HEADERS},
            body=_PROPFIND_ALLPROP,
        )
        in_allprop, _ = _add_member_href_200(pf_all.body)

        pf_inc = await bridge.request(
            "PROPFIND",
            coll_path,
            headers={"Depth": "0", **XML_HEADERS},
            body=_PROPFIND_ALLPROP_INCLUDE,
        )
        in_inc, inc_href = _add_member_href_200(pf_inc.body)
        assert in_inc is True and inc_href == coll_path

        pf_names = await bridge.request(
            "PROPFIND",
            coll_path,
            headers={"Depth": "0", **XML_HEADERS},
            body=_PROPFIND_PROPNAME,
        )
        assert _prop_200(pf_names.body, qname(DAV, DavProp.ADD_MEMBER))[0] is True

        opts = await bridge.request("OPTIONS", coll_path)
        assert "POST" in (opts.header(HttpHeader.ALLOW) or "")
        get_coll = await bridge.request("GET", coll_path)
        allow_header = get_coll.header(HttpHeader.ALLOW) or ""

        patch = await bridge.request(
            "PROPPATCH", coll_path, headers=XML_HEADERS, body=patch_body
        )
        assert patch.status == 207
        ps = parse_multistatus_verbatim(patch.body).entries[0].propstats[0]
        err_xml = ps.errors[0] if ps.errors else ""

        assert (
            evaluate_raw(
                "post_add_member_semantics",
                policy=spec_policy,
                operation={"kind": "discover_add_member", "collection_uri": coll_path},
                response={
                    "propfind_prop_href": add_href,
                    "in_allprop": in_allprop,
                    "allow_header": allow_header,
                    "proppatch_status": parse_http_status_code(ps.status) or 0,
                    "proppatch_error_xml": err_xml,
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-POST-001")
@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_i_post_001_create_calendar_member_advances_sync_token_and_ctag(
    spec_policy: PolicyConfig,
    backend: StoreBackend,
) -> None:
    """I-POST-001: calendar POST returns 201, .ics Location, matching ETag, and advances sync-token/getctag."""
    payload = make_ics("post-1@example.com", "Posted Event")
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal-post-create/")).status == 201
        tok_before, ctag_before = await _fetch_sync_and_ctag(
            bridge, "/cal-post-create/"
        )
        created = await bridge.request(
            "POST", "/cal-post-create/", headers=ICS_HEADERS, body=payload
        )
        location = created.header(HttpHeader.LOCATION) or ""
        assert location.endswith(".ics")
        fetched = await bridge.request("GET", location)
        tok_after, ctag_after = await _fetch_sync_and_ctag(bridge, "/cal-post-create/")
        assert ctag_before is not None and ctag_after is not None
        assert ctag_before != ctag_after

        assert (
            evaluate_raw(
                "post_add_member_semantics",
                policy=spec_policy,
                operation={
                    "kind": "post_create_member",
                    "collection_uri": "/cal-post-create/",
                    "expected_body": payload.decode("utf-8"),
                    "expects_sync_token": True,
                },
                response={
                    "status": created.status,
                    "location": location,
                    "etag": created.header(HttpHeader.ETAG) or "",
                },
                after={
                    "get_status": fetched.status,
                    "get_body": fetched.body.decode("utf-8"),
                    "get_etag": fetched.header(HttpHeader.ETAG) or "",
                    "sync_token_before": tok_before or "",
                    "sync_token_after": tok_after or "",
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-POST-001")
@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_i_post_001_create_ordinary_member_stores_bytes(
    spec_policy: PolicyConfig,
    backend: StoreBackend,
) -> None:
    """I-POST-001: ordinary collection POST stores arbitrary bytes with bare UUID Location and ETag."""
    payload = b"hello webdav post"
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCOL", "/ord-post-create/")).status == 201
        created = await bridge.request(
            "POST",
            "/ord-post-create/",
            headers={"Content-Type": "text/plain; charset=utf-8"},
            body=payload,
        )
        location = created.header(HttpHeader.LOCATION) or ""
        assert location and not location.endswith(".ics")
        fetched = await bridge.request("GET", location)

        assert (
            evaluate_raw(
                "post_add_member_semantics",
                policy=spec_policy,
                operation={
                    "kind": "post_create_member",
                    "collection_uri": "/ord-post-create/",
                    "expected_body": payload.decode("utf-8"),
                    "expects_sync_token": False,
                },
                response={
                    "status": created.status,
                    "location": location,
                    "etag": created.header(HttpHeader.ETAG) or "",
                },
                after={
                    "get_status": fetched.status,
                    "get_body": fetched.body.decode("utf-8"),
                    "get_etag": fetched.header(HttpHeader.ETAG) or "",
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-POST-001")
@pytest.mark.parametrize("backend", ["memory", "sqlite"])
@pytest.mark.parametrize(
    ("create_method", "parent_path", "lock_depth", "hdrs", "body"),
    [
        (
            "MKCALENDAR",
            "/locked-cal/",
            "0",
            ICS_HEADERS,
            make_ics("pl-0", "Locked 0"),
        ),
        (
            "MKCALENDAR",
            "/locked-inf/",
            "infinity",
            ICS_HEADERS,
            make_ics("pl-inf", "Locked Inf"),
        ),
        (
            "MKCOL",
            "/locked-ord/",
            "0",
            {"Content-Type": "text/plain"},
            b"locked ord",
        ),
    ],
    ids=["cal-depth-0", "cal-depth-inf", "ord-depth-0"],
)
async def test_i_post_001_locked_collection_blocks_post_and_allows_with_token(
    spec_policy: PolicyConfig,
    backend: StoreBackend,
    create_method: str,
    parent_path: str,
    lock_depth: str,
    hdrs: dict[str, str],
    body: bytes,
) -> None:
    """I-POST-001: direct Depth:0 and Depth:infinity write locks block POST with 423."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request(create_method, parent_path)).status == 201
        lock_resp = await bridge.request(
            "LOCK",
            parent_path,
            headers={"Depth": lock_depth, **XML_HEADERS},
            body=_LOCK_BODY,
        )
        assert lock_resp.status == 200
        token = lock_resp.header(HttpHeader.LOCK_TOKEN)
        assert token is not None
        before_count = await _member_count(bridge, parent_path)

        blocked = await bridge.request("POST", parent_path, headers=hdrs, body=body)
        after_count = await _member_count(bridge, parent_path)
        assert (
            evaluate_raw(
                "post_add_member_semantics",
                policy=spec_policy,
                operation={
                    "kind": "post_locked_or_acl",
                    "scenario": "locked_no_token",
                },
                response={
                    "status": blocked.status,
                    "body": blocked.body.decode("utf-8"),
                },
                after={
                    "member_count_before": before_count,
                    "member_count_after": after_count,
                },
            )
            == []
        )

        allowed = await bridge.request(
            "POST", parent_path, headers={**hdrs, "If": f"({token})"}, body=body
        )
        assert allowed.status == 201


@pytest.mark.spec_invariant("I-POST-001")
@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_i_post_001_ancestor_infinity_lock_blocks_child_post(
    spec_policy: PolicyConfig,
    backend: StoreBackend,
) -> None:
    """I-POST-001: ancestor Depth:infinity lock blocks POST on child collection until token supplied."""
    hdrs = {"Content-Type": "text/plain"}
    body = b"locked child"
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCOL", "/locked-anc/")).status == 201
        assert (await bridge.request("MKCOL", "/locked-anc/child/")).status == 201
        lock_resp = await bridge.request(
            "LOCK",
            "/locked-anc/",
            headers={"Depth": "infinity", **XML_HEADERS},
            body=_LOCK_BODY,
        )
        assert lock_resp.status == 200
        token = lock_resp.header(HttpHeader.LOCK_TOKEN)
        assert token is not None
        before_count = await _member_count(bridge, "/locked-anc/child/")
        blocked = await bridge.request(
            "POST", "/locked-anc/child/", headers=hdrs, body=body
        )
        assert (
            evaluate_raw(
                "post_add_member_semantics",
                policy=spec_policy,
                operation={
                    "kind": "post_locked_or_acl",
                    "scenario": "locked_no_token",
                },
                response={
                    "status": blocked.status,
                    "body": blocked.body.decode("utf-8"),
                },
                after={
                    "member_count_before": before_count,
                    "member_count_after": await _member_count(
                        bridge, "/locked-anc/child/"
                    ),
                },
            )
            == []
        )
        allowed = await bridge.request(
            "POST",
            "/locked-anc/child/",
            headers={**hdrs, "If": f"({token})"},
            body=body,
        )
        assert allowed.status == 201


@pytest.mark.spec_invariant("I-POST-001")
async def test_i_post_001_acl_matrix_non_leak_and_non_creator_lock(
    spec_policy: PolicyConfig,
) -> None:
    """I-POST-001: full ACL matrix (401/403, bind-only 201, read+write-no-bind 403, slashless non-leak, non-creator lock 403)."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        store,
        principal_store=ps,
        auth=_STRICT_AUTH,
        owner_href=_ALICE.principal_path,
    )
    ics = make_ics("post-acl-1", "ACL Test")
    async with CalDavWireBridge(app=app) as bridge:
        assert (
            await bridge.request("MKCOL", "/home/", headers=_ALICE_AUTH)
        ).status == 201
        assert (
            await bridge.request("MKCALENDAR", "/home/private/", headers=_ALICE_AUTH)
        ).status == 201
        assert (
            await bridge.request("MKCALENDAR", "/bind-only/", headers=_ALICE_AUTH)
        ).status == 201
        assert (
            await bridge.request("MKCALENDAR", "/no-bind/", headers=_ALICE_AUTH)
        ).status == 201
        assert (
            await bridge.request(
                "ACL",
                "/bind-only/",
                headers={**_ALICE_AUTH, **XML_HEADERS},
                body=_ACL_PARENT_BIND_ONLY,
            )
        ).status == 200
        assert (
            await bridge.request(
                "ACL",
                "/no-bind/",
                headers={**_ALICE_AUTH, **XML_HEADERS},
                body=_ACL_READ_WRITE_NO_BIND,
            )
        ).status == 200
        before_count = await _member_count(
            bridge, "/home/private/", headers=_ALICE_AUTH
        )

        unauth = await bridge.request(
            "POST", "/home/private/", headers=ICS_HEADERS, body=ics
        )
        assert (
            evaluate_raw(
                "post_add_member_semantics",
                policy=spec_policy,
                operation={"kind": "post_locked_or_acl", "scenario": "unauthenticated"},
                response={"status": unauth.status},
                after={
                    "member_count_before": before_count,
                    "member_count_after": await _member_count(
                        bridge, "/home/private/", headers=_ALICE_AUTH
                    ),
                },
            )
            == []
        )

        # Unauthenticated/unauthorized POST on unsupported targets must enforce auth/ACL too.
        for path in ("/", "/principals/", "/principals/alice/", "/home/private/x.ics"):
            assert (await bridge.request("POST", path, body=b"x")).status == 401
            assert (
                await bridge.request("POST", path, headers=_BOB_AUTH, body=b"x")
            ).status == 403

        # Unauthorized POST on existing vs missing slashless and trailing-slash collections.
        denied = await bridge.request(
            "POST", "/home/private/", headers={**_BOB_AUTH, **ICS_HEADERS}, body=ics
        )
        assert (
            evaluate_raw(
                "post_add_member_semantics",
                policy=spec_policy,
                operation={"kind": "post_locked_or_acl", "scenario": "unauthorized"},
                response={
                    "status": denied.status,
                    "body": denied.body.decode("utf-8"),
                },
                after={
                    "member_count_before": before_count,
                    "member_count_after": await _member_count(
                        bridge, "/home/private/", headers=_ALICE_AUTH
                    ),
                },
            )
            == []
        )
        slashless_existing = await bridge.request(
            "POST", "/home/private", headers={**_BOB_AUTH, **ICS_HEADERS}, body=ics
        )
        slashless_missing = await bridge.request(
            "POST", "/home/missing", headers={**_BOB_AUTH, **ICS_HEADERS}, body=ics
        )
        assert slashless_existing.status == slashless_missing.status == 403
        assert slashless_existing.body == slashless_missing.body

        # Caller with DAV:read + DAV:write-content but no DAV:bind is denied.
        no_bind = await bridge.request(
            "POST", "/no-bind/", headers={**_BOB_AUTH, **ICS_HEADERS}, body=ics
        )
        assert (
            evaluate_raw(
                "post_add_member_semantics",
                policy=spec_policy,
                operation={"kind": "post_locked_or_acl", "scenario": "unauthorized"},
                response={
                    "status": no_bind.status,
                    "body": no_bind.body.decode("utf-8"),
                },
                after={
                    "member_count_before": 0,
                    "member_count_after": await _member_count(
                        bridge, "/no-bind/", headers=_ALICE_AUTH
                    ),
                },
            )
            == []
        )

        # Caller with DAV:bind on /home/ only (no read/bind on /home/private/) gets 404 on both slashless paths.
        assert (
            await bridge.request(
                "ACL",
                "/home/",
                headers={**_ALICE_AUTH, **XML_HEADERS},
                body=_ACL_PARENT_BIND_ONLY,
            )
        ).status == 200
        pb_existing = await bridge.request(
            "POST", "/home/private", headers={**_BOB_AUTH, **ICS_HEADERS}, body=ics
        )
        pb_missing = await bridge.request(
            "POST", "/home/missing", headers={**_BOB_AUTH, **ICS_HEADERS}, body=ics
        )
        assert pb_existing.status == pb_missing.status == 404

        # Non-owner with DAV:bind only can POST, and cannot use Alice's lock token.
        bind_ok = await bridge.request(
            "POST", "/bind-only/", headers={**_BOB_AUTH, **ICS_HEADERS}, body=ics
        )
        assert bind_ok.status == 201
        lock_resp = await bridge.request(
            "LOCK",
            "/bind-only/",
            headers={**_ALICE_AUTH, "Depth": "0", **XML_HEADERS},
            body=_LOCK_BODY,
        )
        assert lock_resp.status == 200
        alice_token = lock_resp.header(HttpHeader.LOCK_TOKEN)
        assert alice_token is not None
        non_creator = await bridge.request(
            "POST",
            "/bind-only/",
            headers={**_BOB_AUTH, **ICS_HEADERS, "If": f"({alice_token})"},
            body=make_ics("post-acl-2", "Stolen Token"),
        )
        assert non_creator.status == 403


@pytest.mark.spec_invariant("I-POST-001")
async def test_i_post_001_webdav_router_top_level_slashless_non_leak() -> None:
    """I-POST-001: WebDavRouter(allow_root_resources=True) hides top-level slashless collection existence."""
    ps = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    store = MemoryWebDavStore()
    await store.create_collection(CollectionPath(path="/private"))
    app = WebDavRouter(
        store,
        acl_store=MemoryAclStore(),
        principal_store=ps,
        auth=_STRICT_AUTH,
        owner_href="/principals/alice/",
        allow_root_resources=True,
    ).create_app()
    async with CalDavWireBridge(app=app) as bridge:
        existing = await bridge.request(
            "POST", "/private", headers=_BOB_AUTH, body=b"x"
        )
        missing = await bridge.request("POST", "/missing", headers=_BOB_AUTH, body=b"x")
        assert existing.status == missing.status == 403
        assert existing.body == missing.body


@pytest.mark.spec_invariant("I-POST-001")
@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_i_post_001_rejects_unsupported_and_unmapped_targets(
    spec_policy: PolicyConfig,
    backend: StoreBackend,
) -> None:
    """I-POST-001: leaf, /, /principals/*, and /.well-known/caldav return 405 without POST; unmapped returns 404."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal-rej/")).status == 201
        assert (
            await bridge.request(
                "PUT",
                "/cal-rej/item.ics",
                headers=ICS_HEADERS,
                body=make_ics("rej-1", "Item"),
            )
        ).status == 201

        for path in (
            "/cal-rej/item.ics",
            "/",
            "/principals/",
            "/principals/user/",
        ):
            resp = await bridge.request("POST", path, headers=ICS_HEADERS, body=b"x")
            assert (
                evaluate_raw(
                    "post_add_member_semantics",
                    policy=spec_policy,
                    operation={
                        "kind": "post_rejected_target",
                        "target_kind": "unsupported_target",
                    },
                    response={
                        "status": resp.status,
                        "allow_header": resp.header(HttpHeader.ALLOW) or "",
                    },
                )
                == []
            ), path
            pf = await bridge.request(
                "PROPFIND",
                path,
                headers={"Depth": "0", **XML_HEADERS},
                body=_PROPFIND_ADD_MEMBER,
            )
            assert _add_member_href_200(pf.body)[0] is False, path

        wk_resp = await bridge.request(
            "POST", "/.well-known/caldav", headers=ICS_HEADERS, body=b"x"
        )
        assert (
            evaluate_raw(
                "post_add_member_semantics",
                policy=spec_policy,
                operation={
                    "kind": "post_rejected_target",
                    "target_kind": "unsupported_target",
                },
                response={
                    "status": wk_resp.status,
                    "allow_header": wk_resp.header(HttpHeader.ALLOW) or "",
                },
            )
            == []
        )

        for missing in ("/missing-post/", "/missing-post", "/cal-rej/missing.ics"):
            resp = await bridge.request("POST", missing, headers=ICS_HEADERS, body=b"x")
            assert (
                evaluate_raw(
                    "post_add_member_semantics",
                    policy=spec_policy,
                    operation={
                        "kind": "post_rejected_target",
                        "target_kind": "unmapped_collection",
                    },
                    response={"status": resp.status},
                )
                == []
            ), missing


@pytest.mark.spec_invariant("I-POST-001")
@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_i_post_001_base_path_and_percent_encoded_collection(
    spec_policy: PolicyConfig,
    backend: StoreBackend,
    tmp_path: Path,
) -> None:
    """I-POST-001: base_path-mounted percent-encoded collection emits matching DAV:add-member and Location."""
    sub_store = _open_store(backend, tmp_path)
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    sub_app = create_app(
        sub_store,
        principal_store=ps,
        default_user="alice",
        owner_href=_ALICE.principal_path,
        base_path="/dav",
    )
    root_app = web.Application()
    root_app.add_subapp("/dav", sub_app)
    payload = make_ics("post-bp-1", "Mounted Event")
    async with CalDavWireBridge(app=root_app) as bridge:
        assert (await bridge.request("MKCALENDAR", "/dav/my%20cal/")).status == 201
        pf = await bridge.request(
            "PROPFIND",
            "/dav/my%20cal/",
            headers={"Depth": "0", **XML_HEADERS},
            body=_PROPFIND_ADD_MEMBER,
        )
        in_prop, add_href = _add_member_href_200(pf.body)
        assert in_prop is True and add_href == "/dav/my%20cal/"
        tok_before, _ = await _fetch_sync_and_ctag(bridge, add_href)
        created = await bridge.request(
            "POST", add_href, headers=ICS_HEADERS, body=payload
        )
        location = created.header(HttpHeader.LOCATION) or ""
        assert location.startswith("/dav/my%20cal/")
        fetched = await bridge.request("GET", location)
        tok_after, _ = await _fetch_sync_and_ctag(bridge, add_href)
        assert (
            evaluate_raw(
                "post_add_member_semantics",
                policy=spec_policy,
                operation={
                    "kind": "post_create_member",
                    "collection_uri": "/dav/my%20cal/",
                    "expected_body": payload.decode("utf-8"),
                    "expects_sync_token": True,
                },
                response={
                    "status": created.status,
                    "location": location,
                    "etag": created.header(HttpHeader.ETAG) or "",
                },
                after={
                    "get_status": fetched.status,
                    "get_body": fetched.body.decode("utf-8"),
                    "get_etag": fetched.header(HttpHeader.ETAG) or "",
                    "sync_token_before": tok_before or "",
                    "sync_token_after": tok_after or "",
                },
            )
            == []
        )
