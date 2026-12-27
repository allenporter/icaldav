"""Live wire compliance suite for `I-LOCK-003` .. `I-LOCK-004` (RFC 4918 Lock Enforcement & If Header).

Runs clean-room RFC 4918 write-lock enforcement, `If` header evaluation, collection `Depth` locks,
and `DELETE`/`COPY`/`MOVE` lock lifecycle invariants against `CalDavRouter` over real HTTP via
the zero-fixup `CalDavWireBridge`.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import quote, unquote

import pytest

from .caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from .invariant_registry import evaluate_raw
from .invariant_schema import InvariantExample, load_all_invariants
from .oracle_policy import (
    ICALDAV_SERVER_POLICY,
    PolicyConfig,
)
from .wire_helpers import (
    ICS_HEADERS,
    XML_HEADERS,
    extract_dav_error_tag,
    extract_props_and_statuses,
    make_ics,
    require_http_status_code,
    user_headers,
)

_LOCKDISCOVERY_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>'
)

_DEAD_PROPPATCH = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:spec">'
    b"<D:set><D:prop><X:note>updated</X:note></D:prop></D:set>"
    b"</D:propertyupdate>"
)

_GRANT_BOB_WRITE_CONTENT_ACL = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl xmlns:D="DAV:">'
    b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:write-content/></D:privilege></D:grant></D:ace>"
    b"</D:acl>"
)


def _policy_compatible(policy_modes: dict[str, str]) -> bool:
    return all(
        getattr(ICALDAV_SERVER_POLICY, mode).value == opt
        for mode, opt in policy_modes.items()
    )


def _i_lock_003_if_header_params() -> list[Any]:
    inv = next(i for i in load_all_invariants() if i.id == "I-LOCK-003")
    params: list[Any] = []
    for ex in inv.positive_examples:
        if (ex.operation or {}).get("kind") != "if_header_eval":
            continue
        if not _policy_compatible(ex.policy_modes):
            continue
        params.append(pytest.param(ex, id=ex.name))
    return params


def _substitute_placeholders(text: str, mapping: dict[str, str]) -> str:
    if not mapping:
        return text
    pattern = re.compile(
        "|".join(re.escape(key) for key in sorted(mapping, key=len, reverse=True))
    )
    return pattern.sub(lambda match: mapping[match.group(0)], text)


def _parent_collection(path: str) -> str:
    return "/" + path.lstrip("/").split("/", 1)[0] + "/"


async def _provision_if_resources(
    bridge: CalDavWireBridge,
    spec_resources: dict[str, dict[str, Any]],
) -> tuple[
    set[str],
    dict[str, str],
    dict[str, str],
    dict[str, dict[str, Any]],
    dict[str, str],
]:
    created_colls: set[str] = set()
    etag_map: dict[str, str] = {}
    token_map: dict[str, str] = {}
    real_resources: dict[str, dict[str, Any]] = {}
    uids_by_path: dict[str, str] = {}

    for idx, (path, spec) in enumerate(spec_resources.items()):
        coll = _parent_collection(path)
        if coll not in created_colls:
            assert (await bridge.request("MKCALENDAR", coll)).status == 201
            created_colls.add(coll)
        if not spec.get("exists"):
            real_resources[path] = {"exists": False}
            continue
        uid = f"if-json-{idx}"
        wire_path = quote(path, safe="/")
        put_resp = await bridge.request(
            "PUT",
            wire_path,
            headers=ICS_HEADERS,
            body=make_ics(uid, f"If JSON {idx}"),
        )
        assert put_resp.status == 201
        real_etag = put_resp.header("ETag")
        assert real_etag is not None
        uids_by_path[path] = uid
        if "etag" in spec:
            placeholder_etag = spec["etag"]
            assert placeholder_etag not in etag_map, f"Duplicate {placeholder_etag!r}"
            etag_map[placeholder_etag] = real_etag
        placeholder_tokens = list(spec.get("tokens") or [])
        scope = "exclusive" if len(placeholder_tokens) == 1 else "shared"
        real_tokens: list[str] = []
        for placeholder_tok in placeholder_tokens:
            lock_resp = await bridge.request(
                "LOCK",
                wire_path,
                headers={**XML_HEADERS, "Depth": "0"},
                body=_lock_body(scope),
            )
            assert lock_resp.status == 200
            tok_hdr = lock_resp.header("Lock-Token")
            assert tok_hdr is not None
            real_tok = tok_hdr[1:-1]
            assert placeholder_tok not in token_map, f"Duplicate {placeholder_tok!r}"
            token_map[placeholder_tok] = real_tok
            real_tokens.append(real_tok)
        real_resources[path] = {
            "exists": True,
            "etag": real_etag,
            "tokens": real_tokens,
        }
    return created_colls, etag_map, token_map, real_resources, uids_by_path


async def _lock_path(
    bridge: CalDavWireBridge,
    path: str,
    *,
    scope: str,
    depth: str,
    user: str | None,
) -> tuple[str, str]:
    resp = await bridge.request(
        "LOCK",
        path,
        headers={**user_headers(user, xml=True), "Depth": depth},
        body=_lock_body(scope),
    )
    assert resp.status == 200
    tok_hdr = resp.header("Lock-Token")
    assert tok_hdr is not None
    return tok_hdr, tok_hdr[1:-1]


async def _setup_alice_bob_resource(
    multi_user_bridge: CalDavWireBridge, uid: str
) -> tuple[bytes, bytes]:
    """Create `/cal/ev.ics` owned by `alice` and grant `bob` `DAV:write-content`."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    ics_v1 = make_ics(uid, "V1")
    ics_v2 = make_ics(uid, "V2")
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=ics_v1,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/ev.ics",
            headers=user_headers("alice", xml=True),
            body=_GRANT_BOB_WRITE_CONTENT_ACL,
        )
    ).status in (200, 204)
    return ics_v1, ics_v2


async def _ensure_if_target(
    bridge: CalDavWireBridge,
    request_uri: str,
    decoded_req_uri: str,
    created_colls: set[str],
    real_resources: dict[str, dict[str, Any]],
    uids_by_path: dict[str, str],
) -> str:
    req_coll = _parent_collection(decoded_req_uri)
    if req_coll not in created_colls:
        assert (await bridge.request("MKCALENDAR", req_coll)).status == 201
    if decoded_req_uri not in real_resources:
        uid = "if-json-target"
        assert (
            await bridge.request(
                "PUT",
                request_uri,
                headers=ICS_HEADERS,
                body=make_ics(uid, "Target"),
            )
        ).status == 201
        uids_by_path[decoded_req_uri] = uid
    return uids_by_path.get(decoded_req_uri, "if-json-target")


def _render_if_operation(
    op: dict[str, Any], etag_map: dict[str, str], token_map: dict[str, str]
) -> tuple[dict[str, Any], list[str]]:
    replacements = {**token_map, **etag_map}
    rendered_op = dict(op)
    if "if_headers" in op:
        rendered_headers = [
            _substitute_placeholders(h, replacements) for h in op["if_headers"]
        ]
        rendered_op["if_headers"] = rendered_headers
    else:
        rendered_headers = [_substitute_placeholders(op["if_header"], replacements)]
        rendered_op["if_header"] = rendered_headers[0]
    if "expected_submitted_tokens" in op:
        rendered_op["expected_submitted_tokens"] = [
            token_map.get(tok, tok) for tok in op["expected_submitted_tokens"]
        ]
    return rendered_op, rendered_headers


def _lock_body(scope: str = "exclusive") -> bytes:
    """Build a minimal RFC 4918 `<DAV:lockinfo>` XML payload."""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:lockinfo xmlns:D="DAV:">'
        f"<D:lockscope><D:{scope}/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype>"
        "</D:lockinfo>"
    ).encode()


async def _active_lock_tokens(bridge: CalDavWireBridge, path: str) -> list[str]:
    """Query `DAV:lockdiscovery` on `path` and return all `<DAV:locktoken><DAV:href>` URIs."""
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={**XML_HEADERS, "Depth": "0"},
        body=_LOCKDISCOVERY_PROPFIND,
    )
    assert resp.status == 207
    _, xml_by_tag = extract_props_and_statuses(resp.body)
    root = ET.fromstring(xml_by_tag["{DAV:}lockdiscovery"])
    return [el.text for el in root.findall(".//{DAV:}locktoken/{DAV:}href") if el.text]


async def test_control_unlocked_put_and_copy_succeed(bridge: CalDavWireBridge) -> None:
    """Passing control: unlocked PUT and cross-calendar COPY succeed normally."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal2/")).status == 201
    ics = make_ics("lock-enf-ctrl-1", "Unlocked Event")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201
    copy_resp = await bridge.request(
        "COPY", "/cal/ev.ics", headers={"Destination": "/cal2/ev-copy.ics"}
    )
    assert copy_resp.status == 201


@pytest.mark.spec_invariant("I-LOCK-003")
async def test_i_lock_003_put_proppatch_delete_blocked_without_token_and_allowed_with_token(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-003: PUT/PROPPATCH/DELETE on locked resource fail with 423 without token, succeed with If."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics_v1 = make_ics("lock-enf-1", "V1")
    ics_v2 = make_ics("lock-enf-1", "V2")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v1)
    ).status == 201

    lock_resp = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock_resp.status == 200
    tok_hdr = lock_resp.header("Lock-Token")
    assert tok_hdr is not None
    tok_uri = tok_hdr[1:-1]
    before = {"lock_tokens": {"/cal/ev.ics": tok_uri}, "lock_creators": {}}

    # GET succeeds without token
    get_resp = await bridge.request("GET", "/cal/ev.ics")
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "GET",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [],
            },
            response={"status": get_resp.status},
        )
        == []
    )

    # PUT without token -> 423 + lock-token-submitted
    put_no_tok = await bridge.request(
        "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v2
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "PUT",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [],
            },
            response={
                "status": put_no_tok.status,
                "body_xml": put_no_tok.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    # PROPPATCH without token -> 423
    pp_no_tok = await bridge.request(
        "PROPPATCH", "/cal/ev.ics", headers=XML_HEADERS, body=_DEAD_PROPPATCH
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "PROPPATCH",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [],
            },
            response={
                "status": pp_no_tok.status,
                "body_xml": pp_no_tok.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    # PUT with If: (<token>) -> 204
    put_ok = await bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, "If": f"({tok_hdr})"},
        body=ics_v2,
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "PUT",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [tok_uri],
            },
            response={"status": put_ok.status},
        )
        == []
    )

    # DELETE without token -> 423 + lock-token-submitted
    del_no_tok = await bridge.request("DELETE", "/cal/ev.ics")
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "DELETE",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [],
            },
            response={
                "status": del_no_tok.status,
                "body_xml": del_no_tok.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    # DELETE with If: (<token>) -> 204
    del_ok = await bridge.request(
        "DELETE", "/cal/ev.ics", headers={"If": f"({tok_hdr})"}
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "DELETE",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [tok_uri],
            },
            response={"status": del_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-003")
async def test_i_lock_003_non_creator_cannot_use_creators_lock_token(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-003: Non-creator with DAV:write-content still cannot use creator's token (§6.4)."""
    ics_v1, ics_v2 = await _setup_alice_bob_resource(
        multi_user_bridge, "lock-creator-1"
    )
    # Confirm bob passes ACL write checks before locking so 403 below proves §6.4 creator enforcement.
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**ICS_HEADERS, **user_headers("bob")},
            body=ics_v2,
        )
    ).status == 204

    tok_hdr, tok_uri = await _lock_path(
        multi_user_bridge, "/cal/ev.ics", scope="exclusive", depth="0", user="alice"
    )

    bob_put = await multi_user_bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, **user_headers("bob"), "If": f"({tok_hdr})"},
        body=ics_v1,
    )
    assert extract_dav_error_tag(bob_put.body) != "{DAV:}need-privileges"
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before={
                "lock_tokens": {"/cal/ev.ics": tok_uri},
                "lock_creators": {"/cal/ev.ics": "alice"},
            },
            operation={
                "kind": "write_lock_enforcement",
                "method": "PUT",
                "affected_locked_resources": ["/cal/ev.ics"],
                "principal": "bob",
                "submitted_tokens": [tok_uri],
            },
            response={"status": bob_put.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-003")
async def test_i_lock_003_shared_locks_same_resource_creator_enforcement(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-003: Distinct shared locks on one resource allow own token and reject peer's (§6.2/§6.4)."""
    ics_v1, ics_v2 = await _setup_alice_bob_resource(
        multi_user_bridge, "lock-shared-same-1"
    )

    a_hdr, a_tok = await _lock_path(
        multi_user_bridge, "/cal/ev.ics", scope="shared", depth="0", user="alice"
    )
    b_hdr, b_tok = await _lock_path(
        multi_user_bridge, "/cal/ev.ics", scope="shared", depth="0", user="bob"
    )
    assert a_tok != b_tok
    before = {
        "locks": [
            {
                "root": "/cal/ev.ics",
                "depth": "0",
                "scope": "shared",
                "token": a_tok,
                "creator": "alice",
            },
            {
                "root": "/cal/ev.ics",
                "depth": "0",
                "scope": "shared",
                "token": b_tok,
                "creator": "bob",
            },
        ]
    }

    alice_ok = await multi_user_bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, **user_headers("alice"), "If": f"({a_hdr})"},
        body=ics_v2,
    )
    bob_ok = await multi_user_bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, **user_headers("bob"), "If": f"({b_hdr})"},
        body=ics_v1,
    )
    alice_with_bob = await multi_user_bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, **user_headers("alice"), "If": f"({b_hdr})"},
        body=ics_v2,
    )
    bob_with_alice = await multi_user_bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, **user_headers("bob"), "If": f"({a_hdr})"},
        body=ics_v2,
    )
    assert extract_dav_error_tag(alice_with_bob.body) != "{DAV:}need-privileges"
    assert extract_dav_error_tag(bob_with_alice.body) != "{DAV:}need-privileges"

    for principal, tok, status in (
        ("alice", a_tok, alice_ok.status),
        ("bob", b_tok, bob_ok.status),
        ("alice", b_tok, alice_with_bob.status),
        ("bob", a_tok, bob_with_alice.status),
    ):
        assert (
            evaluate_raw(
                "lock_enforcement_and_if_header",
                policy=spec_policy,
                before=before,
                operation={
                    "kind": "write_lock_enforcement",
                    "method": "PUT",
                    "affected_locked_resources": ["/cal/ev.ics"],
                    "principal": principal,
                    "submitted_tokens": [tok],
                },
                response={"status": status},
            )
            == []
        )


@pytest.mark.spec_invariant("I-LOCK-003")
async def test_i_lock_003_shared_locks_nested_collection_and_member_scopes(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-003: Nested shared locks require covering collection lock created by caller."""
    ics_v1, ics_v2 = await _setup_alice_bob_resource(
        multi_user_bridge, "lock-shared-nested-1"
    )

    a_hdr, a_tok = await _lock_path(
        multi_user_bridge, "/cal/", scope="shared", depth="infinity", user="alice"
    )
    b_hdr, b_tok = await _lock_path(
        multi_user_bridge, "/cal/ev.ics", scope="shared", depth="0", user="bob"
    )
    before = {
        "locks": [
            {
                "root": "/cal/",
                "depth": "infinity",
                "scope": "shared",
                "token": a_tok,
                "creator": "alice",
            },
            {
                "root": "/cal/ev.ics",
                "depth": "0",
                "scope": "shared",
                "token": b_tok,
                "creator": "bob",
            },
        ]
    }

    alice_ok = await multi_user_bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, **user_headers("alice"), "If": f"({a_hdr})"},
        body=ics_v2,
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "PUT",
                "affected_locked_resources": ["/cal/ev.ics"],
                "principal": "alice",
                "submitted_tokens": [a_tok],
            },
            response={"status": alice_ok.status},
        )
        == []
    )

    bob_member_only = await multi_user_bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, **user_headers("bob"), "If": f"({b_hdr})"},
        body=ics_v1,
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "PUT",
                "affected_locked_resources": ["/cal/ev.ics"],
                "principal": "bob",
                "submitted_tokens": [b_tok],
            },
            response={
                "status": bob_member_only.status,
                "body_xml": bob_member_only.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    bob_both = await multi_user_bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, **user_headers("bob"), "If": f"({a_hdr}) ({b_hdr})"},
        body=ics_v1,
    )
    assert extract_dav_error_tag(bob_both.body) != "{DAV:}need-privileges"
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "PUT",
                "affected_locked_resources": ["/cal/ev.ics"],
                "principal": "bob",
                "submitted_tokens": [a_tok, b_tok],
            },
            response={"status": bob_both.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-003")
@pytest.mark.parametrize("example", _i_lock_003_if_header_params())
async def test_i_lock_003_if_header_eval_json_examples(
    bridge: CalDavWireBridge,
    example: InvariantExample,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-003: Execute every policy-compatible `if_header_eval` JSON example over HTTP."""
    spec_resources = dict((example.before or {}).get("resources") or {})
    (
        created_colls,
        etag_map,
        token_map,
        real_resources,
        uids_by_path,
    ) = await _provision_if_resources(bridge, spec_resources)
    op = dict(example.operation or {})
    request_uri = str(op["request_uri"])
    decoded_req_uri = unquote(request_uri, errors="strict")
    req_uid = await _ensure_if_target(
        bridge,
        request_uri,
        decoded_req_uri,
        created_colls,
        real_resources,
        uids_by_path,
    )
    rendered_op, rendered_headers = _render_if_operation(op, etag_map, token_map)
    headers: list[tuple[str, str]] = [
        *ICS_HEADERS.items(),
        *[("If", hdr) for hdr in rendered_headers],
    ]
    resp = await bridge.request(
        "PUT",
        request_uri,
        headers=headers,
        body=make_ics(req_uid, "Updated"),
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before={"resources": real_resources},
            operation=rendered_op,
            response={
                "status": resp.status,
                "body_xml": resp.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-003")
async def test_i_lock_003_if_header_evaluation_and_precedence(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-003: False If returns 412; disjunction submits token even from false branch; mixed If returns 400."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics_v1 = make_ics("lock-if-1", "V1")
    ics_v2 = make_ics("lock-if-1", "V2")
    put_resp = await bridge.request(
        "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v1
    )
    assert put_resp.status == 201
    etag = put_resp.header("ETag")
    assert etag is not None

    lock_resp = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock_resp.status == 200
    tok_hdr = lock_resp.header("Lock-Token")
    assert tok_hdr is not None
    tok_uri = tok_hdr[1:-1]
    resources = {
        "/cal/ev.ics": {"exists": True, "etag": etag, "tokens": [tok_uri]},
    }

    # Wrong token in If -> 412 (not 423)
    wrong_if = "(<urn:uuid:99999999-9999-9999-9999-999999999999>)"
    r_412 = await bridge.request(
        "PUT", "/cal/ev.ics", headers={**ICS_HEADERS, "If": wrong_if}, body=ics_v2
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "kind": "if_header_eval",
                "request_uri": "/cal/ev.ics",
                "if_header": wrong_if,
            },
            response={"status": r_412.status},
        )
        == []
    )

    # Disjunction: first list false (wrong ETag) but submits token; second list (Not <DAV:no-lock>) true
    disj_if = f'({tok_hdr} ["wrong-etag"]) (Not <DAV:no-lock>)'
    r_ok = await bridge.request(
        "PUT", "/cal/ev.ics", headers={**ICS_HEADERS, "If": disj_if}, body=ics_v2
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "kind": "if_header_eval",
                "request_uri": "/cal/ev.ics",
                "if_header": disj_if,
                "expected_submitted_tokens": [tok_uri, "DAV:no-lock"],
            },
            response={"status": r_ok.status},
        )
        == []
    )

    # Mixed untagged and tagged lists -> 400
    mixed_if = f"({tok_hdr}) </cal/ev.ics> ([{etag}])"
    r_400 = await bridge.request(
        "PUT", "/cal/ev.ics", headers={**ICS_HEADERS, "If": mixed_if}, body=ics_v2
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "kind": "if_header_eval",
                "request_uri": "/cal/ev.ics",
                "if_header": mixed_if,
            },
            response={"status": r_400.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-004")
async def test_i_lock_004_collection_depth_0_vs_depth_infinity(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-004: Depth:0 allows existing member PUT but blocks new member PUT; Depth:infinity blocks both."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics_v1 = make_ics("lock-col-1", "V1")
    ics_v2 = make_ics("lock-col-1", "V2")
    ics_new = make_ics("lock-col-2", "New")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v1)
    ).status == 201

    # Depth:0 lock on /cal/
    lock0 = await bridge.request(
        "LOCK",
        "/cal/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock0.status == 200
    tok0_hdr = lock0.header("Lock-Token")
    assert tok0_hdr is not None

    # Existing member PUT allowed without collection token
    put_existing = await bridge.request(
        "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v2
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            before={"collection_uri": "/cal/", "collection_lock_depth": "0"},
            operation={
                "kind": "collection_depth_lock",
                "action": "modify_member",
                "collection_token_submitted": False,
            },
            response={"status": put_existing.status},
        )
        == []
    )

    # New member PUT blocked with 423 without collection token
    put_new_blocked = await bridge.request(
        "PUT", "/cal/new.ics", headers=ICS_HEADERS, body=ics_new
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            before={"collection_uri": "/cal/", "collection_lock_depth": "0"},
            operation={
                "kind": "collection_depth_lock",
                "action": "add_member",
                "collection_token_submitted": False,
            },
            response={
                "status": put_new_blocked.status,
                "body_xml": put_new_blocked.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    # Unlock Depth:0 and acquire Depth:infinity lock on /cal/
    assert (
        await bridge.request("UNLOCK", "/cal/", headers={"Lock-Token": tok0_hdr})
    ).status in (200, 204)
    lock_inf = await bridge.request(
        "LOCK",
        "/cal/",
        headers={**XML_HEADERS, "Depth": "infinity"},
        body=_lock_body("exclusive"),
    )
    assert lock_inf.status == 200

    # Existing member PUT now blocked with 423 without collection token
    put_existing_blocked = await bridge.request(
        "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v1
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            before={"collection_uri": "/cal/", "collection_lock_depth": "infinity"},
            operation={
                "kind": "collection_depth_lock",
                "action": "modify_member",
                "collection_token_submitted": False,
            },
            response={
                "status": put_existing_blocked.status,
                "body_xml": put_existing_blocked.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-004")
async def test_i_lock_004_collection_depth_infinity_conflict_is_atomic(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-004: Depth:infinity LOCK hitting locked descendant fails atomically (207 + 424, no partial lock)."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics = make_ics("lock-atom-1", "Locked Child")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201
    child_lock = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert child_lock.status == 200

    col_lock = await bridge.request(
        "LOCK",
        "/cal/",
        headers={**XML_HEADERS, "Depth": "infinity"},
        body=_lock_body("exclusive"),
    )
    ms_entries: dict[str, int] = {}
    if col_lock.status == 207:
        ms = parse_multistatus_verbatim(col_lock.body)
        for entry in ms.entries:
            assert entry.href is not None and len(entry.statuses) == 1
            ms_entries[entry.href] = require_http_status_code(entry.statuses[0])
    col_tokens = await _active_lock_tokens(bridge, "/cal/")
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={
                "kind": "collection_lock_conflict",
                "request_uri": "/cal/",
                "conflicting_descendant": "/cal/ev.ics",
            },
            response={
                "status": col_lock.status,
                "multistatus_entries": ms_entries,
                "body_xml": col_lock.body.decode("utf-8", errors="replace"),
            },
            after={"collection_locked": bool(col_tokens)},
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-004")
async def test_i_lock_004_copy_move_delete_lock_lifecycle(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-004: COPY does not duplicate locks; MOVE drops source lock; DELETE deletes lock."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal2/")).status == 201
    ics = make_ics("lock-life-dcm-1", "Event")
    assert (
        await bridge.request("PUT", "/cal/a.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201

    lock_a = await bridge.request(
        "LOCK",
        "/cal/a.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock_a.status == 200
    tok_a_hdr = lock_a.header("Lock-Token")
    assert tok_a_hdr is not None
    tok_a = tok_a_hdr[1:-1]

    # COPY from locked source to another calendar (no token required for source) does NOT duplicate lock
    copy_resp = await bridge.request(
        "COPY", "/cal/a.ics", headers={"Destination": "/cal2/b.ics"}
    )
    b_tokens = await _active_lock_tokens(bridge, "/cal2/b.ics")
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={"kind": "delete_copy_move_lifecycle", "method": "COPY"},
            response={"status": copy_resp.status},
            after={"dest_has_source_lock": tok_a in b_tokens},
        )
        == []
    )

    # MOVE locked /cal/a.ics to /cal/c.ics (with If token) drops direct lock
    move_resp = await bridge.request(
        "MOVE",
        "/cal/a.ics",
        headers={"Destination": "/cal/c.ics", "If": f"({tok_a_hdr})"},
    )
    c_tokens = await _active_lock_tokens(bridge, "/cal/c.ics")
    # Recreating /cal/a.ics without a lock token proves the source lock was deleted
    recreate_a = await bridge.request(
        "PUT",
        "/cal/a.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-life-dcm-2", "Recreated A"),
    )
    a_tokens_after = (
        await _active_lock_tokens(bridge, "/cal/a.ics")
        if recreate_a.status in (200, 201, 204)
        else [tok_a]
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={"kind": "delete_copy_move_lifecycle", "method": "MOVE"},
            response={"status": move_resp.status},
            after={
                "source_lock_still_active": (recreate_a.status == 423)
                or (tok_a in a_tokens_after),
                "dest_has_source_lock": tok_a in c_tokens,
            },
        )
        == []
    )

    # LOCK /cal/c.ics then DELETE with If token -> lock MUST be deleted (§6.1 #8)
    lock_c = await bridge.request(
        "LOCK",
        "/cal/c.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock_c.status == 200
    tok_c_hdr = lock_c.header("Lock-Token")
    assert tok_c_hdr is not None
    tok_c = tok_c_hdr[1:-1]

    del_c = await bridge.request(
        "DELETE", "/cal/c.ics", headers={"If": f"({tok_c_hdr})"}
    )
    recreate_c = await bridge.request(
        "PUT",
        "/cal/c.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-life-dcm-3", "Recreated C"),
    )
    c_tokens_after = (
        await _active_lock_tokens(bridge, "/cal/c.ics")
        if recreate_c.status in (200, 201, 204)
        else [tok_c]
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={"kind": "delete_copy_move_lifecycle", "method": "DELETE"},
            response={"status": del_c.status},
            after={
                "lock_still_active": (recreate_c.status == 423)
                or (tok_c in c_tokens_after)
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-004")
async def test_i_lock_004_copy_and_move_into_depth_infinity_locked_collection(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-004: COPY/MOVE into a Depth:infinity locked collection indirectly locks dest (§7.6)."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal2/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/copy-src.ics",
            headers=ICS_HEADERS,
            body=make_ics("lock-into-copy-1", "Copy Src"),
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/move-src.ics",
            headers=ICS_HEADERS,
            body=make_ics("lock-into-move-1", "Move Src"),
        )
    ).status == 201
    _, copy_src_tok = await _lock_path(
        bridge, "/cal/copy-src.ics", scope="exclusive", depth="0", user=None
    )
    move_src_hdr, move_src_tok = await _lock_path(
        bridge, "/cal/move-src.ics", scope="exclusive", depth="0", user=None
    )
    dest_col_hdr, dest_col_tok = await _lock_path(
        bridge, "/cal2/", scope="exclusive", depth="infinity", user=None
    )

    # COPY without dest collection token -> 423
    copy_blocked = await bridge.request(
        "COPY", "/cal/copy-src.ics", headers={"Destination": "/cal2/copied.ics"}
    )
    assert copy_blocked.status == 423
    copy_ok = await bridge.request(
        "COPY",
        "/cal/copy-src.ics",
        headers={
            "Destination": "/cal2/copied.ics",
            "If": f"</cal2/> ({dest_col_hdr})",
        },
    )
    assert copy_ok.status == 201
    copied_tokens = await _active_lock_tokens(bridge, "/cal2/copied.ics")
    copy_dest_put = await bridge.request(
        "PUT",
        "/cal2/copied.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-into-copy-1", "Overwrite Attempt"),
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={
                "kind": "delete_copy_move_lifecycle",
                "method": "COPY",
                "dest_in_depth_infinity_lock": True,
            },
            response={"status": copy_ok.status},
            after={
                "dest_has_source_lock": copy_src_tok in copied_tokens,
                "dest_indirectly_locked_by_dest_col": (
                    dest_col_tok in copied_tokens and copy_dest_put.status == 423
                ),
            },
        )
        == []
    )

    # MOVE missing source or dest token -> 423
    assert (
        await bridge.request(
            "MOVE",
            "/cal/move-src.ics",
            headers={"Destination": "/cal2/moved.ics", "If": f"({move_src_hdr})"},
        )
    ).status == 423
    assert (
        await bridge.request(
            "MOVE",
            "/cal/move-src.ics",
            headers={
                "Destination": "/cal2/moved.ics",
                "If": f"</cal2/> ({dest_col_hdr})",
            },
        )
    ).status == 423

    move_ok = await bridge.request(
        "MOVE",
        "/cal/move-src.ics",
        headers={
            "Destination": "/cal2/moved.ics",
            "If": f"</cal/move-src.ics> ({move_src_hdr}) </cal2/> ({dest_col_hdr})",
        },
    )
    moved_tokens = await _active_lock_tokens(bridge, "/cal2/moved.ics")
    recreate_src = await bridge.request(
        "PUT",
        "/cal/move-src.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-into-move-2", "Recreated"),
    )
    src_tokens_after = (
        await _active_lock_tokens(bridge, "/cal/move-src.ics")
        if recreate_src.status in (200, 201, 204)
        else [move_src_tok]
    )
    move_dest_put = await bridge.request(
        "PUT",
        "/cal2/moved.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-into-move-1", "Overwrite Attempt"),
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={
                "kind": "delete_copy_move_lifecycle",
                "method": "MOVE",
                "dest_in_depth_infinity_lock": True,
            },
            response={"status": move_ok.status},
            after={
                "source_lock_still_active": (recreate_src.status == 423)
                or (move_src_tok in src_tokens_after),
                "dest_has_source_lock": move_src_tok in moved_tokens,
                "dest_indirectly_locked_by_dest_col": (
                    dest_col_tok in moved_tokens and move_dest_put.status == 423
                ),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-004")
async def test_i_lock_004_move_out_of_depth_infinity_drops_indirect_lock(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-004: MOVE out of a Depth:infinity locked collection drops indirect lock (§6.1 #4)."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal2/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/a.ics",
            headers=ICS_HEADERS,
            body=make_ics("lock-out-1", "Move Out"),
        )
    ).status == 201
    col_hdr, col_tok = await _lock_path(
        bridge, "/cal/", scope="exclusive", depth="infinity", user=None
    )

    assert (
        await bridge.request(
            "MOVE", "/cal/a.ics", headers={"Destination": "/cal2/b.ics"}
        )
    ).status == 423
    move_ok = await bridge.request(
        "MOVE",
        "/cal/a.ics",
        headers={"Destination": "/cal2/b.ics", "If": f"({col_hdr})"},
    )
    col_tokens_after = await _active_lock_tokens(bridge, "/cal/")
    b_tokens = await _active_lock_tokens(bridge, "/cal2/b.ics")
    put_b = await bridge.request(
        "PUT",
        "/cal2/b.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-out-1", "Unlocked After Move"),
    )
    assert col_tok in col_tokens_after
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={"kind": "delete_copy_move_lifecycle", "method": "MOVE"},
            response={"status": move_ok.status},
            after={
                "source_lock_still_active": False,
                "dest_has_source_lock": col_tok in b_tokens,
                "dest_indirectly_locked_by_source_col": (
                    (col_tok in b_tokens) or (put_b.status == 423)
                ),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-004")
async def test_i_lock_004_move_overwrite_directly_locked_dest_preserves_dest_lock(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-004: MOVE Overwrite:T drops source lock and preserves dest lock (§7.6)."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal2/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/src.ics",
            headers=ICS_HEADERS,
            body=make_ics("lock-ovw-1", "Source"),
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal2/dst.ics",
            headers=ICS_HEADERS,
            body=make_ics("lock-ovw-1", "Dest"),
        )
    ).status == 201
    src_hdr, src_tok = await _lock_path(
        bridge, "/cal/src.ics", scope="exclusive", depth="0", user=None
    )
    dst_hdr, dst_tok = await _lock_path(
        bridge, "/cal2/dst.ics", scope="exclusive", depth="0", user=None
    )

    assert (
        await bridge.request(
            "MOVE",
            "/cal/src.ics",
            headers={
                "Destination": "/cal2/dst.ics",
                "Overwrite": "T",
                "If": f"({src_hdr})",
            },
        )
    ).status == 423

    move_ok = await bridge.request(
        "MOVE",
        "/cal/src.ics",
        headers={
            "Destination": "/cal2/dst.ics",
            "Overwrite": "T",
            "If": f"</cal/src.ics> ({src_hdr}) </cal2/dst.ics> ({dst_hdr})",
        },
    )
    dst_tokens = await _active_lock_tokens(bridge, "/cal2/dst.ics")
    recreate_src = await bridge.request(
        "PUT",
        "/cal/src.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-ovw-2", "Recreated Src"),
    )
    src_tokens_after = (
        await _active_lock_tokens(bridge, "/cal/src.ics")
        if recreate_src.status in (200, 201, 204)
        else [src_tok]
    )
    put_dst_no_tok = await bridge.request(
        "PUT",
        "/cal2/dst.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-ovw-1", "Blocked Dest Write"),
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={
                "kind": "delete_copy_move_lifecycle",
                "method": "MOVE",
                "dest_directly_locked": True,
            },
            response={"status": move_ok.status},
            after={
                "source_lock_still_active": (recreate_src.status == 423)
                or (src_tok in src_tokens_after),
                "dest_has_source_lock": src_tok in dst_tokens,
                "dest_lock_preserved": (
                    dst_tok in dst_tokens and put_dst_no_tok.status == 423
                ),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-004")
async def test_i_lock_004_delete_collection_locked_descendant_and_root_lock(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-004: DELETE collection respects locked descendant and Depth:0 root lock (§9.6.1)."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers=ICS_HEADERS,
            body=make_ics("lock-delcol-1", "Locked Child"),
        )
    ).status == 201
    child_hdr, child_tok = await _lock_path(
        bridge, "/cal/ev.ics", scope="exclusive", depth="0", user=None
    )

    del_blocked = await bridge.request("DELETE", "/cal/")
    col_exists = (
        await bridge.request("PROPFIND", "/cal/", headers={**XML_HEADERS, "Depth": "0"})
    ).status == 207
    child_still_locked = child_tok in await _active_lock_tokens(bridge, "/cal/ev.ics")
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={
                "kind": "delete_copy_move_lifecycle",
                "method": "DELETE",
                "locked_descendant": "/cal/ev.ics",
                "token_submitted": False,
            },
            response={
                "status": del_blocked.status,
                "body_xml": del_blocked.body.decode("utf-8", errors="replace"),
            },
            after={
                "collection_still_exists": col_exists,
                "lock_still_active": child_still_locked,
            },
        )
        == []
    )

    del_ok = await bridge.request(
        "DELETE", "/cal/", headers={"If": f"</cal/ev.ics> ({child_hdr})"}
    )
    assert del_ok.status == 204
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    recreate_child = await bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-delcol-2", "Recreated Child"),
    )
    child_tokens_after = (
        await _active_lock_tokens(bridge, "/cal/ev.ics")
        if recreate_child.status in (200, 201, 204)
        else [child_tok]
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={
                "kind": "delete_copy_move_lifecycle",
                "method": "DELETE",
                "locked_descendant": "/cal/ev.ics",
                "token_submitted": True,
            },
            response={"status": del_ok.status},
            after={
                "lock_still_active": (recreate_child.status == 423)
                or (child_tok in child_tokens_after)
            },
        )
        == []
    )

    root_hdr, _ = await _lock_path(bridge, "/", scope="exclusive", depth="0", user=None)
    del_root_blocked = await bridge.request("DELETE", "/cal/")
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            before={"collection_uri": "/", "collection_lock_depth": "0"},
            operation={
                "kind": "collection_depth_lock",
                "action": "remove_member",
                "collection_token_submitted": False,
            },
            response={
                "status": del_root_blocked.status,
                "body_xml": del_root_blocked.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )
    del_root_ok = await bridge.request(
        "DELETE", "/cal/", headers={"If": f"</> ({root_hdr})"}
    )
    assert del_root_ok.status == 204


@pytest.mark.spec_invariant("I-LOCK-004")
async def test_i_lock_004_proppatch_on_locked_collection(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-004: PROPPATCH on a Depth:0 locked collection requires its lock token."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    col_hdr, _ = await _lock_path(
        bridge, "/cal/", scope="exclusive", depth="0", user=None
    )

    blocked = await bridge.request(
        "PROPPATCH", "/cal/", headers=XML_HEADERS, body=_DEAD_PROPPATCH
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            before={"collection_uri": "/cal/", "collection_lock_depth": "0"},
            operation={
                "kind": "collection_depth_lock",
                "action": "proppatch_collection",
                "collection_token_submitted": False,
            },
            response={
                "status": blocked.status,
                "body_xml": blocked.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    allowed = await bridge.request(
        "PROPPATCH",
        "/cal/",
        headers={**XML_HEADERS, "If": f"({col_hdr})"},
        body=_DEAD_PROPPATCH,
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            before={"collection_uri": "/cal/", "collection_lock_depth": "0"},
            operation={
                "kind": "collection_depth_lock",
                "action": "proppatch_collection",
                "collection_token_submitted": True,
            },
            response={"status": allowed.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-004")
@pytest.mark.parametrize(
    ("method", "target"),
    [("MKCOL", "/plain/"), ("MKCALENDAR", "/newcal/")],
    ids=["mkcol", "mkcalendar"],
)
async def test_i_lock_004_mkcol_and_mkcalendar_under_locked_root(
    bridge: CalDavWireBridge,
    method: str,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-004: MKCOL and MKCALENDAR under a Depth:0 locked / require root lock token."""
    root_hdr, _ = await _lock_path(bridge, "/", scope="exclusive", depth="0", user=None)

    blocked = await bridge.request(method, target)
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            before={"collection_uri": "/", "collection_lock_depth": "0"},
            operation={
                "kind": "collection_depth_lock",
                "action": "add_member",
                "collection_token_submitted": False,
            },
            response={
                "status": blocked.status,
                "body_xml": blocked.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    allowed = await bridge.request(method, target, headers={"If": f"</> ({root_hdr})"})
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            before={"collection_uri": "/", "collection_lock_depth": "0"},
            operation={
                "kind": "collection_depth_lock",
                "action": "add_member",
                "collection_token_submitted": True,
            },
            response={"status": allowed.status},
        )
        == []
    )


_BOB_ONLY_ACL = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl xmlns:D="DAV:">'
    b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    b"</D:acl>"
)


@pytest.mark.spec_invariant("I-LOCK-004")
async def test_i_lock_004_collection_lock_depth_infinity_descendant_acl_403(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-004: LOCK Depth: infinity fails atomically with 207 (403 need-privileges + 424) on denied descendant."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/denied.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=make_ics("lock-acl-desc-1", "Denied"),
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/denied.ics",
            headers=user_headers("alice", xml=True),
            body=_BOB_ONLY_ACL,
        )
    ).status in (200, 204)

    resp = await multi_user_bridge.request(
        "LOCK",
        "/cal/",
        headers={**user_headers("alice", xml=True), "Depth": "infinity"},
        body=_lock_body("exclusive"),
    )
    assert resp.status == 207
    assert resp.header("Cache-Control") == "no-cache"
    ms = parse_multistatus_verbatim(resp.body)
    by_href = {e.href: e for e in ms.entries if e.href is not None}
    assert by_href["/cal/denied.ics"].errors
    err_root = ET.fromstring(by_href["/cal/denied.ics"].errors[0])
    assert err_root.tag == "{DAV:}error"
    assert (
        err_root.findtext("{DAV:}need-privileges/{DAV:}resource/{DAV:}href")
        == "/cal/denied.ics"
    )
    assert (
        err_root.find(
            "{DAV:}need-privileges/{DAV:}resource/{DAV:}privilege/{DAV:}write-content"
        )
        is not None
    )
    ms_statuses = {
        href: require_http_status_code(entry.statuses[0])
        for href, entry in by_href.items()
        if entry.statuses
    }
    pf_resp = await multi_user_bridge.request(
        "PROPFIND",
        "/cal/",
        headers={**user_headers("alice", xml=True), "Depth": "0"},
        body=_LOCKDISCOVERY_PROPFIND,
    )
    assert pf_resp.status == 207
    _, xml_by_tag = extract_props_and_statuses(pf_resp.body)
    col_tokens = [
        el.text
        for el in ET.fromstring(xml_by_tag["{DAV:}lockdiscovery"]).findall(
            ".//{DAV:}locktoken/{DAV:}href"
        )
        if el.text
    ]
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=spec_policy,
            operation={
                "kind": "collection_lock_conflict",
                "request_uri": "/cal/",
                "conflicting_descendant": "/cal/denied.ics",
            },
            response={"status": resp.status, "multistatus_entries": ms_statuses},
            after={"collection_locked": bool(col_tokens)},
        )
        == []
    )
    # Depth: 0 only locks /cal/ itself and still succeeds for alice.
    d0_resp = await multi_user_bridge.request(
        "LOCK",
        "/cal/",
        headers={**user_headers("alice", xml=True), "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert d0_resp.status == 200
