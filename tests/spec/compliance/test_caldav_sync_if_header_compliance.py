"""Live wire compliance suite for RFC 4918 `If` header evaluation, lock tokens, and ACL opacity (`I-SYNC-006`)."""

from __future__ import annotations

import pytest

from ..caldav_bridge import (
    CalDavWireBridge,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    ICS_HEADERS,
    XML_HEADERS,
    build_sync_body,
    extract_dav_error_tag,
    get_sync_token,
    grant_bob_acl,
    make_ics,
    user_headers,
)

_DEAD_PROPPATCH_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:spec">'
    b"<D:set><D:prop><X:note>ok</X:note></D:prop></D:set>"
    b"</D:propertyupdate>"
)


_EXCLUSIVE_LOCK_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:">'
    b"<D:lockscope><D:exclusive/></D:lockscope>"
    b"<D:locktype><D:write/></D:locktype>"
    b"<D:owner><D:href>mailto:alice@example.com</D:href></D:owner>"
    b"</D:lockinfo>"
)


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_put_create_update_get_copymove_delete(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: tagged DAV:sync-token preconditions govern PUT, GET, COPY, MOVE, and DELETE."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/other/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/seed.ics", headers=ICS_HEADERS, body=make_ics("u-s", "Seed")
        )
    ).status == 201
    stale_tok = await get_sync_token(bridge, "/work/")
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("u-a", "A1")
        )
    ).status == 201
    cur_tok = await get_sync_token(bridge, "/work/")
    assert cur_tok != stale_tok
    resources = {"/work/": {"exists": True, "sync_token": cur_tok}}

    # Untagged sync-token on unmapped and mapped leaf URLs returns 412 without advancing sync_token.
    for target, exists, uid in (
        ("/work/new.ics", False, "u-n"),
        ("/work/seed.ics", True, "u-s"),
    ):
        untagged = await bridge.request(
            "PUT",
            target,
            headers={**ICS_HEADERS, "If": f"(<{cur_tok}>)"},
            body=make_ics(uid, "Leaf"),
        )
        assert (
            evaluate_raw(
                "sync_token_in_if_header",
                policy=spec_policy,
                before={
                    "sync_token": cur_tok,
                    "resources": {**resources, target: {"exists": exists}},
                },
                operation={"request_uri": target, "if_header": f"(<{cur_tok}>)"},
                response={"status": untagged.status},
                after={"sync_token": await get_sync_token(bridge, "/work/")},
            )
            == []
        )

    # Stale tagged PUT create -> 412 with sync_token unchanged.
    stale_put = await bridge.request(
        "PUT",
        "/work/new.ics",
        headers={**ICS_HEADERS, "If": f"</work/> (<{stale_tok}>)"},
        body=make_ics("u-n", "New"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</work/> (<{stale_tok}>)",
            },
            response={"status": stale_put.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )

    # Matching tagged PUT create (RFC 6578 §5.1) -> 201 and advances sync_token.
    ok_put = await bridge.request(
        "PUT",
        "/work/new.ics",
        headers={**ICS_HEADERS, "If": f"</work/> (<{cur_tok}>)"},
        body=make_ics("u-n", "New"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</work/> (<{cur_tok}>)",
            },
            response={"status": ok_put.status},
        )
        == []
    )
    tok2 = await get_sync_token(bridge, "/work/")
    assert tok2 != cur_tok
    resources2 = {"/work/": {"exists": True, "sync_token": tok2}}

    # Same-origin absolute Resource-Tag URI also matches on PUT update.
    abs_hdr = f"<http://example.test/work/> (<{tok2}>)"
    abs_put = await bridge.request(
        "PUT",
        "/work/new.ics",
        headers={**ICS_HEADERS, "Host": "example.test", "If": abs_hdr},
        body=make_ics("u-n", "New2"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources2},
            operation={"request_uri": "/work/new.ics", "if_header": abs_hdr},
            response={"status": abs_put.status},
        )
        == []
    )
    tok3 = await get_sync_token(bridge, "/work/")
    resources3 = {"/work/": {"exists": True, "sync_token": tok3}}

    # GET and HEAD leaf with stale / matching tagged collection sync-token.
    for method in ("GET", "HEAD"):
        stale_read = await bridge.request(
            method, "/work/new.ics", headers={"If": f"</work/> (<{tok2}>)"}
        )
        ok_read = await bridge.request(
            method, "/work/new.ics", headers={"If": f"</work/> (<{tok3}>)"}
        )
        assert (
            evaluate_raw(
                "sync_token_in_if_header",
                policy=spec_policy,
                before={"sync_token": tok3, "resources": resources3},
                operation={
                    "request_uri": "/work/new.ics",
                    "if_header": f"</work/> (<{tok2}>)",
                },
                response={"status": stale_read.status},
                after={"sync_token": await get_sync_token(bridge, "/work/")},
            )
            == []
        )
        assert (
            evaluate_raw(
                "sync_token_in_if_header",
                policy=spec_policy,
                before={"resources": resources3},
                operation={
                    "request_uri": "/work/new.ics",
                    "if_header": f"</work/> (<{tok3}>)",
                },
                response={"status": ok_read.status},
            )
            == []
        )

    # COPY into /other/ gated by /other/ sync-token (stale -> 412, matching -> 201).
    other_tok = await get_sync_token(bridge, "/other/")
    other_res = {"/other/": {"exists": True, "sync_token": other_tok}}
    copy_stale = await bridge.request(
        "COPY",
        "/work/new.ics",
        headers={
            "Destination": "/other/copied.ics",
            "If": f"</other/> (<{tok3}>)",
        },
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": other_tok, "resources": other_res},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</other/> (<{tok3}>)",
            },
            response={"status": copy_stale.status},
            after={"sync_token": await get_sync_token(bridge, "/other/")},
        )
        == []
    )
    copy_ok = await bridge.request(
        "COPY",
        "/work/new.ics",
        headers={
            "Destination": "/other/copied.ics",
            "If": f"</other/> (<{other_tok}>)",
        },
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": other_res},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</other/> (<{other_tok}>)",
            },
            response={"status": copy_ok.status},
        )
        == []
    )

    # MOVE and DELETE gated by /work/ sync-token.
    move_stale = await bridge.request(
        "MOVE",
        "/work/new.ics",
        headers={
            "Destination": "/work/moved.ics",
            "If": f"</work/> (<{tok2}>)",
        },
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": tok3, "resources": resources3},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</work/> (<{tok2}>)",
            },
            response={"status": move_stale.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )
    move_ok = await bridge.request(
        "MOVE",
        "/work/new.ics",
        headers={
            "Destination": "/work/moved.ics",
            "If": f"</work/> (<{tok3}>)",
        },
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources3},
            operation={
                "request_uri": "/work/new.ics",
                "if_header": f"</work/> (<{tok3}>)",
            },
            response={"status": move_ok.status},
        )
        == []
    )
    tok4 = await get_sync_token(bridge, "/work/")
    resources4 = {"/work/": {"exists": True, "sync_token": tok4}}
    del_stale = await bridge.request(
        "DELETE", "/work/moved.ics", headers={"If": f"</work/> (<{tok3}>)"}
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": tok4, "resources": resources4},
            operation={
                "request_uri": "/work/moved.ics",
                "if_header": f"</work/> (<{tok3}>)",
            },
            response={"status": del_stale.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )
    del_ok = await bridge.request(
        "DELETE", "/work/moved.ics", headers={"If": f"</work/> (<{tok4}>)"}
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources4},
            operation={
                "request_uri": "/work/moved.ics",
                "if_header": f"</work/> (<{tok4}>)",
            },
            response={"status": del_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_mkcol_and_untagged_collection_methods(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: MKCOL child (§5.2) and untagged PROPPATCH, LOCK, and DELETE on a collection."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    stale_tok = await get_sync_token(bridge, "/work/")
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("u-a", "A")
        )
    ).status == 201
    cur_tok = await get_sync_token(bridge, "/work/")
    resources = {"/work/": {"exists": True, "sync_token": cur_tok}}

    mkcol_stale = await bridge.request(
        "MKCOL", "/work/child/", headers={"If": f"</work/> (<{stale_tok}>)"}
    )
    mkcol_cur = await bridge.request(
        "MKCOL", "/work/child/", headers={"If": f"</work/> (<{cur_tok}>)"}
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": "/work/child/",
                "if_header": f"</work/> (<{stale_tok}>)",
            },
            response={"status": mkcol_stale.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/child/",
                "if_header": f"</work/> (<{cur_tok}>)",
                "expected_statuses": [403],
            },
            response={"status": mkcol_cur.status},
        )
        == []
    )

    for hdr in (
        f"(<{stale_tok}>)",
        f"(Not <{cur_tok}>)",
        f"(<{cur_tok}>)",
        f"(Not <{stale_tok}>)",
    ):
        pp = await bridge.request(
            "PROPPATCH",
            "/work/",
            headers={**XML_HEADERS, "If": hdr},
            body=_DEAD_PROPPATCH_XML,
        )
        assert (
            evaluate_raw(
                "sync_token_in_if_header",
                policy=spec_policy,
                before={"sync_token": cur_tok, "resources": resources},
                operation={"request_uri": "/work/", "if_header": hdr},
                response={"status": pp.status},
                after={"sync_token": await get_sync_token(bridge, "/work/")},
            )
            == []
        )

    lock_stale = await bridge.request(
        "LOCK",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0", "If": f"(<{stale_tok}>)"},
        body=_EXCLUSIVE_LOCK_XML,
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={"request_uri": "/work/", "if_header": f"(<{stale_tok}>)"},
            response={"status": lock_stale.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )
    lock_ok = await bridge.request(
        "LOCK",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0", "If": f"(<{cur_tok}>)"},
        body=_EXCLUSIVE_LOCK_XML,
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={"request_uri": "/work/", "if_header": f"(<{cur_tok}>)"},
            response={"status": lock_ok.status},
        )
        == []
    )
    lock_tok = lock_ok.header("Lock-Token")
    assert lock_tok is not None
    assert (
        await bridge.request("UNLOCK", "/work/", headers={"Lock-Token": lock_tok})
    ).status == 204

    del_stale = await bridge.request(
        "DELETE", "/work/", headers={"If": f"(<{stale_tok}>)"}
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={"request_uri": "/work/", "if_header": f"(<{stale_tok}>)"},
            response={"status": del_stale.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )
    del_ok = await bridge.request("DELETE", "/work/", headers={"If": f"(<{cur_tok}>)"})
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={"request_uri": "/work/", "if_header": f"(<{cur_tok}>)"},
            response={"status": del_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_foreign_exact_match_malformed_and_resource_kinds(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: foreign tokens return 412, matching is exact, malformed returns 400, non-calendars have no sync-token."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/other/")).status == 201
    assert (await bridge.request("MKCOL", "/plain/")).status == 201
    work_tok = await get_sync_token(bridge, "/work/")
    other_tok = await get_sync_token(bridge, "/other/")
    resources = {
        "/work/": {"exists": True, "sync_token": work_tok},
        "/other/": {"exists": True, "sync_token": other_tok},
        "/plain/": {"exists": True},
        "/": {"exists": True},
        "/missing/": {"exists": False},
    }

    # Foreign token against /work/ -> 412 (never 403 valid-sync-token); against /other/ -> 201.
    foreign_412 = await bridge.request(
        "PUT",
        "/work/f.ics",
        headers={**ICS_HEADERS, "If": f"</work/> (<{other_tok}>)"},
        body=make_ics("u-f", "F"),
    )
    assert foreign_412.status == 412
    assert extract_dav_error_tag(foreign_412.body) is None
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": work_tok, "resources": resources},
            operation={
                "request_uri": "/work/f.ics",
                "if_header": f"</work/> (<{other_tok}>)",
            },
            response={"status": foreign_412.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )
    foreign_ok = await bridge.request(
        "PUT",
        "/work/f.ics",
        headers={**ICS_HEADERS, "If": f"</other/> (<{other_tok}>)"},
        body=make_ics("u-f", "F"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/f.ics",
                "if_header": f"</other/> (<{other_tok}>)",
            },
            response={"status": foreign_ok.status},
        )
        == []
    )
    work_tok = await get_sync_token(bridge, "/work/")
    resources["/work/"] = {"exists": True, "sync_token": work_tok}

    # Exact case-sensitive URI matching and malformed/duplicate If -> 400.
    upper_tok = work_tok.upper()
    upper_resp = await bridge.request(
        "PUT",
        "/work/u.ics",
        headers={**ICS_HEADERS, "If": f"</work/> (<{upper_tok}>)"},
        body=make_ics("u-u", "U"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": work_tok, "resources": resources},
            operation={
                "request_uri": "/work/u.ics",
                "if_header": f"</work/> (<{upper_tok}>)",
            },
            response={"status": upper_resp.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )
    bad_utf8 = await bridge.request(
        "PUT",
        "/work/u.ics",
        headers={**ICS_HEADERS, "If": f"</work/%ff/> (<{work_tok}>)"},
        body=make_ics("u-u", "U"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/u.ics",
                "if_header": f"</work/%ff/> (<{work_tok}>)",
            },
            response={"status": bad_utf8.status},
        )
        == []
    )
    bad_uri = await bridge.request(
        "PUT",
        "/work/u.ics",
        headers={**ICS_HEADERS, "If": "</work/> (<not-a-uri>)"},
        body=make_ics("u-u", "U"),
    )
    dup_hdr = await bridge.request(
        "PUT",
        "/work/u.ics",
        headers=[
            *ICS_HEADERS.items(),
            ("If", f"</work/> (<{work_tok}>)"),
            ("If", f"</work/> (<{work_tok}>)"),
        ],
        body=make_ics("u-u", "U"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/u.ics",
                "if_header": "</work/> (<not-a-uri>)",
            },
            response={"status": bad_uri.status},
        )
        == []
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/u.ics",
                "if_headers": [
                    f"</work/> (<{work_tok}>)",
                    f"</work/> (<{work_tok}>)",
                ],
            },
            response={"status": dup_hdr.status},
        )
        == []
    )

    # Ordinary collection, root /, and unmapped collection expose no sync-token.
    plain_pos = await bridge.request(
        "PROPPATCH",
        "/plain/",
        headers={**XML_HEADERS, "If": f"(<{work_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    plain_neg = await bridge.request(
        "PROPPATCH",
        "/plain/",
        headers={**XML_HEADERS, "If": f"(Not <{work_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    root_pos = await bridge.request(
        "PUT",
        "/work/r.ics",
        headers={**ICS_HEADERS, "If": f"</> (<{work_tok}>)"},
        body=make_ics("u-r", "R"),
    )
    miss_pos = await bridge.request(
        "PUT",
        "/work/m.ics",
        headers={**ICS_HEADERS, "If": f"</missing/> (<{work_tok}>)"},
        body=make_ics("u-m", "M"),
    )
    miss_neg = await bridge.request(
        "PUT",
        "/work/m.ics",
        headers={**ICS_HEADERS, "If": f"</missing/> (Not <{work_tok}>)"},
        body=make_ics("u-m", "M"),
    )
    for req_uri, hdr, resp in (
        ("/plain/", f"(<{work_tok}>)", plain_pos),
        ("/plain/", f"(Not <{work_tok}>)", plain_neg),
        ("/work/r.ics", f"</> (<{work_tok}>)", root_pos),
        ("/work/m.ics", f"</missing/> (<{work_tok}>)", miss_pos),
        ("/work/m.ics", f"</missing/> (Not <{work_tok}>)", miss_neg),
    ):
        assert (
            evaluate_raw(
                "sync_token_in_if_header",
                policy=spec_policy,
                before={"resources": resources},
                operation={"request_uri": req_uri, "if_header": hdr},
                response={"status": resp.status},
            )
            == []
        )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_lock_token_conjunction_and_false_branch_submission(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: lock+sync conjunction returns 412 before 423 and false branch still submits lock token."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    stale_tok = await get_sync_token(bridge, "/work/")
    assert (
        await bridge.request(
            "PUT", "/work/seed.ics", headers=ICS_HEADERS, body=make_ics("u-s", "Seed")
        )
    ).status == 201
    cur_tok = await get_sync_token(bridge, "/work/")
    lock_resp = await bridge.request(
        "LOCK",
        "/work/",
        headers={**XML_HEADERS, "Depth": "infinity"},
        body=_EXCLUSIVE_LOCK_XML,
    )
    assert lock_resp.status == 200
    lock_hdr = lock_resp.header("Lock-Token")
    assert lock_hdr is not None
    lock_uri = lock_hdr[1:-1]
    resources = {
        "/work/": {"exists": True, "sync_token": cur_tok, "tokens": [lock_uri]}
    }

    conj_stale = await bridge.request(
        "PUT",
        "/work/a.ics",
        headers={**ICS_HEADERS, "If": f"</work/> ({lock_hdr} <{stale_tok}>)"},
        body=make_ics("u-a", "A"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": "/work/a.ics",
                "if_header": f"</work/> ({lock_hdr} <{stale_tok}>)",
            },
            response={"status": conj_stale.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )
    conj_ok = await bridge.request(
        "PUT",
        "/work/a.ics",
        headers={**ICS_HEADERS, "If": f"</work/> ({lock_hdr} <{cur_tok}>)"},
        body=make_ics("u-a", "A"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/a.ics",
                "if_header": f"</work/> ({lock_hdr} <{cur_tok}>)",
            },
            response={"status": conj_ok.status},
        )
        == []
    )
    tok2 = await get_sync_token(bridge, "/work/")
    disj_hdr = f"</work/> ({lock_hdr} <{stale_tok}>) (<{tok2}>)"
    disj_ok = await bridge.request(
        "PUT",
        "/work/b.ics",
        headers={**ICS_HEADERS, "If": disj_hdr},
        body=make_ics("u-b", "B"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={
                "resources": {
                    "/work/": {
                        "exists": True,
                        "sync_token": tok2,
                        "tokens": [lock_uri],
                    }
                }
            },
            operation={
                "request_uri": "/work/b.ics",
                "if_header": disj_hdr,
                "expected_submitted_tokens": [lock_uri, stale_tok, tok2],
            },
            response={"status": disj_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_acl_no_oracle_and_principal_resource(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: callers without DAV:read cannot oracle DAV:sync-token; principals have no sync-token."""
    alice_hdr = user_headers("alice")
    bob_hdr = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/work/", headers=alice_hdr)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/work/seed.ics",
            headers={**alice_hdr, **ICS_HEADERS},
            body=make_ics("u-s", "Seed"),
        )
    ).status == 201
    pf = await multi_user_bridge.request(
        "PROPFIND",
        "/work/",
        headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
        body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>',
    )
    assert pf.status == 207
    ms = parse_multistatus_verbatim(pf.body)
    assert parse_http_status_code(ms.entries[0].propstats[0].status) == 200
    assert ms.entries[0].propstats[0].props[0].tag == "{DAV:}sync-token"
    cur_tok = ms.entries[0].propstats[0].props[0].text
    assert cur_tok
    stale_tok = "data:,0000000000000000:0"

    # Principal resource has no sync-token.
    princ_pos = await multi_user_bridge.request(
        "PUT",
        "/work/p.ics",
        headers={
            **alice_hdr,
            **ICS_HEADERS,
            "If": f"</principals/alice/> (<{cur_tok}>)",
        },
        body=make_ics("u-p", "P"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={
                "resources": {
                    "/principals/alice/": {"exists": True},
                    "/work/": {"exists": True, "sync_token": cur_tok},
                }
            },
            operation={
                "request_uri": "/work/p.ics",
                "if_header": f"</principals/alice/> (<{cur_tok}>)",
            },
            response={"status": princ_pos.status},
        )
        == []
    )

    # Grant bob bind/unbind/write-properties/write-content WITHOUT read: no oracle via tagged or untagged If.
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/",
            headers=alice_hdr,
            body=grant_bob_acl("bind", "unbind"),
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/work/",
            headers=alice_hdr,
            body=grant_bob_acl("bind", "unbind", "write-properties", "write-content"),
        )
    ).status == 200

    anon = await multi_user_bridge.request(
        "PUT",
        "/work/anon.ics",
        headers={**ICS_HEADERS, "If": f"</work/> (<{cur_tok}>)"},
        body=make_ics("u-anon", "Anon"),
    )
    assert anon.status == 403
    assert extract_dav_error_tag(anon.body) == "{DAV:}need-privileges"

    assert (
        await multi_user_bridge.request("MKCALENDAR", "/other/", headers=alice_hdr)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/other/",
            headers=alice_hdr,
            body=grant_bob_acl("bind"),
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/other/src.ics",
            headers={**alice_hdr, **ICS_HEADERS},
            body=make_ics("u-src", "Src"),
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/other/src.ics",
            headers=alice_hdr,
            body=grant_bob_acl("read"),
        )
    ).status == 200
    foreign_probe = await multi_user_bridge.request(
        "PUT",
        "/other/probe.ics",
        headers={**bob_hdr, **ICS_HEADERS, "If": f"</work/> (<{cur_tok}>)"},
        body=make_ics("u-fp", "FP"),
    )
    assert foreign_probe.status == 403
    assert extract_dav_error_tag(foreign_probe.body) == "{DAV:}need-privileges"

    # Without DAV:read, even authorized parent/target requests leak zero bits about DAV:sync-token.
    for method, target, headers, body in (
        ("PUT", "/work/drop.ics", ICS_HEADERS, make_ics("u-d", "Drop")),
        ("MKCALENDAR", "/work/sub/", {}, b""),
        ("DELETE", "/work/missing.ics", {}, b""),
        ("DELETE", "/work/", {}, b""),
        ("MOVE", "/work/missing.ics", {"Destination": "/work/moved.ics"}, b""),
        ("COPY", "/other/src.ics", {"Destination": "/work/copied.ics"}, b""),
        ("PROPPATCH", "/work/", XML_HEADERS, _DEAD_PROPPATCH_XML),
        ("LOCK", "/work/", {**XML_HEADERS, "Depth": "0"}, _EXCLUSIVE_LOCK_XML),
    ):
        guess_cur = await multi_user_bridge.request(
            method,
            target,
            headers={**bob_hdr, **headers, "If": f"</work/> (<{cur_tok}>)"},
            body=body,
        )
        guess_stale = await multi_user_bridge.request(
            method,
            target,
            headers={**bob_hdr, **headers, "If": f"</work/> (<{stale_tok}>)"},
            body=body,
        )
        assert (
            guess_cur.status == guess_stale.status == 412
        ), f"{method} {target} leaked {guess_cur.status} vs {guess_stale.status}"

    # Negated tagged guesses on PUT/MKCALENDAR/DELETE also return identical statuses without DAV:read.
    for (
        method,
        target_cur,
        target_stale,
        headers,
        body_cur,
        body_stale,
        expected_status,
    ) in (
        (
            "PUT",
            "/work/neg1.ics",
            "/work/neg2.ics",
            ICS_HEADERS,
            make_ics("u-neg1", "Neg1"),
            make_ics("u-neg2", "Neg2"),
            201,
        ),
        ("MKCALENDAR", "/work/negsub1/", "/work/negsub2/", {}, b"", b"", 403),
        ("DELETE", "/work/missing1.ics", "/work/missing2.ics", {}, b"", b"", 404),
    ):
        neg_cur = await multi_user_bridge.request(
            method,
            target_cur,
            headers={**bob_hdr, **headers, "If": f"</work/> (Not <{cur_tok}>)"},
            body=body_cur,
        )
        neg_stale = await multi_user_bridge.request(
            method,
            target_stale,
            headers={**bob_hdr, **headers, "If": f"</work/> (Not <{stale_tok}>)"},
            body=body_stale,
        )
        assert neg_cur.status == neg_stale.status == expected_status
    # Re-read cur_tok after neg1.ics/neg2.ics advanced /work/.
    pf2 = await multi_user_bridge.request(
        "PROPFIND",
        "/work/",
        headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
        body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>',
    )
    assert pf2.status == 207
    ms2 = parse_multistatus_verbatim(pf2.body)
    assert parse_http_status_code(ms2.entries[0].propstats[0].status) == 200
    assert ms2.entries[0].propstats[0].props[0].tag == "{DAV:}sync-token"
    cur_tok = ms2.entries[0].propstats[0].props[0].text
    assert cur_tok

    # Untagged PROPPATCH /work/ without DAV:read leaks zero bits for positive and negated guesses.
    pp_cur = await multi_user_bridge.request(
        "PROPPATCH",
        "/work/",
        headers={**bob_hdr, **XML_HEADERS, "If": f"(<{cur_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    pp_wrong = await multi_user_bridge.request(
        "PROPPATCH",
        "/work/",
        headers={**bob_hdr, **XML_HEADERS, "If": f"(<{stale_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    pp_not_cur = await multi_user_bridge.request(
        "PROPPATCH",
        "/work/",
        headers={**bob_hdr, **XML_HEADERS, "If": f"(Not <{cur_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    pp_not_wrong = await multi_user_bridge.request(
        "PROPPATCH",
        "/work/",
        headers={**bob_hdr, **XML_HEADERS, "If": f"(Not <{stale_tok}>)"},
        body=_DEAD_PROPPATCH_XML,
    )
    assert pp_cur.status == pp_wrong.status == 412
    assert pp_not_cur.status == pp_not_wrong.status == 207

    # Once bob is granted DAV:read alongside DAV:bind, tagged sync-token preconditions work.
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/work/",
            headers=alice_hdr,
            body=grant_bob_acl("bind", "read"),
        )
    ).status == 200
    resources = {"/work/": {"exists": True, "sync_token": cur_tok}}
    bob_stale = await multi_user_bridge.request(
        "PUT",
        "/work/bob.ics",
        headers={**bob_hdr, **ICS_HEADERS, "If": f"</work/> (<{stale_tok}>)"},
        body=make_ics("u-bob", "Bob"),
    )
    pf3 = await multi_user_bridge.request(
        "PROPFIND",
        "/work/",
        headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
        body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>',
    )
    assert pf3.status == 207
    ms3 = parse_multistatus_verbatim(pf3.body)
    assert parse_http_status_code(ms3.entries[0].propstats[0].status) == 200
    assert ms3.entries[0].propstats[0].props[0].tag == "{DAV:}sync-token"
    after_bob_tok = ms3.entries[0].propstats[0].props[0].text
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": "/work/bob.ics",
                "if_header": f"</work/> (<{stale_tok}>)",
            },
            response={"status": bob_stale.status},
            after={"sync_token": after_bob_tok},
        )
        == []
    )
    bob_ok = await multi_user_bridge.request(
        "PUT",
        "/work/bob.ics",
        headers={**bob_hdr, **ICS_HEADERS, "If": f"</work/> (<{cur_tok}>)"},
        body=make_ics("u-bob", "Bob"),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/bob.ics",
                "if_header": f"</work/> (<{cur_tok}>)",
            },
            response={"status": bob_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
@pytest.mark.parametrize(
    ("method", "path", "headers", "body", "expected_status"),
    [
        (
            "PROPFIND",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>',
            207,
        ),
        (
            "PROPFIND",
            "/work/a.ics",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>',
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            build_sync_body(),
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "1"},
            (
                b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:prop><D:getetag/></D:prop>"
                b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/>'
                b"</C:comp-filter></C:filter></C:calendar-query>"
            ),
            207,
        ),
        (
            "REPORT",
            "/work/",
            XML_HEADERS,
            (
                b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:prop><D:getetag/></D:prop><D:href>/work/a.ics</D:href>"
                b"</C:calendar-multiget>"
            ),
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "1"},
            (
                b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b'<C:time-range start="20260801T000000Z" end="20260901T000000Z"/>'
                b"</C:free-busy-query>"
            ),
            200,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:expand-property xmlns:D="DAV:"><D:property name="owner"/></D:expand-property>',
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:principal-match xmlns:D="DAV:"><D:self/><D:prop><D:displayname/></D:prop></D:principal-match>',
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:acl-principal-prop-set xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:acl-principal-prop-set>',
            207,
        ),
        (
            "REPORT",
            "/work/",
            {**XML_HEADERS, "Depth": "0"},
            b'<D:principal-search-property-set xmlns:D="DAV:"/>',
            200,
        ),
        (
            "ACL",
            "/work/",
            XML_HEADERS,
            b'<D:acl xmlns:D="DAV:"/>',
            200,
        ),
    ],
    ids=[
        "propfind-collection",
        "propfind-resource",
        "report-sync-collection",
        "report-calendar-query",
        "report-calendar-multiget",
        "report-free-busy-query",
        "report-expand-property",
        "report-principal-match",
        "report-acl-principal-prop-set",
        "report-principal-search-property-set",
        "acl-collection",
    ],
)
async def test_i_sync_006_read_report_and_acl_if_header(
    bridge: CalDavWireBridge,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes,
    expected_status: int,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: DAV:sync-token preconditions govern PROPFIND, REPORT variants, and ACL."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("u-a", "A")
        )
    ).status == 201
    cur_tok = await get_sync_token(bridge, "/work/")
    stale_tok = "data:,0000000000000000:0"
    resources = {"/work/": {"exists": True, "sync_token": cur_tok}}

    stale_resp = await bridge.request(
        method,
        path,
        headers={**headers, "If": f"</work/> (<{stale_tok}>)"},
        body=body,
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": path,
                "if_header": f"</work/> (<{stale_tok}>)",
            },
            response={"status": stale_resp.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )

    ok_resp = await bridge.request(
        method,
        path,
        headers={**headers, "If": f"</work/> (<{cur_tok}>)"},
        body=body,
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": path,
                "if_header": f"</work/> (<{cur_tok}>)",
                "expected_statuses": [expected_status],
            },
            response={"status": ok_resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_unlock_and_lock_refresh_scope(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-006: UNLOCK evaluates DAV:sync-token If headers; LOCK refresh enforces §9.10.2 single token."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("u-a", "A")
        )
    ).status == 201
    cur_tok = await get_sync_token(bridge, "/work/")
    stale_tok = "data:,0000000000000000:0"

    lock_resp = await bridge.request(
        "LOCK",
        "/work/a.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_EXCLUSIVE_LOCK_XML,
    )
    assert lock_resp.status == 200
    lock_hdr = lock_resp.header("Lock-Token")
    assert lock_hdr is not None

    # RFC 4918 §9.10.2: LOCK refresh restricts If to a single lock token (not sync-token).
    refresh_sync = await bridge.request(
        "LOCK", "/work/a.ics", headers={"If": f"</work/> (<{cur_tok}>)"}
    )
    assert refresh_sync.status == 412
    assert (
        extract_dav_error_tag(refresh_sync.body)
        == "{DAV:}lock-token-matches-request-uri"
    )
    refresh_combo = await bridge.request(
        "LOCK",
        "/work/a.ics",
        headers={"If": f"({lock_hdr} <{cur_tok}>)"},
    )
    assert refresh_combo.status == 400

    # RFC 4918 §10.1 / RFC 9110 §13.1: OPTIONS discovery succeeds regardless of If.
    opts = await bridge.request(
        "OPTIONS", "/work/", headers={"If": f"</work/> (<{stale_tok}>)"}
    )
    assert opts.status == 200

    resources = {"/work/": {"exists": True, "sync_token": cur_tok}}
    unlock_stale = await bridge.request(
        "UNLOCK",
        "/work/a.ics",
        headers={"Lock-Token": lock_hdr, "If": f"</work/> (<{stale_tok}>)"},
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"sync_token": cur_tok, "resources": resources},
            operation={
                "request_uri": "/work/a.ics",
                "if_header": f"</work/> (<{stale_tok}>)",
            },
            response={"status": unlock_stale.status},
            after={"sync_token": await get_sync_token(bridge, "/work/")},
        )
        == []
    )
    unlock_ok = await bridge.request(
        "UNLOCK",
        "/work/a.ics",
        headers={"Lock-Token": lock_hdr, "If": f"</work/> (<{cur_tok}>)"},
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=spec_policy,
            before={"resources": resources},
            operation={
                "request_uri": "/work/a.ics",
                "if_header": f"</work/> (<{cur_tok}>)",
                "expected_statuses": [204],
            },
            response={"status": unlock_ok.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-006")
async def test_i_sync_006_acl_no_oracle_on_propfind_acl_and_freebusy(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-SYNC-006: PROPFIND DAV:acl, free-busy-query, ACL, and UNLOCK never leak tokens without DAV:read."""
    alice_hdr = user_headers("alice")
    bob_hdr = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/work/", headers=alice_hdr)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/work/a.ics",
            headers={**alice_hdr, **ICS_HEADERS},
            body=make_ics("u-a", "A"),
        )
    ).status == 201
    pf = await multi_user_bridge.request(
        "PROPFIND",
        "/work/",
        headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
        body=b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>',
    )
    cur_tok = parse_multistatus_verbatim(pf.body).entries[0].propstats[0].props[0].text
    assert cur_tok
    stale_tok = "data:,0000000000000000:0"

    # Bob has read-acl + write-acl + read-free-busy + unlock, WITHOUT DAV:read.
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/work/",
            headers=alice_hdr,
            body=(
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
                b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
                b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
                b"<D:grant><D:privilege><D:read-acl/></D:privilege>"
                b"<D:privilege><D:write-acl/></D:privilege>"
                b"<D:privilege><C:read-free-busy/></D:privilege>"
                b"<D:privilege><D:unlock/></D:privilege></D:grant></D:ace>"
                b"</D:acl>"
            ),
        )
    ).status == 200

    # Untagged If on PROPFIND <D:acl/>, ACL, and free-busy-query MUST deny with 403 <D:need-privileges/>.
    for method, headers, body in (
        (
            "PROPFIND",
            {**bob_hdr, **XML_HEADERS, "Depth": "0"},
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>',
        ),
        ("ACL", {**bob_hdr, **XML_HEADERS}, grant_bob_acl("read-acl")),
        (
            "REPORT",
            {**bob_hdr, **XML_HEADERS, "Depth": "1"},
            b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260801T000000Z" end="20260901T000000Z"/></C:free-busy-query>',
        ),
    ):
        for tok in (cur_tok, stale_tok):
            resp = await multi_user_bridge.request(
                method, "/work/", headers={**headers, "If": f"(<{tok}>)"}, body=body
            )
            assert resp.status == 403
            assert extract_dav_error_tag(resp.body) == "{DAV:}need-privileges"

    # Anonymous free-busy-query with If preserves RFC 4791 §7.10 404 opacity.
    fb_anon = await multi_user_bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "1", "If": f"(<{cur_tok}>)"},
        body=b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260801T000000Z" end="20260901T000000Z"/></C:free-busy-query>',
    )
    assert fb_anon.status == 404

    # Non-creator Bob lacking DAV:unlock gets 403 need-privileges before If on Alice's lock.
    alice_lock = await multi_user_bridge.request(
        "LOCK",
        "/work/a.ics",
        headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
        body=_EXCLUSIVE_LOCK_XML,
    )
    assert alice_lock.status == 200
    lock_hdr = alice_lock.header("Lock-Token")
    assert lock_hdr is not None
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/work/a.ics",
            headers={**alice_hdr, "If": f"({lock_hdr})"},
            body=grant_bob_acl("read"),
        )
    ).status == 200
    unlock_denied = await multi_user_bridge.request(
        "UNLOCK",
        "/work/a.ics",
        headers={**bob_hdr, "Lock-Token": lock_hdr, "If": f"</work/> (<{stale_tok}>)"},
    )
    assert unlock_denied.status == 403
    assert extract_dav_error_tag(unlock_denied.body) == "{DAV:}need-privileges"
