"""Randomized differential runner for recursive/cyclic ACL groups, enforcement, and principal REPORTs."""

from __future__ import annotations

import random
import xml.etree.ElementTree as ET
from typing import Literal

from icaldav.store.principal import PrincipalInfo

from .caldav_bridge import (
    CalDavWireBridge,
    VerbatimMultiStatusEntry,
    parse_multistatus_verbatim,
)
from .invariant_registry import evaluate_raw
from .lock_if_runner import make_multi_user_app
from .oracle_policy import ICALDAV_SERVER_POLICY
from .reference_oracle import OracleAce, OraclePrincipal, ReferenceCalDavOracle
from .scenario_runner import DEAD_PROP_NAMES, DifferentialFailure
from .wire_helpers import (
    ICS_HEADERS,
    NS_X,
    extract_dav_error_tag,
    extract_props_and_statuses,
    make_ics,
    parse_current_user_privileges,
    require_http_status_code,
    user_headers,
)

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice Admin",
    alternate_uris=("mailto:alice@example.com",),
)
_BOB = PrincipalInfo(
    user_id="bob",
    principal_path="/principals/bob/",
    calendar_home_path="/",
    email="mailto:bob@example.com",
    display_name="Bob Builder",
)
_CAROL = PrincipalInfo(
    user_id="carol",
    principal_path="/principals/carol/",
    calendar_home_path="/",
    email="mailto:carol@example.com",
    display_name="Carol Ops",
)
_SUBTEAM = PrincipalInfo(
    user_id="subteam",
    principal_path="/principals/subteam/",
    calendar_home_path="/",
    email="mailto:subteam@example.com",
    display_name="Subteam Alpha",
    group_members=("/principals/alice/",),
)
_TEAM = PrincipalInfo(
    user_id="team",
    principal_path="/principals/team/",
    calendar_home_path="/",
    email="mailto:team@example.com",
    display_name="Team Alpha",
    alternate_uris=("mailto:team@example.com",),
    group_members=("/principals/subteam/",),
)
_CYCLE_A = PrincipalInfo(
    user_id="cycle_a",
    principal_path="/principals/cycle-a/",
    calendar_home_path="/",
    email="mailto:cycle-a@example.com",
    display_name="Cycle Group A",
    group_members=("/principals/cycle-b/", "/principals/bob/"),
)
_CYCLE_B = PrincipalInfo(
    user_id="cycle_b",
    principal_path="/principals/cycle-b/",
    calendar_home_path="/",
    email="mailto:cycle-b@example.com",
    display_name="Cycle Group B",
    group_members=("/principals/cycle-a/",),
)
_ALL_PRINCIPALS = (_ALICE, _BOB, _CAROL, _SUBTEAM, _TEAM, _CYCLE_A, _CYCLE_B)
_CALLERS: tuple[tuple[str | None, str | None], ...] = (
    ("alice", "/principals/alice/"),
    ("bob", "/principals/bob/"),
    ("carol", "/principals/carol/"),
    (None, None),
)
_ACL_SUBJECTS = (
    "/principals/alice/",
    "/principals/bob/",
    "/principals/carol/",
    "/principals/subteam/",
    "/principals/team/",
    "/principals/cycle-a/",
    "/principals/cycle-b/",
    "all",
    "authenticated",
    "unauthenticated",
    "property:{DAV:}owner",
)
_PRIV_POOL = (
    "{DAV:}all",
    "{DAV:}read",
    "{DAV:}write",
    "{DAV:}write-content",
    "{DAV:}write-properties",
    "{DAV:}bind",
    "{DAV:}unbind",
    "{DAV:}read-acl",
    "{DAV:}write-acl",
    "{DAV:}read-current-user-privilege-set",
    "{urn:ietf:params:xml:ns:caldav}read-free-busy",
)

_CUPS_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-privilege-set/></D:prop></D:propfind>'
)
_SPS_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:supported-privilege-set/></D:prop></D:propfind>'
)
_GROUP_PROPS_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop>'
    b"<D:alternate-URI-set/><D:group-member-set/><D:group-membership/>"
    b"</D:prop></D:propfind>"
)
_FREE_BUSY_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b'<C:time-range start="20260715T000000Z" end="20260716T000000Z"/>'
    b"</C:free-busy-query>"
)
_ACL_PROP_SET_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl-principal-prop-set xmlns:D="DAV:">'
    b"<D:prop><D:displayname/></D:prop>"
    b"</D:acl-principal-prop-set>"
)
_SELF_MATCH_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-match xmlns:D="DAV:"><D:self/></D:principal-match>'
)
_OWNER_MATCH_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-match xmlns:D="DAV:">'
    b"<D:principal-property><D:owner/></D:principal-property>"
    b"</D:principal-match>"
)


def _priv_xml(tag: str) -> str:
    ns, local = tag[1:].split("}", 1)
    prefix = "D" if ns == "DAV:" else "C"
    return f"<D:privilege><{prefix}:{local}/></D:privilege>"


def _ace_xml(ace: OracleAce) -> str:
    if ace.principal in ("all", "authenticated", "unauthenticated"):
        p_xml = f"<D:principal><D:{ace.principal}/></D:principal>"
    elif ace.principal == "property:{DAV:}owner":
        p_xml = "<D:principal><D:property><D:owner/></D:property></D:principal>"
    else:
        p_xml = f"<D:principal><D:href>{ace.principal}</D:href></D:principal>"
    if ace.invert:
        p_xml = f"<D:invert>{p_xml}</D:invert>"
    privs = "".join(_priv_xml(p) for p in ace.privileges)
    return f"<D:ace>{p_xml}<D:{ace.action}>{privs}</D:{ace.action}></D:ace>"


def _acl_xml(aces: tuple[OracleAce, ...]) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        + "".join(_ace_xml(a) for a in aces)
        + "</D:acl>"
    ).encode()


def _principal_search_xml(terms: tuple[str, ...], *, apply_to_pcs: bool) -> bytes:
    criteria = "".join(
        "<D:property-search><D:prop><D:displayname/></D:prop>"
        f"<D:match>{term}</D:match></D:property-search>"
        for term in terms
    )
    pcs = "<D:apply-to-principal-collection-set/>" if apply_to_pcs else ""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:principal-property-search xmlns:D="DAV:">'
        f"{criteria}<D:prop><D:displayname/></D:prop>{pcs}"
        "</D:principal-property-search>"
    ).encode()


def _extract_hrefs(xml_str: str) -> set[str]:
    root = ET.fromstring(xml_str)
    return {el.text for el in root.findall("{DAV:}href") if el.text is not None}


def _random_aces(rng: random.Random) -> tuple[OracleAce, ...]:
    # Keep alice able to reconfigure ACLs across rounds while all other privileges stay randomized.
    aces: list[OracleAce] = [
        OracleAce("/principals/alice/", "grant", ("{DAV:}write-acl",))
    ]
    for _ in range(rng.randint(2, 5)):
        principal = rng.choice(_ACL_SUBJECTS)
        action: Literal["grant", "deny"] = rng.choice(["grant", "grant", "deny"])
        privs = tuple(rng.sample(_PRIV_POOL, k=rng.randint(1, 3)))
        aces.append(OracleAce(principal, action, privs, invert=rng.random() < 0.2))
    aces.append(OracleAce("/principals/alice/", "grant", ("{DAV:}all",)))
    return tuple(aces)


def _check_403_need_privileges(label: str, status: int, body: bytes) -> None:
    if status == 403 and extract_dav_error_tag(body) != "{DAV:}need-privileges":
        raise DifferentialFailure(
            f"{label}: expected <DAV:need-privileges> on 403, got {body[:200]!r}"
        )


async def _check_supported_privilege_set(
    bridge: CalDavWireBridge, target_res: str
) -> None:
    resp = await bridge.request(
        "PROPFIND",
        target_res,
        headers={"Depth": "0", **user_headers("alice", xml=True)},
        body=_SPS_BODY,
    )
    assert resp.status == 207
    statuses, xml_map = extract_props_and_statuses(resp.body)
    assert statuses["{DAV:}supported-privilege-set"] == 200
    violations = evaluate_raw(
        "acl_privilege_tree_and_current_user_set",
        policy=ICALDAV_SERVER_POLICY,
        operation={"kind": "privilege_tree"},
        response={
            "supported_privilege_set_xml": xml_map["{DAV:}supported-privilege-set"],
        },
    )
    if violations:
        raise DifferentialFailure(f"supported-privilege-set violations: {violations}")


async def _check_free_busy_enforcement(
    bridge: CalDavWireBridge,
    oracle: ReferenceCalDavOracle,
    target_col: str,
    target_res: str,
    user: str | None,
    principal: str | None,
) -> None:
    fb_col = await bridge.request(
        "REPORT",
        target_col,
        headers={"Depth": "1", **user_headers(user, xml=True)},
        body=_FREE_BUSY_BODY,
    )
    can_fb_col = oracle.has_privilege(
        target_col, principal, "{urn:ietf:params:xml:ns:caldav}read-free-busy"
    ) or oracle.has_privilege(target_col, principal, "{DAV:}read")
    expected_fb_col = 200 if can_fb_col else 404
    if fb_col.status != expected_fb_col:
        raise DifferentialFailure(
            f"free-busy-query {target_col} for {user!r}: {fb_col.status} != {expected_fb_col}"
        )
    can_fb_leaf = oracle.has_privilege(
        target_res, principal, "{urn:ietf:params:xml:ns:caldav}read-free-busy"
    ) or oracle.has_privilege(target_res, principal, "{DAV:}read")
    expected_period = b"20260715T100000Z/20260715T110000Z"
    if fb_col.status == 200 and (expected_period in fb_col.body) != can_fb_leaf:
        raise DifferentialFailure(
            f"free-busy-query {target_col} for {user!r}: "
            f"period_present={expected_period in fb_col.body} != can_fb_leaf={can_fb_leaf}"
        )

    fb_leaf = await bridge.request(
        "REPORT",
        target_res,
        headers={"Depth": "0", **user_headers(user, xml=True)},
        body=_FREE_BUSY_BODY,
    )
    expected_fb_leaf = 403 if can_fb_leaf else 404
    if fb_leaf.status != expected_fb_leaf:
        raise DifferentialFailure(
            f"free-busy-query {target_res} for {user!r}: {fb_leaf.status} != {expected_fb_leaf}"
        )


async def _check_copy_enforcement(
    bridge: CalDavWireBridge,
    oracle: ReferenceCalDavOracle,
    target_res: str,
    other_col: str,
    other_aces: tuple[OracleAce, ...],
    user: str | None,
    principal: str | None,
    step_num: int,
) -> None:
    cp_dst = f"{other_col}copied-{step_num}-{user or 'anon'}.ics"
    cp = await bridge.request(
        "COPY",
        target_res,
        headers={**user_headers(user), "Destination": cp_dst, "Overwrite": "T"},
    )
    can_copy = oracle.has_privilege(
        target_res, principal, "{DAV:}read"
    ) and oracle.has_privilege(other_col, principal, "{DAV:}bind")
    expected_cp = 201 if can_copy else 403
    if cp.status != expected_cp:
        raise DifferentialFailure(
            f"COPY {target_res}->{cp_dst} for {user!r}: {cp.status} != {expected_cp}"
        )
    _check_403_need_privileges(f"COPY {target_res}", cp.status, cp.body)
    if cp.status != 201:
        return
    needs_reset = not oracle.has_privilege(
        other_col, "/principals/alice/", "{DAV:}unbind"
    )
    if needs_reset:
        owner_acl = _acl_xml(
            (OracleAce("/principals/alice/", "grant", ("{DAV:}all",)),)
        )
        assert (
            await bridge.request(
                "ACL",
                other_col,
                headers=user_headers("alice", xml=True),
                body=owner_acl,
            )
        ).status == 200
    assert (
        await bridge.request("DELETE", cp_dst, headers=user_headers("alice"))
    ).status == 204
    if needs_reset:
        assert (
            await bridge.request(
                "ACL",
                other_col,
                headers=user_headers("alice", xml=True),
                body=_acl_xml(other_aces),
            )
        ).status == 200


async def _check_cups_and_write_enforcement(
    bridge: CalDavWireBridge,
    oracle: ReferenceCalDavOracle,
    target_col: str,
    target_res: str,
    other_col: str,
    other_aces: tuple[OracleAce, ...],
    step_num: int,
) -> None:
    prop_name = DEAD_PROP_NAMES[0]
    pp_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:{prop_name}>acl-{step_num}</X:{prop_name}></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    for user, principal in _CALLERS:
        pf = await bridge.request(
            "PROPFIND",
            target_res,
            headers={"Depth": "0", **user_headers(user, xml=True)},
            body=_CUPS_BODY,
        )
        expected_pf = (
            207
            if oracle.has_privilege(
                target_res, principal, "{DAV:}read-current-user-privilege-set"
            )
            else 403
        )
        if pf.status != expected_pf:
            raise DifferentialFailure(
                f"CUPS status on {target_res} for {user!r}: {pf.status} != {expected_pf}"
            )
        _check_403_need_privileges(f"CUPS {target_res}", pf.status, pf.body)
        if pf.status == 207:
            wire_privs = parse_current_user_privileges(pf.body)
            oracle_privs = oracle.effective_privileges(target_res, principal)
            if wire_privs != oracle_privs:
                raise DifferentialFailure(
                    f"CUPS mismatch on {target_res} for {user!r}: {wire_privs!r} != {oracle_privs!r}"
                )

        g = await bridge.request("GET", target_res, headers=user_headers(user))
        expected_get = (
            200 if oracle.has_privilege(target_res, principal, "{DAV:}read") else 403
        )
        if g.status != expected_get:
            raise DifferentialFailure(
                f"GET {target_res} for {user!r}: {g.status} != {expected_get}"
            )
        _check_403_need_privileges(f"GET {target_res}", g.status, g.body)

        pp = await bridge.request(
            "PROPPATCH", target_res, headers=user_headers(user, xml=True), body=pp_body
        )
        expected_pp = (
            207
            if oracle.has_privilege(target_res, principal, "{DAV:}write-properties")
            else 403
        )
        if pp.status != expected_pp:
            raise DifferentialFailure(
                f"PROPPATCH {target_res} for {user!r}: {pp.status} != {expected_pp}"
            )
        _check_403_need_privileges(f"PROPPATCH {target_res}", pp.status, pp.body)

        await _check_copy_enforcement(
            bridge, oracle, target_res, other_col, other_aces, user, principal, step_num
        )
        await _check_free_busy_enforcement(
            bridge, oracle, target_col, target_res, user, principal
        )


def _check_displayname_200_entry(
    label: str,
    entry: VerbatimMultiStatusEntry,
    oracle: ReferenceCalDavOracle,
) -> None:
    assert entry.href is not None
    if entry.statuses or len(entry.propstats) != 1:
        raise DifferentialFailure(
            f"{label} {entry.href!r}: expected single 200 propstat"
        )
    ps = entry.propstats[0]
    if require_http_status_code(ps.status) != 200:
        raise DifferentialFailure(f"{label} {entry.href!r}: expected 200 propstat")
    dn = ps.props_by_tag("{DAV:}displayname")
    if len(dn) != 1 or dn[0].text != oracle.principal_display_name(entry.href):
        raise DifferentialFailure(f"{label} {entry.href!r}: displayname mismatch")


def _check_acl_prop_set_entry(
    entry: VerbatimMultiStatusEntry,
    expected_code: int | None,
    oracle: ReferenceCalDavOracle,
) -> int:
    assert entry.href is not None
    if expected_code == 200:
        _check_displayname_200_entry("acl-principal-prop-set", entry, oracle)
        return 200
    if expected_code in (403, 404):
        if entry.propstats or [require_http_status_code(s) for s in entry.statuses] != [
            expected_code
        ]:
            raise DifferentialFailure(
                f"acl-principal-prop-set {entry.href!r}: expected direct {expected_code}"
            )
        return expected_code
    raise DifferentialFailure(f"acl-principal-prop-set: unexpected href {entry.href!r}")


async def _check_acl_prop_set_report(
    bridge: CalDavWireBridge,
    oracle: ReferenceCalDavOracle,
    target_res: str,
    user: str | None,
    principal: str | None,
) -> None:
    o_st, o_map = oracle.acl_principal_prop_set(target_res, principal)
    r_apps = await bridge.request(
        "REPORT",
        target_res,
        headers={"Depth": "0", **user_headers(user, xml=True)},
        body=_ACL_PROP_SET_BODY,
    )
    if r_apps.status != o_st:
        raise DifferentialFailure(
            f"acl-principal-prop-set {target_res} for {user!r}: {r_apps.status} != {o_st}"
        )
    _check_403_need_privileges("acl-principal-prop-set", r_apps.status, r_apps.body)
    if r_apps.status != 207:
        return
    ms = parse_multistatus_verbatim(r_apps.body)
    w_map: dict[str, int] = {}
    for entry in ms.entries:
        if entry.href is None or entry.href in w_map:
            raise DifferentialFailure(
                f"acl-principal-prop-set: missing/duplicate href {entry.href!r}"
            )
        w_map[entry.href] = _check_acl_prop_set_entry(
            entry, o_map.get(entry.href), oracle
        )
    if w_map != o_map:
        raise DifferentialFailure(
            f"acl-principal-prop-set {target_res} for {user!r}: {w_map!r} != {o_map!r}"
        )


async def _check_principal_match_report(
    bridge: CalDavWireBridge,
    label: str,
    target: str,
    user: str | None,
    body: bytes,
    expected_status: int,
    expected_hrefs: tuple[str, ...],
) -> None:
    resp = await bridge.request(
        "REPORT",
        target,
        headers={"Depth": "0", **user_headers(user, xml=True)},
        body=body,
    )
    if resp.status != expected_status:
        raise DifferentialFailure(
            f"{label} on {target} for {user!r}: {resp.status} != {expected_status}"
        )
    _check_403_need_privileges(label, resp.status, resp.body)
    if resp.status != 207:
        return
    ms = parse_multistatus_verbatim(resp.body)
    seen: list[str] = []
    for entry in ms.entries:
        if entry.href is None:
            raise DifferentialFailure(f"{label}: entry missing <DAV:href>")
        if entry.href in seen:
            raise DifferentialFailure(f"{label}: duplicate href {entry.href!r}")
        if entry.propstats or [require_http_status_code(s) for s in entry.statuses] != [
            200
        ]:
            raise DifferentialFailure(
                f"{label} {entry.href!r}: expected direct 200 status without propstats"
            )
        seen.append(entry.href)
    if sorted(seen) != list(expected_hrefs):
        raise DifferentialFailure(
            f"{label} on {target} for {user!r}: {sorted(seen)!r} != {list(expected_hrefs)!r}"
        )


async def _check_principal_search_report(
    bridge: CalDavWireBridge,
    oracle: ReferenceCalDavOracle,
    target: str,
    user: str | None,
    terms: tuple[str, ...],
    *,
    apply_to_pcs: bool,
    expected_status: int,
    expected_hrefs: tuple[str, ...],
) -> None:
    resp = await bridge.request(
        "REPORT",
        target,
        headers={"Depth": "0", **user_headers(user, xml=True)},
        body=_principal_search_xml(terms, apply_to_pcs=apply_to_pcs),
    )
    if resp.status != expected_status:
        raise DifferentialFailure(
            f"principal-property-search ({terms}, pcs={apply_to_pcs}) for {user!r}: "
            f"{resp.status} != {expected_status}"
        )
    _check_403_need_privileges("principal-property-search", resp.status, resp.body)
    if resp.status != 207:
        return
    ms = parse_multistatus_verbatim(resp.body)
    seen: list[str] = []
    for entry in ms.entries:
        if entry.href is None or entry.href in seen:
            raise DifferentialFailure(
                f"principal-property-search: missing/duplicate href {entry.href!r}"
            )
        _check_displayname_200_entry("principal-property-search", entry, oracle)
        seen.append(entry.href)
    if sorted(seen) != list(expected_hrefs):
        raise DifferentialFailure(
            f"principal-property-search ({terms}, pcs={apply_to_pcs}) for {user!r}: "
            f"{sorted(seen)!r} != {list(expected_hrefs)!r}"
        )


async def _check_principal_reports(
    bridge: CalDavWireBridge,
    oracle: ReferenceCalDavOracle,
    target_col: str,
    target_res: str,
    live_store_hrefs: set[str],
    rng: random.Random,
) -> None:
    term_pool = ("alpha", "cycle", "alice", "bob", "team", "ops")
    store_hrefs = tuple(sorted(live_store_hrefs))
    for user, principal in _CALLERS:
        await _check_acl_prop_set_report(bridge, oracle, target_res, user, principal)
        o_st, o_self = oracle.principal_match(
            "/principals/", self_match=True, caller=principal
        )
        await _check_principal_match_report(
            bridge,
            "principal-match self",
            "/principals/",
            user,
            _SELF_MATCH_BODY,
            o_st,
            o_self,
        )
        o_st, o_own = oracle.principal_match(
            target_col, self_match=False, caller=principal, store_hrefs=store_hrefs
        )
        await _check_principal_match_report(
            bridge,
            "principal-match owner",
            target_col,
            user,
            _OWNER_MATCH_BODY,
            o_st,
            o_own,
        )
        terms = tuple(rng.sample(term_pool, k=rng.choice([1, 2])))
        apply_to_pcs = rng.choice([False, True])
        search_target = target_col if apply_to_pcs else "/principals/"
        o_st, o_search = oracle.principal_property_search(
            search_target, terms, apply_to_pcs=apply_to_pcs, caller=principal
        )
        await _check_principal_search_report(
            bridge,
            oracle,
            search_target,
            user,
            terms,
            apply_to_pcs=apply_to_pcs,
            expected_status=o_st,
            expected_hrefs=o_search,
        )


async def _check_put_delete_move_enforcement(
    bridge: CalDavWireBridge,
    oracle: ReferenceCalDavOracle,
    target_col: str,
    other_col: str,
    live_store_hrefs: set[str],
    round_idx: int,
) -> None:
    for user, principal in _CALLERS:
        new_href = f"{target_col}new-{round_idx}-{user or 'anon'}.ics"
        uid = f"uid-enf-{round_idx}-{user or 'anon'}"
        put_resp = await bridge.request(
            "PUT",
            new_href,
            headers={**ICS_HEADERS, **user_headers(user)},
            # Use a distinct day outside _FREE_BUSY_BODY so leftover files never mask /shared/e1.ics opacity checks.
            body=make_ics(uid, "ACL Put").replace(b"20260715T1", b"20260720T1"),
        )
        expected_put = (
            201 if oracle.has_privilege(target_col, principal, "{DAV:}bind") else 403
        )
        if put_resp.status != expected_put:
            raise DifferentialFailure(
                f"PUT create {new_href} for {user!r}: {put_resp.status} != {expected_put}"
            )
        _check_403_need_privileges(f"PUT {new_href}", put_resp.status, put_resp.body)
        if put_resp.status != 201:
            continue
        mv_dst = f"{other_col}moved-{round_idx}-{user or 'anon'}.ics"
        mv = await bridge.request(
            "MOVE",
            new_href,
            headers={**user_headers(user), "Destination": mv_dst, "Overwrite": "T"},
        )
        can_move = oracle.has_privilege(
            target_col, principal, "{DAV:}unbind"
        ) and oracle.has_privilege(other_col, principal, "{DAV:}bind")
        expected_mv = 201 if can_move else 403
        if mv.status != expected_mv:
            raise DifferentialFailure(
                f"MOVE {new_href}->{mv_dst} for {user!r}: {mv.status} != {expected_mv}"
            )
        _check_403_need_privileges(f"MOVE {new_href}", mv.status, mv.body)
        del_parent, del_target = (
            (other_col, mv_dst) if mv.status == 201 else (target_col, new_href)
        )
        live_store_hrefs.add(del_target)
        dl = await bridge.request("DELETE", del_target, headers=user_headers(user))
        expected_del = (
            204 if oracle.has_privilege(del_parent, principal, "{DAV:}unbind") else 403
        )
        if dl.status != expected_del:
            raise DifferentialFailure(
                f"DELETE {del_target} for {user!r}: {dl.status} != {expected_del}"
            )
        _check_403_need_privileges(f"DELETE {del_target}", dl.status, dl.body)
        if dl.status == 204:
            live_store_hrefs.discard(del_target)


async def _check_group_props_bidirectionality(
    bridge: CalDavWireBridge, oracle: ReferenceCalDavOracle
) -> None:
    for p in _ALL_PRINCIPALS:
        r = await bridge.request(
            "PROPFIND",
            p.principal_path,
            headers={"Depth": "0", **user_headers("alice", xml=True)},
            body=_GROUP_PROPS_BODY,
        )
        if r.status != 207:
            raise DifferentialFailure(
                f"PROPFIND group props on {p.principal_path} returned {r.status}"
            )
        statuses, xml_map = extract_props_and_statuses(r.body)
        if statuses["{DAV:}alternate-URI-set"] != 200:
            raise DifferentialFailure(
                f"alternate-URI-set status on {p.principal_path}: {statuses}"
            )
        if _extract_hrefs(xml_map["{DAV:}alternate-URI-set"]) != set(p.alternate_uris):
            raise DifferentialFailure(
                f"alternate-URI-set mismatch on {p.principal_path}"
            )
        if _extract_hrefs(
            xml_map["{DAV:}group-member-set"]
        ) != oracle.direct_group_members(p.principal_path):
            raise DifferentialFailure(
                f"group-member-set mismatch on {p.principal_path}"
            )
        if _extract_hrefs(
            xml_map["{DAV:}group-membership"]
        ) != oracle.direct_group_membership(p.principal_path):
            raise DifferentialFailure(
                f"group-membership mismatch on {p.principal_path}"
            )


async def run_acl_groups_differential(seed: int, *, rounds: int = 4) -> None:
    """Randomized multi-principal recursive/cyclic group ACL & REPORT differential check."""
    rng = random.Random(seed)
    oracle = ReferenceCalDavOracle()
    # Owner is /principals/team/ (team -> subteam -> alice) so property:{DAV:}owner and
    # principal-match owner exercise transitive 2-hop group matching on every round.
    oracle.set_owner(_TEAM.principal_path)
    oracle.set_principals(
        tuple(
            OraclePrincipal(
                p.principal_path,
                (p.display_name or "").strip() or p.user_id,
                p.group_members,
            )
            for p in _ALL_PRINCIPALS
        )
    )
    target_col = "/shared/"
    other_col = "/other/"
    target_res = "/shared/e1.ics"

    app, store, pstore = make_multi_user_app(
        _ALL_PRINCIPALS, owner_href=_TEAM.principal_path
    )
    try:
        async with CalDavWireBridge(app=app) as bridge:
            for col in (target_col, other_col):
                assert (
                    await bridge.request(
                        "MKCALENDAR", col, headers=user_headers("alice")
                    )
                ).status == 201
            assert (
                await bridge.request(
                    "PUT",
                    target_res,
                    headers={**ICS_HEADERS, **user_headers("alice")},
                    body=make_ics("uid-acl-grp-1", "Shared Event"),
                )
            ).status == 201
            pcs_acl = (
                OracleAce("all", "grant", ("{DAV:}read",)),
                OracleAce("/principals/alice/", "grant", ("{DAV:}all",)),
            )
            oracle.set_acl("/principals/", pcs_acl)
            assert (
                await bridge.request(
                    "ACL",
                    "/principals/",
                    headers=user_headers("alice", xml=True),
                    body=_acl_xml(pcs_acl),
                )
            ).status == 200

            await _check_supported_privilege_set(bridge, target_res)
            await _check_group_props_bidirectionality(bridge, oracle)
            live_store_hrefs: set[str] = {target_res}

            for round_idx in range(rounds):
                col_aces = _random_aces(rng)
                res_aces = _random_aces(rng)
                other_aces = _random_aces(rng)
                oracle.set_acl(target_col, col_aces)
                oracle.set_acl(target_res, res_aces)
                oracle.set_acl(other_col, other_aces)
                for path, aces in (
                    (target_col, col_aces),
                    (target_res, res_aces),
                    (other_col, other_aces),
                ):
                    assert (
                        await bridge.request(
                            "ACL",
                            path,
                            headers=user_headers("alice", xml=True),
                            body=_acl_xml(aces),
                        )
                    ).status == 200
                for p in (_BOB, _CAROL, _SUBTEAM, _TEAM):
                    p_aces = _random_aces(rng)
                    oracle.set_acl(p.principal_path, p_aces)
                    assert (
                        await bridge.request(
                            "ACL",
                            p.principal_path,
                            headers=user_headers("alice", xml=True),
                            body=_acl_xml(p_aces),
                        )
                    ).status == 200

                await _check_cups_and_write_enforcement(
                    bridge,
                    oracle,
                    target_col,
                    target_res,
                    other_col,
                    other_aces,
                    round_idx,
                )
                await _check_put_delete_move_enforcement(
                    bridge, oracle, target_col, other_col, live_store_hrefs, round_idx
                )
                await _check_principal_reports(
                    bridge, oracle, target_col, target_res, live_store_hrefs, rng
                )
    finally:
        await pstore.close()
        await store.close()
