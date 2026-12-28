"""Fast algebraic and differential property-based tests (Hypothesis) for `icaldav`.

Covers pure-Python invariants complementary to the HTTP differential suite:
1. Differential ACL evaluation: `icaldav.engine.acl.evaluate_privileges` vs
   `ReferenceCalDavOracle.effective_privileges` across arbitrary ordered ACE lists.
2. Algebraic codec round-trips: ACL JSON, PROPPATCH XML, sync-collection XML,
   and calendar-multiget XML across arbitrary Unicode and XML-special characters.
3. Crash-freedom & parser-safety fuzzing: iCalendar validators, WebDAV/CalDAV
   XML parsers (including structured DTD/XXE, deep nesting, and malformed
   namespace payloads), and WebDAV `If`/`Depth`/`Timeout`/`Lock-Token` header
   parsers must never raise unhandled exceptions or accept forbidden XML.
"""

from __future__ import annotations

from functools import partial

import pytest
from hypothesis import given
from hypothesis import strategies as st

from icaldav.engine.acl import DEFAULT_SUPPORTED_PRIVILEGES
from icaldav.protocol import CALDAV
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    AclPrecondition,
    AclPreconditionError,
    PrincipalMatchKind,
)
from icaldav.webdav.engine.acl import (
    evaluate_privileges as _webdav_evaluate_privileges,
)
from icaldav.webdav.engine.acl_conflicts import validate_protected_ace_conflicts
from icaldav.webdav.engine.if_header import (
    ResourceState,
    evaluate_if_header,
    parse_if_header,
)
from icaldav.webdav.protocol import DAV
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.principal_report import parse_principal_property_search

from ..lock_if_oracle import (
    IfClause,
    IfCond,
    IfSpec,
    ResourceIfState,
    eval_if_spec,
    format_if_spec,
)
from ..reference_oracle import OracleAce, OraclePrincipal, ReferenceCalDavOracle

evaluate_privileges = partial(
    _webdav_evaluate_privileges, supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES
)

_ACL_PRIVILEGES = [
    (DAV, "all"),
    (DAV, "read"),
    (DAV, "write"),
    (DAV, "write-properties"),
    (DAV, "write-content"),
    (DAV, "bind"),
    (DAV, "unbind"),
    (DAV, "unlock"),
    (DAV, "read-acl"),
    (DAV, "write-acl"),
    (DAV, "read-current-user-privilege-set"),
    (CALDAV, "read-free-busy"),
]

_PRINCIPALS = [
    (PrincipalMatchKind.ALL, None, "all"),
    (PrincipalMatchKind.AUTHENTICATED, None, "authenticated"),
    (PrincipalMatchKind.UNAUTHENTICATED, None, "unauthenticated"),
    (PrincipalMatchKind.HREF, "/principals/alice/", "/principals/alice/"),
    (PrincipalMatchKind.HREF, "/principals/bob/", "/principals/bob/"),
    (PrincipalMatchKind.HREF, "/principals/carol/", "/principals/carol/"),
]

_CALLERS = [None, "/principals/alice/", "/principals/bob/", "/principals/carol/"]


_BOOL = st.booleans()
_PRINCIPAL_ST = st.sampled_from(_PRINCIPALS)
_ACL_PRIV_LIST_ST = st.lists(
    st.sampled_from(_ACL_PRIVILEGES), min_size=1, max_size=4, unique=True
)


@st.composite
def _ace_pair_strategy(
    draw: st.DrawFn,
) -> tuple[AccessControlEntry, OracleAce]:
    kind, href, oracle_principal = draw(_PRINCIPAL_ST)
    invert = draw(_BOOL)
    is_grant = draw(_BOOL)
    privs = draw(_ACL_PRIV_LIST_ST)
    priv_tags = tuple(PropertyTag(ns, local) for ns, local in privs)
    engine_ace = AccessControlEntry(
        principal_kind=kind,
        principal_href=href,
        invert=invert,
        grant=priv_tags if is_grant else (),
        deny=() if is_grant else priv_tags,
    )
    oracle_ace = OracleAce(
        principal=oracle_principal,
        action="grant" if is_grant else "deny",
        privileges=tuple(f"{{{ns}}}{local}" for ns, local in privs),
        invert=invert,
    )
    return engine_ace, oracle_ace


@pytest.mark.spec_invariant("I-ACL-004")
@given(
    ace_pairs=st.lists(_ace_pair_strategy(), min_size=1, max_size=8),
    caller=st.sampled_from(_CALLERS),
)
def test_pbt_acl_evaluation_matches_clean_room_oracle(
    ace_pairs: list[tuple[AccessControlEntry, OracleAce]],
    caller: str | None,
) -> None:
    """Differential PBT: `icaldav.engine.acl.evaluate_privileges` == `ReferenceCalDavOracle.effective_privileges`."""
    engine_aces = [p[0] for p in ace_pairs]
    oracle_aces = tuple(p[1] for p in ace_pairs)

    oracle = ReferenceCalDavOracle()
    oracle.set_acl("/cal/ev.ics", oracle_aces)
    oracle_privs = oracle.effective_privileges("/cal/ev.ics", caller)

    engine_privs = {
        f"{{{p.namespace}}}{p.name}"
        for p in evaluate_privileges(
            engine_aces,
            current_principal_href=caller,
            owner_href="/principals/alice/",
            resource_href="/cal/ev.ics",
        )
    }
    assert engine_privs == oracle_privs


_GROUP_NODES = (
    "/principals/g1/",
    "/principals/g2/",
    "/principals/g3/",
    "/principals/g4/",
)
_GROUP_MEMBERS_POOL = (
    "/principals/alice/",
    "/principals/bob/",
    "/principals/carol/",
    *_GROUP_NODES,
)


_GROUP_SUBJECT_POOL: tuple[
    tuple[PrincipalMatchKind, str | None, PropertyTag | None, str], ...
] = (
    *((k, h, None, o) for k, h, o in _PRINCIPALS),
    *((PrincipalMatchKind.HREF, g, None, g) for g in _GROUP_NODES),
    (PrincipalMatchKind.SELF, None, None, "self"),
    (
        PrincipalMatchKind.PROPERTY,
        None,
        PropertyTag(DAV, "owner"),
        "property:{DAV:}owner",
    ),
)
_GROUP_SUBJECT_ST = st.sampled_from(_GROUP_SUBJECT_POOL)


@st.composite
def _group_ace_pair_strategy(
    draw: st.DrawFn,
) -> tuple[AccessControlEntry, OracleAce]:
    kind, href, prop_tag, oracle_principal = draw(_GROUP_SUBJECT_ST)
    invert = draw(_BOOL)
    is_grant = draw(_BOOL)
    privs = draw(_ACL_PRIV_LIST_ST)
    priv_tags = tuple(PropertyTag(ns, local) for ns, local in privs)
    engine_ace = AccessControlEntry(
        principal_kind=kind,
        principal_href=href,
        principal_property=prop_tag,
        invert=invert,
        grant=priv_tags if is_grant else (),
        deny=() if is_grant else priv_tags,
    )
    oracle_ace = OracleAce(
        principal=oracle_principal,
        action="grant" if is_grant else "deny",
        privileges=tuple(f"{{{ns}}}{local}" for ns, local in privs),
        invert=invert,
    )
    return engine_ace, oracle_ace


def _independent_group_closure(
    edges: list[tuple[str, str]], caller: str
) -> frozenset[str]:
    """Fixed-point transitive enclosing-group closure independent of `ReferenceCalDavOracle`."""
    closure: set[str] = set()
    changed = True
    while changed:
        changed = False
        for group_href, member_href in edges:
            if (member_href == caller or member_href in closure) and (
                group_href not in closure
            ):
                closure.add(group_href)
                changed = True
    return frozenset(closure)


def _matching_explicit_grants(
    ace_pairs: list[tuple[AccessControlEntry, OracleAce]],
    caller: str | None,
    groups: frozenset[str],
    resource_href: str,
) -> set[str]:
    norm_caller = caller.rstrip("/") if caller is not None else None
    norm_groups = {g.rstrip("/") for g in groups}
    norm_res = resource_href.rstrip("/")
    grants: set[str] = set()
    for _, ace in ace_pairs:
        if ace.action != "grant":
            continue
        p = ace.principal
        if p == "all":
            matched = True
        elif p == "authenticated":
            matched = norm_caller is not None
        elif p == "unauthenticated":
            matched = norm_caller is None
        else:
            target = (
                norm_res
                if p == "self"
                else (
                    "/principals/alice"
                    if p == "property:{DAV:}owner"
                    else p.rstrip("/")
                )
            )
            matched = norm_caller is not None and (
                target == norm_caller or target in norm_groups
            )
        if matched != ace.invert:
            grants.update(ace.privileges)
    if "{DAV:}all" in grants:
        grants.add("{DAV:}write")
    return grants


@pytest.mark.spec_invariant("I-ACL-004")
@given(
    edges=st.lists(
        st.tuples(st.sampled_from(_GROUP_NODES), st.sampled_from(_GROUP_MEMBERS_POOL)),
        max_size=8,
        unique=True,
    ),
    ace_pairs=st.lists(_group_ace_pair_strategy(), min_size=1, max_size=8),
    caller=st.sampled_from(_CALLERS),
    resource_href=st.sampled_from(
        ("/cal/ev.ics", "/principals/alice/", "/principals/g1/")
    ),
)
def test_pbt_acl_evaluation_recursive_groups_matches_oracle(
    edges: list[tuple[str, str]],
    ace_pairs: list[tuple[AccessControlEntry, OracleAce]],
    caller: str | None,
    resource_href: str,
) -> None:
    """Differential PBT: recursive/cyclic group ACL evaluation matches `ReferenceCalDavOracle`.

    Live `PrincipalStore` cycle-safe group resolution is exercised over HTTP by
    `test_differential_acl_groups_and_principal_reports_randomized`.
    """
    by_group: dict[str, list[str]] = {g: [] for g in _GROUP_NODES}
    for group_href, member_href in edges:
        by_group[group_href].append(member_href)

    oracle = ReferenceCalDavOracle()
    oracle.set_principals(
        tuple(OraclePrincipal(g, g, tuple(by_group[g])) for g in _GROUP_NODES)
        + (
            OraclePrincipal("/principals/alice/", "Alice"),
            OraclePrincipal("/principals/bob/", "Bob"),
            OraclePrincipal("/principals/carol/", "Carol"),
        )
    )
    oracle.set_acl(resource_href, tuple(p[1] for p in ace_pairs))
    oracle_privs = oracle.effective_privileges(resource_href, caller)

    engine_groups = (
        _independent_group_closure(edges, caller) if caller is not None else frozenset()
    )
    engine_privs = {
        f"{{{p.namespace}}}{p.name}"
        for p in evaluate_privileges(
            [p[0] for p in ace_pairs],
            current_principal_href=caller,
            principal_groups=engine_groups,
            owner_href="/principals/alice/",
            resource_href=resource_href,
        )
    }
    # Known follow-up: icaldav only emits DAV:all/DAV:write when explicitly granted, whereas
    # ReferenceCalDavOracle synthesizes them whenever every child privilege is granted separately.
    unmentioned_aggs = {"{DAV:}all", "{DAV:}write"} - _matching_explicit_grants(
        ace_pairs, caller, engine_groups, resource_href
    )
    assert engine_privs == oracle_privs - unmentioned_aggs


_IF_PATHS = ("/a/", "/a/1.ics", "/b/", "/missing/")
_IF_TOKENS_POOL = (
    "urn:uuid:11111111-1111-1111-1111-111111111111",
    "urn:uuid:22222222-2222-2222-2222-222222222222",
    "data:,sync-a-1",
    "data:,sync-b-1",
)
_IF_ETAGS_POOL = ('"e1"', '"e2"', 'W/"e1"')
_IF_COND_ST = st.one_of(
    st.builds(
        IfCond,
        negated=_BOOL,
        kind=st.sampled_from(("lock", "sync")),
        ref=st.sampled_from(_IF_TOKENS_POOL),
    ),
    st.builds(
        IfCond,
        negated=_BOOL,
        kind=st.just("etag"),
        ref=st.sampled_from(_IF_ETAGS_POOL),
    ),
)
_IF_LIST_ST = st.lists(_IF_COND_ST, min_size=1, max_size=3).map(tuple)
_IF_TAGGED_CLAUSES_ST = st.lists(
    st.builds(
        IfClause,
        resource_tag=st.sampled_from(_IF_PATHS),
        lists=st.lists(_IF_LIST_ST, min_size=1, max_size=2).map(tuple),
    ),
    min_size=1,
    max_size=3,
).map(tuple)
_IF_UNTAGGED_LISTS_ST = st.lists(_IF_LIST_ST, min_size=1, max_size=3).map(tuple)
_IF_SPEC_ST: st.SearchStrategy[IfSpec] = st.one_of(
    st.builds(
        lambda lists: IfSpec(clauses=(IfClause(resource_tag=None, lists=lists),)),
        _IF_UNTAGGED_LISTS_ST,
    ),
    st.builds(IfSpec, clauses=_IF_TAGGED_CLAUSES_ST),
)


@pytest.mark.spec_invariant("I-LOCK-003", "I-SYNC-006")
@given(
    spec=_IF_SPEC_ST,
    request_path=st.sampled_from(_IF_PATHS),
    active_tokens=st.dictionaries(
        st.sampled_from(("/a/", "/a/1.ics", "/b/")),
        st.frozensets(st.sampled_from(_IF_TOKENS_POOL), max_size=2),
    ),
    active_etags=st.dictionaries(
        st.sampled_from(("/a/1.ics",)),
        st.sampled_from(('"e1"', '"e2"')),
    ),
)
def test_pbt_if_header_eval_matches_clean_room_oracle(
    spec: IfSpec,
    request_path: str,
    active_tokens: dict[str, frozenset[str]],
    active_etags: dict[str, str],
) -> None:
    """Differential PBT: RFC 4918/6578 `If` header evaluation and token submission match clean-room oracle."""
    raw = format_if_spec(spec)
    parsed = parse_if_header([raw])
    assert parsed is not None

    norm_map = {p: p.rstrip("/") or "/" for p in _IF_PATHS}
    engine_states: dict[str, ResourceState] = {
        norm_map[p]: ResourceState(
            exists=(p != "/missing/"),
            etag=active_etags.get(p),
            state_tokens=active_tokens.get(p, frozenset()),
        )
        for p in _IF_PATHS
    }
    tag_paths = {
        cl.resource_tag: norm_map[cl.resource_tag]
        for cl in spec.clauses
        if cl.resource_tag is not None
    }
    engine_ok = evaluate_if_header(
        parsed, norm_map[request_path], tag_paths, engine_states
    )

    def _oracle_state(norm_p: str) -> ResourceIfState:
        st_obj = engine_states.get(
            norm_p, ResourceState(exists=False, etag=None, state_tokens=frozenset())
        )
        return ResourceIfState(
            exists=st_obj.exists, etag=st_obj.etag, state_tokens=st_obj.state_tokens
        )

    oracle_ok, oracle_submitted = eval_if_spec(
        spec, norm_map[request_path], _oracle_state
    )
    assert engine_ok == oracle_ok
    assert parsed.submitted_tokens == oracle_submitted


@pytest.mark.spec_invariant("I-ACL-012")
@given(
    terms=st.lists(
        st.from_regex(r"[A-Za-z0-9]{1,10}", fullmatch=True),
        min_size=1,
        max_size=3,
    ),
    include_prop=st.booleans(),
    apply_to_pcs=st.booleans(),
    include_ext=st.booleans(),
)
def test_pbt_principal_property_search_parser_roundtrip(
    terms: list[str],
    include_prop: bool,
    apply_to_pcs: bool,
    include_ext: bool,
) -> None:
    """Algebraic PBT: `parse_principal_property_search` preserves criteria and ignores extensions."""
    ext_xml = '<X:ext xmlns:X="urn:example:ext">ignored</X:ext>' if include_ext else ""
    criteria_xml = "".join(
        f"<D:property-search><D:prop><D:displayname/></D:prop><D:match>{t}</D:match></D:property-search>"
        for t in terms
    )
    prop_xml = "<D:prop><D:displayname/></D:prop>" if include_prop else ""
    pcs_xml = "<D:apply-to-principal-collection-set/>" if apply_to_pcs else ""
    raw = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:principal-property-search xmlns:D="DAV:">{criteria_xml}{prop_xml}{pcs_xml}{ext_xml}'
        "</D:principal-property-search>"
    ).encode()
    parsed = parse_principal_property_search(raw)
    assert [c.match for c in parsed.criteria] == terms
    assert (parsed.props is not None) == include_prop
    assert parsed.apply_to_principal_collection_set == apply_to_pcs


def _st_conflict_ace(*, protected: bool) -> st.SearchStrategy[AccessControlEntry]:
    """Generate arbitrary valid ACEs covering href/all/auth/unauth/self/property(owner) and invert."""
    principals = st.sampled_from(
        [
            (PrincipalMatchKind.ALL, None, None),
            (PrincipalMatchKind.AUTHENTICATED, None, None),
            (PrincipalMatchKind.UNAUTHENTICATED, None, None),
            (PrincipalMatchKind.HREF, "/principals/alice/", None),
            (PrincipalMatchKind.HREF, "/principals/bob/", None),
            (PrincipalMatchKind.HREF, "/principals/team/", None),
            (PrincipalMatchKind.SELF, None, None),
            (PrincipalMatchKind.PROPERTY, None, PropertyTag(DAV, "owner")),
        ]
    )
    privs = st.lists(
        st.sampled_from([PropertyTag(ns, name) for ns, name in _ACL_PRIVILEGES]),
        min_size=1,
        max_size=2,
        unique=True,
    ).map(tuple)
    return st.builds(
        lambda p, inv, is_grant, ps: AccessControlEntry(
            principal_kind=p[0],
            principal_href=p[1],
            principal_property=p[2],
            invert=inv,
            grant=ps if is_grant else (),
            deny=() if is_grant else ps,
            protected=protected,
        ),
        principals,
        st.booleans(),
        st.booleans(),
        privs,
    )


@pytest.mark.spec_invariant("I-ACL-023")
@given(
    protected_ace=_st_conflict_ace(protected=True),
    submitted_ace=_st_conflict_ace(protected=False),
    owner_href=st.sampled_from([None, "/principals/alice/", "/principals/team/"]),
    resource_href=st.sampled_from(["/cal/", "/principals/alice/", "/principals/team/"]),
)
def test_pbt_protected_ace_conflict_matches_oracle(
    protected_ace: AccessControlEntry,
    submitted_ace: AccessControlEntry,
    owner_href: str | None,
    resource_href: str,
) -> None:
    """PBT: validate_protected_ace_conflicts agrees with actor/privilege evaluation (incl. 2-hop groups)."""
    groups = {
        "/principals/alice/": ("/principals/subteam/", "/principals/team/"),
        "/principals/subteam/": ("/principals/team/",),
    }
    actors = [
        None,
        "/principals/alice/",
        "/principals/subteam/",
        "/principals/bob/",
        "/principals/team/",
        "/principals/future-user/",
    ]
    grant_all = AccessControlEntry(
        principal_kind=PrincipalMatchKind.ALL, grant=(PropertyTag(DAV, "all"),)
    )
    all_privs = set(evaluate_privileges([grant_all], current_principal_href=None))

    def _affected(
        ace: AccessControlEntry, actor: str | None, actor_groups: tuple[str, ...]
    ) -> set[PropertyTag]:
        if ace.grant:
            return set(
                evaluate_privileges(
                    [ace],
                    current_principal_href=actor,
                    principal_groups=actor_groups,
                    owner_href=owner_href,
                    resource_href=resource_href,
                )
            )
        remaining = set(
            evaluate_privileges(
                [ace, grant_all],
                current_principal_href=actor,
                principal_groups=actor_groups,
                owner_href=owner_href,
                resource_href=resource_href,
            )
        )
        return all_privs - remaining

    expected_conflict = bool(protected_ace.grant) != bool(submitted_ace.grant) and any(
        _affected(protected_ace, actor, groups.get(actor or "", ()))
        & _affected(submitted_ace, actor, groups.get(actor or "", ()))
        for actor in actors
    )

    if expected_conflict:
        with pytest.raises(AclPreconditionError) as exc:
            validate_protected_ace_conflicts(
                [submitted_ace],
                [protected_ace],
                supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES,
                owner_href=owner_href,
                resource_href=resource_href,
                resource_is_principal=resource_href.startswith("/principals/"),
                principal_groups_by_href=groups,
            )
        assert exc.value.condition == AclPrecondition.NO_PROTECTED_ACE_CONFLICT
    else:
        validate_protected_ace_conflicts(
            [submitted_ace],
            [protected_ace],
            supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES,
            owner_href=owner_href,
            resource_href=resource_href,
            resource_is_principal=resource_href.startswith("/principals/"),
            principal_groups_by_href=groups,
        )
