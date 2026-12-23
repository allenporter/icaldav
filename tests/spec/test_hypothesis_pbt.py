"""Fast algebraic and differential property-based tests (Hypothesis) for `icaldav`.

Covers pure-Python invariants complementary to the HTTP differential suite:
1. Differential ACL evaluation: `icaldav.engine.acl.evaluate_privileges` vs
   `ReferenceCalDavOracle.effective_privileges` across arbitrary ordered ACE lists.
2. Algebraic codec round-trips: ACL JSON, PROPPATCH XML, sync-collection XML,
   and calendar-multiget XML across arbitrary Unicode and XML-special characters.
3. Crash-freedom fuzzing: iCalendar validators and WebDAV/CalDAV XML parsers
   must never raise unexpected exceptions on arbitrary text or binary inputs.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from icaldav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    deserialize_acl,
    evaluate_privileges,
    serialize_acl,
)
from icaldav.engine.validation import (
    validate_calendar_object,
    validate_calendar_timezone,
)
from icaldav.store.types import PropertyTag
from icaldav.xml.acl import parse_acl_request
from icaldav.xml.namespaces import CALDAV, DAV
from icaldav.xml.proppatch import build_proppatch_xml, parse_proppatch_request
from icaldav.xml.report import (
    build_calendar_multiget_xml,
    build_sync_collection_xml,
    parse_calendar_multiget,
    parse_calendar_query,
    parse_free_busy_query,
    parse_sync_collection,
)

from .reference_oracle import OracleAce, ReferenceCalDavOracle
from .wire_helpers import NS_X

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

# Valid XML 1.0 character strategy (excludes C0 control chars except \t, \n, \r)
_XML_TEXT = st.text(
    alphabet=st.characters(
        blacklist_categories=("Cs",),
        blacklist_characters="".join(
            chr(c) for c in range(0x20) if c not in (0x09, 0x0A, 0x0D)
        )
        + "\ufffe\uffff",
    ),
    max_size=40,
)


@st.composite
def _ace_pair_strategy(
    draw: st.DrawFn,
) -> tuple[AccessControlEntry, OracleAce]:
    kind, href, oracle_principal = draw(st.sampled_from(_PRINCIPALS))
    invert = draw(st.booleans())
    is_grant = draw(st.booleans())
    privs = draw(
        st.lists(st.sampled_from(_ACL_PRIVILEGES), min_size=1, max_size=4, unique=True)
    )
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


@settings(max_examples=200, deadline=None)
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


@settings(max_examples=150, deadline=None)
@given(ace_pairs=st.lists(_ace_pair_strategy(), min_size=0, max_size=6))
def test_pbt_acl_json_roundtrip(
    ace_pairs: list[tuple[AccessControlEntry, OracleAce]],
) -> None:
    """Algebraic round-trip: deserialize_acl(serialize_acl(aces)) == aces."""
    aces = [p[0] for p in ace_pairs]
    assert deserialize_acl(serialize_acl(aces)) == aces


@settings(max_examples=150, deadline=None)
@given(
    set_vals=st.dictionaries(
        st.sampled_from(["tag", "note", "label"]),
        _XML_TEXT,
        max_size=3,
    ),
    remove_names=st.lists(st.sampled_from(["old1", "old2"]), max_size=2, unique=True),
)
def test_pbt_proppatch_xml_roundtrip(
    set_vals: dict[str, str],
    remove_names: list[str],
) -> None:
    """Algebraic round-trip: parse_proppatch_request(build_proppatch_xml(...)) preserves dead props."""
    set_props = {PropertyTag(NS_X, k): v for k, v in set_vals.items()}
    rem_props = [PropertyTag(NS_X, k) for k in remove_names]
    xml_bytes = build_proppatch_xml(set_props=set_props, remove_props=rem_props)
    parsed_set, parsed_rem = parse_proppatch_request(xml_bytes)
    # XML 1.0 §2.11 normalizes \r\n and \r to \n in parsed element text
    expected_set = {
        k: v.replace("\r\n", "\n").replace("\r", "\n") for k, v in set_props.items()
    }
    assert parsed_set == expected_set
    assert parsed_rem == rem_props


@settings(max_examples=150, deadline=None)
@given(
    token=st.one_of(
        st.just(""),
        st.from_regex(r"urn:sync:[a-z0-9]{1,12}", fullmatch=True),
    ),
    limit=st.one_of(st.none(), st.integers(min_value=1, max_value=500)),
)
def test_pbt_sync_collection_xml_roundtrip(
    token: str,
    limit: int | None,
) -> None:
    """Algebraic round-trip: parse_sync_collection(build_sync_collection_xml(...)) preserves token and limit."""
    xml_bytes = build_sync_collection_xml(sync_token=token, limit=limit)
    parsed = parse_sync_collection(xml_bytes)
    assert (parsed.sync_token or "") == token
    assert parsed.limit == limit


@settings(max_examples=100, deadline=None)
@given(
    hrefs=st.lists(
        st.from_regex(r"/cal/[a-z0-9_-]{1,12}\.ics", fullmatch=True),
        min_size=1,
        max_size=6,
        unique=True,
    ),
)
def test_pbt_calendar_multiget_xml_roundtrip(hrefs: list[str]) -> None:
    """Algebraic round-trip: parse_calendar_multiget(build_calendar_multiget_xml(...)) preserves hrefs."""
    xml_bytes = build_calendar_multiget_xml(hrefs=hrefs)
    parsed = parse_calendar_multiget(xml_bytes)
    assert parsed.hrefs == hrefs


@settings(max_examples=200, deadline=None)
@given(payload=st.text(max_size=200))
def test_pbt_calendar_validators_never_crash(payload: str) -> None:
    """Fuzz: validate_calendar_object and validate_calendar_timezone never raise on arbitrary text."""
    res = validate_calendar_object(payload)
    assert res.error_condition is None or isinstance(res.error_condition, str)
    tz_err = validate_calendar_timezone(payload)
    assert tz_err is None or isinstance(tz_err, str)


@settings(max_examples=200, deadline=None)
@given(raw=st.binary(max_size=250))
def test_pbt_xml_parsers_only_raise_value_error(raw: bytes) -> None:
    """Fuzz: WebDAV/CalDAV XML parsers reject arbitrary binary input cleanly via ValueError."""
    for parser in (
        parse_calendar_query,
        parse_free_busy_query,
        parse_sync_collection,
        parse_acl_request,
        parse_proppatch_request,
    ):
        try:
            parser(raw)
        except ValueError:
            pass
