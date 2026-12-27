"""Shared zero-fixup HTTP/XML wire helpers for `tests/spec/` compliance suites."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from typing import Any

from .caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimMultiStatusEntry,
    WireResponse,
    parse_http_status_code,
    parse_multistatus_verbatim,
)

ICS_HEADERS = {"Content-Type": "text/calendar; charset=utf-8"}
XML_HEADERS = {"Content-Type": "application/xml; charset=utf-8"}
BACKENDS: tuple[StoreBackend, ...] = ("memory",)

NS_X = "urn:example:spec"
DAV_GETETAG = "{DAV:}getetag"
DAV_SYNC_TOKEN = "{DAV:}sync-token"
DAV_NEED_PRIVILEGES = "{DAV:}need-privileges"
CALDAV_DATA = "{urn:ietf:params:xml:ns:caldav}calendar-data"

NY_VTIMEZONE_XML = (
    "BEGIN:VCALENDAR\r\nPRODID:-//Spec//EN\r\nVERSION:2.0\r\n"
    "BEGIN:VTIMEZONE\r\nTZID:US-Eastern\r\n"
    "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"
    "TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\n"
    "TZNAME:Eastern Standard Time (US &amp; Canada)\r\nEND:STANDARD\r\n"
    "BEGIN:DAYLIGHT\r\nDTSTART:19700308T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"
    "TZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\n"
    "TZNAME:Eastern Daylight Time (US &amp; Canada)\r\nEND:DAYLIGHT\r\n"
    "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
)

_ACL_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>'
)

_EMPTY_PRINCIPAL_TAGS = frozenset(
    {
        "{DAV:}all",
        "{DAV:}authenticated",
        "{DAV:}unauthenticated",
        "{DAV:}self",
    }
)
_ACE_ALLOWED_TAGS = frozenset(
    {
        "{DAV:}principal",
        "{DAV:}invert",
        "{DAV:}grant",
        "{DAV:}deny",
        "{DAV:}protected",
        "{DAV:}inherited",
    }
)


def require_http_status_code(status_line: str | None) -> int:
    """Parse a strict 3-digit HTTP status code from `<DAV:status>`, failing loudly if invalid."""
    code = parse_http_status_code(status_line)
    assert code is not None, f"Bad DAV:status: {status_line!r}"
    return code


def make_ics(uid: str, summary: str, *, prodid: str = "-//Spec//EN") -> bytes:
    """Build a minimal RFC 5545-valid VEVENT iCalendar payload (including DTSTAMP)."""
    return (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        f"PRODID:{prodid}\r\n"
        "BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\n"
        "DTSTAMP:20260715T000000Z\r\n"
        "DTSTART:20260715T100000Z\r\n"
        "DTEND:20260715T110000Z\r\n"
        f"SUMMARY:{summary}\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    ).encode()


def user_headers(user: str | None, *, xml: bool = False) -> dict[str, str]:
    """Build request headers optionally setting `X-Test-User` and XML Content-Type."""
    headers: dict[str, str] = dict(XML_HEADERS) if xml else {}
    if user is not None:
        headers["X-Test-User"] = user
    return headers


def extract_props_and_statuses(body: bytes) -> tuple[dict[str, int], dict[str, str]]:
    """Extract per-property HTTP status codes and raw 200 XML from a single-entry 207 response."""
    ms = parse_multistatus_verbatim(body)
    assert len(ms.entries) == 1, f"Expected 1 multistatus entry, got {len(ms.entries)}"
    statuses: dict[str, int] = {}
    xml_by_tag: dict[str, str] = {}
    for ps in ms.entries[0].propstats:
        code = require_http_status_code(ps.status)
        for prop in ps.props:
            if prop.tag in statuses and statuses[prop.tag] != code:
                raise AssertionError(
                    f"Conflicting statuses for {prop.tag!r}: {statuses[prop.tag]} vs {code}"
                )
            statuses[prop.tag] = code
            if code == 200:
                xml_by_tag[prop.tag] = prop.xml
    return statuses, xml_by_tag


def extract_prop_statuses(body: bytes) -> dict[str, int]:
    """Extract per-property HTTP status codes from a single-entry 207 response."""
    statuses, _ = extract_props_and_statuses(body)
    return statuses


async def get_sync_token(
    bridge: CalDavWireBridge,
    collection: str,
    *,
    headers: dict[str, str] | None = None,
) -> str:
    """PROPFIND `<DAV:sync-token>` on `collection` and return its non-empty string value."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>'
    )
    resp = await bridge.request(
        "PROPFIND",
        collection,
        headers={"Depth": "0", **XML_HEADERS, **(headers or {})},
        body=body,
    )
    if resp.status != 207:
        raise AssertionError(
            f"PROPFIND sync-token on {collection!r} returned {resp.status}"
        )
    ms = parse_multistatus_verbatim(resp.body)
    assert len(ms.entries) == 1
    assert ms.entries[0].href == collection
    for ps in ms.entries[0].propstats:
        if parse_http_status_code(ps.status) == 200:
            matches = ps.props_by_tag(DAV_SYNC_TOKEN)
            if matches:
                assert len(matches) == 1
                assert matches[0].child_tags == ()
                assert matches[0].text, f"Empty DAV:sync-token on {collection!r}"
                return matches[0].text
    raise AssertionError(f"DAV:sync-token not found on {collection!r}")


async def get_dead_prop_statuses(
    bridge: CalDavWireBridge,
    path: str,
    names: Sequence[str],
    *,
    ns: str = NS_X,
    headers: dict[str, str] | None = None,
) -> tuple[dict[str, str], dict[str, int]]:
    """PROPFIND named dead properties in `ns`; return `({tag: text} for 200 OK, {tag: status})`."""
    props_xml = "".join(f"<X:{name}/>" for name in names)
    body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:X="{ns}">'
        f"<D:prop>{props_xml}</D:prop>"
        f"</D:propfind>"
    ).encode()
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={"Depth": "0", **XML_HEADERS, **(headers or {})},
        body=body,
    )
    if resp.status != 207:
        raise AssertionError(
            f"PROPFIND dead props on {path!r} returned HTTP {resp.status}"
        )
    ms = parse_multistatus_verbatim(resp.body)
    if len(ms.entries) != 1:
        raise AssertionError(
            f"PROPFIND dead props on {path!r} returned {len(ms.entries)} entries"
        )
    found: dict[str, str] = {}
    statuses: dict[str, int] = {}
    for ps in ms.entries[0].propstats:
        code = require_http_status_code(ps.status)
        for prop in ps.props:
            statuses[prop.tag] = code
            if code == 200:
                found[prop.tag] = prop.text
    return found, statuses


async def get_dead_props(
    bridge: CalDavWireBridge,
    path: str,
    names: Sequence[str],
    *,
    ns: str = NS_X,
    headers: dict[str, str] | None = None,
) -> dict[str, str]:
    """PROPFIND named dead properties in `ns` and return `{tag: text}` for 200 OK entries."""
    found, _ = await get_dead_prop_statuses(bridge, path, names, ns=ns, headers=headers)
    return found


def parse_sync_entries(
    body: bytes,
    collection: str,
) -> tuple[list[str], list[str], str | None, bool]:
    """Parse a 207 sync-collection body strictly per RFC 6578 §3.2/§3.6.

    404 tombstones and 507 collection truncation MUST appear in direct `<DAV:status>`
    with zero `<DAV:propstat>` blocks; changed members MUST use `<DAV:propstat>` only.
    """
    ms = parse_multistatus_verbatim(body)
    changed: list[str] = []
    removed: list[str] = []
    has_507 = False
    for entry in ms.entries:
        assert entry.href is not None
        direct_codes = [require_http_status_code(s) for s in entry.statuses]
        propstat_codes = [require_http_status_code(ps.status) for ps in entry.propstats]
        if entry.href == collection and direct_codes == [507] and not propstat_codes:
            has_507 = True
        elif direct_codes == [404] and not propstat_codes:
            removed.append(entry.href)
        elif not direct_codes and 200 in propstat_codes and 404 not in propstat_codes:
            changed.append(entry.href)
        else:
            raise AssertionError(
                f"Unexpected sync-collection shape for {entry.href!r}: "
                f"direct={direct_codes!r}, propstats={propstat_codes!r}"
            )
    return changed, removed, ms.sync_token, has_507


def extract_dav_error_tag(body: bytes) -> str | None:
    """Return the first child Clark tag inside `<DAV:error>`, or None if absent/invalid."""
    if not body or not body.strip():
        return None
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    if root.tag != "{DAV:}error":
        return None
    children = list(root)
    return children[0].tag if children else None


def build_sync_collection_xml(
    token: str | None = None,
    *,
    sync_level: str = "1",
    limit: int | None = None,
    prop_xml: str = "<D:getetag/>",
) -> bytes:
    """Build a standard RFC 6578 `<DAV:sync-collection>` XML request body."""
    tok_xml = f"<D:sync-token>{token}</D:sync-token>" if token else "<D:sync-token/>"
    limit_xml = (
        f"<D:limit><D:nresults>{limit}</D:nresults></D:limit>"
        if limit is not None
        else ""
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:sync-collection xmlns:D="DAV:">'
        f"{tok_xml}<D:sync-level>{sync_level}</D:sync-level>{limit_xml}"
        f"<D:prop>{prop_xml}</D:prop>"
        "</D:sync-collection>"
    ).encode()


async def sync_delta(
    bridge: CalDavWireBridge,
    collection: str,
    token: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[list[str], list[str]]:
    """Run sync-collection from `token` and return `(changed_hrefs, removed_404_hrefs)`."""
    body = build_sync_collection_xml(token)
    resp = await bridge.request(
        "REPORT",
        collection,
        headers={"Depth": "0", **XML_HEADERS, **(headers or {})},
        body=body,
    )
    if resp.status != 207:
        raise AssertionError(
            f"sync-collection on {collection!r} returned {resp.status}"
        )
    changed, removed, _, has_507 = parse_sync_entries(resp.body, collection)
    if has_507:
        raise AssertionError(
            f"Unexpected 507 truncation on unlimited sync-collection for {collection!r}"
        )
    return changed, removed


def _extract_principal(elem: ET.Element) -> str:
    """Strictly extract canonical principal identifier from `<DAV:principal>` (zero-fixup)."""
    children = list(elem)
    if len(children) != 1:
        raise AssertionError(
            f"DAV:principal must have 1 child, got {[c.tag for c in children]}"
        )
    child = children[0]
    if child.tag == "{DAV:}href":
        assert len(child) == 0, "DAV:href must not contain child elements"
        if not child.text or child.text != child.text.strip():
            raise AssertionError(
                f"DAV:href must be non-empty without whitespace: {child.text!r}"
            )
        return child.text
    if child.tag in _EMPTY_PRINCIPAL_TAGS:
        assert len(child) == 0 and not child.text, f"{child.tag} must be EMPTY"
        return child.tag.removeprefix("{DAV:}")
    if child.tag == "{DAV:}property":
        prop_children = list(child)
        assert len(prop_children) == 1, "DAV:property must have 1 child element"
        return f"property:{prop_children[0].tag}"
    raise AssertionError(f"Invalid DAV:principal child: {child.tag!r}")


def _parse_ace_privileges(action_elem: ET.Element) -> list[str]:
    """Validate and extract privilege tags from `<DAV:grant>` or `<DAV:deny>`."""
    children = list(action_elem)
    assert children, "DAV:grant/DAV:deny must contain at least one <DAV:privilege>"
    privs: list[str] = []
    for priv in children:
        if priv.tag != "{DAV:}privilege" or len(priv) != 1:
            raise AssertionError(
                f"Malformed privilege child in ACE: {ET.tostring(priv, encoding='unicode')}"
            )
        privs.append(priv[0].tag)
    return privs


def _parse_ace_principal(ace: ET.Element) -> tuple[ET.Element, bool]:
    """Extract `(principal_elem, is_inverted)` from a `<DAV:ace>` element."""
    invert_elems = [c for c in ace if c.tag == "{DAV:}invert"]
    principal_elems = [c for c in ace if c.tag == "{DAV:}principal"]
    if len(invert_elems) + len(principal_elems) != 1:
        raise AssertionError(
            "ACE must have exactly one of <DAV:principal> or <DAV:invert>"
        )
    if invert_elems:
        inv_children = list(invert_elems[0])
        if len(inv_children) != 1 or inv_children[0].tag != "{DAV:}principal":
            raise AssertionError("DAV:invert must contain exactly one <DAV:principal>")
        return inv_children[0], True
    return principal_elems[0], False


def _parse_ace(ace: ET.Element) -> tuple[dict[str, Any], bool]:
    """Strictly validate a `<DAV:ace>` element and return `(ace_dict, is_immutable)`."""
    assert ace.tag == "{DAV:}ace", f"Unexpected child in DAV:acl: {ace.tag!r}"
    tags = [c.tag for c in ace]
    assert all(t in _ACE_ALLOWED_TAGS for t in tags), f"Unexpected ACE children: {tags}"
    assert len(tags) == len(set(tags)), f"Duplicate child tags in ACE: {tags}"
    principal_elem, is_inverted = _parse_ace_principal(ace)

    grants = [c for c in ace if c.tag == "{DAV:}grant"]
    denies = [c for c in ace if c.tag == "{DAV:}deny"]
    if len(grants) + len(denies) != 1:
        raise AssertionError("ACE must have exactly one of <DAV:grant> or <DAV:deny>")
    action_elem = grants[0] if grants else denies[0]
    protected = any(c.tag == "{DAV:}protected" for c in ace)
    inherited = any(c.tag == "{DAV:}inherited" for c in ace)
    ace_dict: dict[str, Any] = {
        "principal": _extract_principal(principal_elem),
        "invert": is_inverted,
        "action": "grant" if grants else "deny",
        "privileges": _parse_ace_privileges(action_elem),
    }
    if protected or inherited:
        ace_dict["protected"] = protected
        ace_dict["inherited"] = inherited
    return ace_dict, (protected or inherited)


def parse_acl_aces(acl_xml: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse `<DAV:acl>` strictly into `(mutable_aces, immutable_aces)`."""
    root = ET.fromstring(acl_xml)
    assert root.tag == "{DAV:}acl"
    mutable: list[dict[str, Any]] = []
    immutable: list[dict[str, Any]] = []
    for ace in root:
        ace_dict, is_immutable = _parse_ace(ace)
        (immutable if is_immutable else mutable).append(ace_dict)
    return mutable, immutable


async def set_acl_xml(
    bridge: CalDavWireBridge, target: str, acl_xml: bytes, *, as_user: str = "alice"
) -> None:
    """Issue an `ACL` request with `acl_xml` as `as_user` and assert HTTP 200."""
    resp = await bridge.request(
        "ACL", target, headers={**XML_HEADERS, **user_headers(as_user)}, body=acl_xml
    )
    assert resp.status == 200


async def fetch_acl_aces(
    bridge: CalDavWireBridge,
    path: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """PROPFIND `<DAV:acl>` on `path` and return `(mutable_aces, immutable_aces)`."""
    req_headers = {**XML_HEADERS, "Depth": "0", **(headers or {})}
    resp = await bridge.request(
        "PROPFIND", path, headers=req_headers, body=_ACL_PROPFIND
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    assert len(ms.entries) == 1
    for ps in ms.entries[0].propstats:
        code = require_http_status_code(ps.status)
        for prop in ps.props:
            if prop.tag == "{DAV:}acl":
                assert code == 200, f"Expected 200 OK for DAV:acl, got {code}"
                return parse_acl_aces(prop.xml)
    raise AssertionError(f"DAV:acl missing on {path}")


def parse_current_user_privileges(body: bytes) -> set[str]:
    """Strictly extract Clark-notation privilege tags from PROPFIND current-user-privilege-set."""
    ms = parse_multistatus_verbatim(body)
    if len(ms.entries) != 1:
        raise AssertionError(f"Expected 1 multistatus entry, got {len(ms.entries)}")
    for ps in ms.entries[0].propstats:
        for prop in ps.props_by_tag("{DAV:}current-user-privilege-set"):
            if parse_http_status_code(ps.status) != 200:
                raise AssertionError(
                    f"Expected 200 OK propstat for current-user-privilege-set, got {ps.status!r}"
                )
            elem = ET.fromstring(prop.xml)
            privs: set[str] = set()
            for child in elem:
                if child.tag != "{DAV:}privilege" or len(child) != 1:
                    raise AssertionError(
                        f"Malformed current-user-privilege-set child: {ET.tostring(child, encoding='unicode')}"
                    )
                privs.add(child[0].tag)
            return privs
    raise AssertionError(
        "DAV:current-user-privilege-set not found in PROPFIND response"
    )


def make_component_ics(
    comp_name: str, uid: str, summary: str, *, extra_lines: str = ""
) -> bytes:
    """Build a minimal valid VEVENT, VTODO, or VJOURNAL iCalendar payload."""
    dt_lines = (
        "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        if comp_name == "VEVENT"
        else ""
    )
    return (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        f"BEGIN:{comp_name}\r\nUID:{uid}\r\n"
        f"{dt_lines}{extra_lines}"
        f"SUMMARY:{summary}\r\n"
        f"END:{comp_name}\r\nEND:VCALENDAR\r\n"
    ).encode()


def build_multiget_body(hrefs: list[str], *, props: list[str]) -> bytes:
    """Build a `<C:calendar-multiget>` request body for `hrefs` and `props`."""
    prop_xml = "".join(props)
    href_xml = "".join(f"<D:href>{h}</D:href>" for h in hrefs)
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop>{prop_xml}</D:prop>"
        f"{href_xml}"
        "</C:calendar-multiget>"
    ).encode()


def multiget_ok_entry_dict(entry: VerbatimMultiStatusEntry) -> dict[str, object]:
    """Summarize a multistatus entry's 200 OK properties and non-200 counts."""
    ok_props: dict[str, str] = {}
    non_200 = 0
    for ps in entry.propstats:
        if parse_http_status_code(ps.status) == 200:
            for prop in ps.props:
                assert prop.tag not in ok_props, f"Duplicate {prop.tag} in 200 propstat"
                ok_props[prop.tag] = prop.text
        else:
            non_200 += 1
    return {
        "href": entry.href,
        "ok_props": ok_props,
        "non_200_propstat_count": non_200,
        "direct_statuses": list(entry.statuses),
    }


def build_calendar_query_body(filter_xml: str) -> bytes:
    """Build a `<C:calendar-query>` request body requesting `<D:getetag/>`."""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:prop><D:getetag/></D:prop>"
        f"<C:filter>{filter_xml}</C:filter>"
        "</C:calendar-query>"
    ).encode()


def build_tz_query_body(filter_xml: str, extra_children: str) -> bytes:
    """Build a `<C:calendar-query>` request body with extra children (e.g. `<C:timezone>`)."""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" '
        'xmlns:X="urn:ext">'
        "<D:prop><D:getetag/></D:prop>"
        f"<C:filter>{filter_xml}</C:filter>"
        f"{extra_children}"
        "</C:calendar-query>"
    ).encode()


def extract_matched_hrefs(body: bytes) -> list[str]:
    """Extract all `<D:href>` entries from a verbatim 207 multistatus response."""
    ms = parse_multistatus_verbatim(body)
    hrefs: list[str] = []
    for entry in ms.entries:
        assert entry.href is not None
        hrefs.append(entry.href)
    return hrefs


def query_matched_response(rep: WireResponse) -> dict[str, object]:
    """Return `{status, matched_hrefs}` for a `calendar-query` wire response."""
    return {
        "status": rep.status,
        "matched_hrefs": extract_matched_hrefs(rep.body) if rep.status == 207 else [],
    }


def grant_bob_acl(*priv_names: str) -> bytes:
    """Build an ACL XML body granting Alice `DAV:all` and Bob the named privileges."""
    priv_xml = "".join(f"<D:privilege><D:{p}/></D:privilege>" for p in priv_names)
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:acl xmlns:D="DAV:">'
        "<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        "<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        "<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        f"<D:grant>{priv_xml}</D:grant></D:ace>"
        "</D:acl>"
    ).encode()


def build_sync_body(
    sync_token: str = "",
    *,
    sync_level: str | None = "1",
    limit: int | None = None,
    props_xml: str = "<D:getetag/>",
) -> bytes:
    """Build a `<D:sync-collection>` REPORT request body."""
    token_xml = (
        f"<D:sync-token>{sync_token}</D:sync-token>"
        if sync_token
        else "<D:sync-token/>"
    )
    level_xml = (
        f"<D:sync-level>{sync_level}</D:sync-level>" if sync_level is not None else ""
    )
    limit_xml = (
        f"<D:limit><D:nresults>{limit}</D:nresults></D:limit>"
        if limit is not None
        else ""
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:sync-collection xmlns:D="DAV:" '
        'xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:example">'
        f"{token_xml}{level_xml}{limit_xml}"
        f"<D:prop>{props_xml}</D:prop>"
        "</D:sync-collection>"
    ).encode()
