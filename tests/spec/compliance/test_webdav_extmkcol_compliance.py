"""Live wire compliance suite for `I-EXTMKCOL-001` .. `I-EXTMKCOL-004` (RFC 5689)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app as create_caldav_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import MemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, CollectionKind, PrincipalInfo
from icaldav.webdav.protocol import DAV, DavProp, qname
from icaldav.webdav.server.auth import dict_basic_verifier
from icaldav.webdav.server.router import create_app as create_webdav_app
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.sqlite import SQLiteStore as WebDavSQLiteStore
from icaldav.webdav.store.types import CollectionPath

from ..caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    WireResponse,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import BACKENDS, XML_HEADERS, require_http_status_code

_DAV_COLLECTION_TAG = "{DAV:}collection"
_DAV_RESOURCETYPE_TAG = qname(DAV, DavProp.RESOURCETYPE)
_DAV_DISPLAYNAME_TAG = qname(DAV, DavProp.DISPLAYNAME)
_DAV_GETETAG_TAG = qname(DAV, DavProp.GETETAG)
_DAV_PROPSTAT_TAG = "{DAV:}propstat"
_DAV_PROP_TAG = "{DAV:}prop"
_DAV_STATUS_TAG = "{DAV:}status"
_DAV_ERROR_TAG = "{DAV:}error"
_CALDAV_DESC_TAG = "{urn:ietf:params:xml:ns:caldav}calendar-description"

_XFAIL_UNIMPLEMENTED = pytest.mark.xfail(
    strict=True,
    reason="RFC 5689 extended MKCOL is not yet implemented",
)

_ORDINARY_MKCOL_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:mkcol xmlns:D="DAV:" xmlns:X="http://example.com/ext/">'
    b"<X:ignored-ext/>"
    b"<D:set><D:prop>"
    b"<D:resourcetype><D:collection/></D:resourcetype>"
    b"<D:displayname>Projects</D:displayname>"
    b"</D:prop></D:set></D:mkcol>"
)


def _make_webdav_store(backend: StoreBackend) -> WebDavStore:
    if backend == "memory":
        return MemoryWebDavStore()
    return WebDavSQLiteStore(":memory:")


def _make_caldav_store(backend: StoreBackend) -> CalendarStore:
    if backend == "memory":
        return MemoryStore()
    return SQLiteStore(":memory:")


def _is_xml_content_type(resp: WireResponse) -> bool:
    ctype = resp.header("Content-Type") or ""
    media = ctype.split(";", 1)[0].strip().lower()
    return media in ("application/xml", "text/xml") or media.endswith("+xml")


def _parse_mkcol_response_xml(
    body: bytes,
) -> tuple[str | None, dict[str, int], dict[str, list[str]]]:
    """Parse a raw XML response body without assuming root tag or normalizing status."""
    if not body:
        return None, {}, {}
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None, {}, {}
    statuses: dict[str, int] = {}
    errors: dict[str, list[str]] = {}
    for ps in root.findall(_DAV_PROPSTAT_TAG):
        status_el = ps.find(_DAV_STATUS_TAG)
        prop_el = ps.find(_DAV_PROP_TAG)
        if status_el is None or status_el.text is None or prop_el is None:
            continue
        code = require_http_status_code(status_el.text)
        err_el = ps.find(_DAV_ERROR_TAG)
        conds = [child.tag for child in err_el] if err_el is not None else []
        for prop_child in prop_el:
            statuses[prop_child.tag] = code
            if conds:
                errors[prop_child.tag] = conds
    return root.tag, statuses, errors


async def _inspect_collection_after(
    bridge: CalDavWireBridge, href: str, prop_xml: bytes
) -> dict[str, object]:
    pf = await bridge.request(
        "PROPFIND",
        href,
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:prop><D:resourcetype/>" + prop_xml + b"</D:prop></D:propfind>"
        ),
        headers={**XML_HEADERS, "Depth": "0"},
    )
    if pf.status == 404:
        return {"collection_exists": False, "resourcetypes": [], "props": {}}
    assert pf.status == 207
    entry = parse_multistatus_verbatim(pf.body).entries[0]
    rtypes: list[str] = []
    props: dict[str, str] = {}
    for ps in entry.propstats:
        if ps.statuses and require_http_status_code(ps.statuses[0]) == 200:
            for prop in ps.props:
                if prop.tag == _DAV_RESOURCETYPE_TAG:
                    rtypes.extend(prop.child_tags)
                elif prop.text is not None:
                    props[prop.tag] = prop.text
    return {"collection_exists": True, "resourcetypes": rtypes, "props": props}


def _success_response_obs(resp: WireResponse) -> dict[str, object]:
    body_is_empty = len(resp.body) == 0
    if body_is_empty:
        return {"status": resp.status, "body_is_empty": True}
    root_tag, statuses, _ = _parse_mkcol_response_xml(resp.body)
    return {
        "status": resp.status,
        "body_is_empty": False,
        "content_type_is_xml": _is_xml_content_type(resp),
        "root_tag": root_tag,
        "propstat_statuses": statuses,
    }


@pytest.mark.parametrize("backend", BACKENDS)
@_XFAIL_UNIMPLEMENTED
@pytest.mark.spec_invariant("I-EXTMKCOL-001")
async def test_options_advertises_extended_mkcol(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 5689 §3.1: OPTIONS DAV header includes 'extended-mkcol'."""
    store = _make_webdav_store(backend)
    app = create_webdav_app(store)

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request("OPTIONS", "/")
        dav_raw = resp.header("DAV") or ""
        tokens = [tok.strip() for tok in dav_raw.split(",") if tok.strip()]
        assert (
            evaluate_raw(
                "extmkcol_discovery_and_request_validation",
                operation={"kind": "options_capability"},
                response={"status": resp.status, "dav_tokens": tokens},
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("error_class", "body", "headers"),
    [
        ("non_xml", b"plain body", {"Content-Type": "text/plain"}),
        (
            "wrong_root",
            b'<?xml version="1.0"?><D:propfind xmlns:D="DAV:"/>',
            XML_HEADERS,
        ),
    ],
)
@pytest.mark.spec_invariant("I-EXTMKCOL-001")
async def test_reject_unsupported_mkcol_body_controls(
    backend: StoreBackend,
    error_class: str,
    body: bytes,
    headers: dict[str, str],
    spec_policy: PolicyConfig,
) -> None:
    """RFC 5689 §3 (passing control): non-XML and non-DAV:mkcol bodies are rejected without creating a collection."""
    store = _make_webdav_store(backend)
    app = create_webdav_app(store)

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request("MKCOL", "/bad/", body=body, headers=headers)
        exists = (
            await bridge.request("PROPFIND", "/bad/", headers={"Depth": "0"})
        ).status != 404
        assert (
            evaluate_raw(
                "extmkcol_discovery_and_request_validation",
                operation={
                    "kind": "reject_invalid_request_body",
                    "error_class": error_class,
                },
                response={"status": resp.status},
                after={"collection_exists": exists},
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("error_class", "body"),
    [
        ("malformed_xml", b"<D:mkcol"),
        ("empty_mkcol", b'<?xml version="1.0"?><D:mkcol xmlns:D="DAV:"/>'),
    ],
)
@_XFAIL_UNIMPLEMENTED
@pytest.mark.spec_invariant("I-EXTMKCOL-001")
async def test_reject_malformed_or_empty_mkcol_xml(
    backend: StoreBackend,
    error_class: str,
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """RFC 5689 §3/§5.1: malformed XML or empty DAV:mkcol returns 400 (or 422 for empty_mkcol)."""
    store = _make_webdav_store(backend)
    app = create_webdav_app(store)

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request("MKCOL", "/bad/", body=body, headers=XML_HEADERS)
        exists = (
            await bridge.request("PROPFIND", "/bad/", headers={"Depth": "0"})
        ).status != 404
        assert (
            evaluate_raw(
                "extmkcol_discovery_and_request_validation",
                operation={
                    "kind": "reject_invalid_request_body",
                    "error_class": error_class,
                },
                response={"status": resp.status},
                after={"collection_exists": exists},
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("target_href", "expected_status"),
    [
        ("/existing/", 405),
        ("/missing-parent/child/", 409),
    ],
)
@pytest.mark.spec_invariant("I-EXTMKCOL-001")
async def test_standard_mkcol_status_codes_controls(
    backend: StoreBackend,
    target_href: str,
    expected_status: int,
    spec_policy: PolicyConfig,
) -> None:
    """RFC 5689 §3.2 (passing control): mapped URI returns 405 and missing parent returns 409."""
    store = _make_webdav_store(backend)
    await store.create_collection(CollectionPath(path="/existing"))
    app = create_webdav_app(store)

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request(
            "MKCOL", target_href, body=_ORDINARY_MKCOL_BODY, headers=XML_HEADERS
        )
        still_exists = (
            await bridge.request("PROPFIND", "/existing/", headers={"Depth": "0"})
        ).status == 207
        child_missing = (
            await bridge.request(
                "PROPFIND", "/missing-parent/child/", headers={"Depth": "0"}
            )
        ).status == 404
        assert (
            evaluate_raw(
                "extmkcol_discovery_and_request_validation",
                operation={
                    "kind": "standard_mkcol_status_codes",
                    "expected_status": expected_status,
                },
                response={"status": resp.status},
                after={"unchanged": still_exists and child_missing},
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@_XFAIL_UNIMPLEMENTED
@pytest.mark.spec_invariant("I-EXTMKCOL-002")
async def test_create_collection_with_props(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 5689 §3: extended MKCOL creates collection, persists props, and ignores unknown XML extensions."""
    store = _make_webdav_store(backend)
    app = create_webdav_app(store)

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request(
            "MKCOL", "/projects/", body=_ORDINARY_MKCOL_BODY, headers=XML_HEADERS
        )
        after = await _inspect_collection_after(
            bridge, "/projects/", b"<D:displayname/>"
        )
        assert (
            evaluate_raw(
                "extmkcol_collection_creation",
                operation={
                    "kind": "create_collection_with_props",
                    "expected_resourcetypes": [_DAV_COLLECTION_TAG],
                    "expected_props": {_DAV_DISPLAYNAME_TAG: "Projects"},
                    "requested_props": [_DAV_RESOURCETYPE_TAG, _DAV_DISPLAYNAME_TAG],
                },
                response=_success_response_obs(resp),
                after=after,
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@_XFAIL_UNIMPLEMENTED
@pytest.mark.spec_invariant("I-EXTMKCOL-002")
async def test_create_collection_omitted_resourcetype(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 5689 §3: extended MKCOL omitting DAV:resourcetype follows ExtendedMkcolOmittedResourcetypeMode."""
    store = _make_webdav_store(backend)
    app = create_webdav_app(store)
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:"><D:set><D:prop>'
        b"<D:displayname>Notes</D:displayname>"
        b"</D:prop></D:set></D:mkcol>"
    )

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request("MKCOL", "/notes/", body=body, headers=XML_HEADERS)
        after = await _inspect_collection_after(bridge, "/notes/", b"<D:displayname/>")
        assert (
            evaluate_raw(
                "extmkcol_collection_creation",
                operation={
                    "kind": "create_collection_omitted_resourcetype",
                    "expected_resourcetypes": [_DAV_COLLECTION_TAG],
                    "expected_props": {_DAV_DISPLAYNAME_TAG: "Notes"},
                    "requested_props": [_DAV_DISPLAYNAME_TAG],
                },
                response=_success_response_obs(resp),
                after=after,
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@_XFAIL_UNIMPLEMENTED
@pytest.mark.spec_invariant("I-EXTMKCOL-002")
async def test_multiple_set_document_order(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 5689 §3: multiple DAV:set instructions execute in document order (last value wins)."""
    store = _make_webdav_store(backend)
    app = create_webdav_app(store)
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:">'
        b"<D:set><D:prop><D:resourcetype><D:collection/></D:resourcetype>"
        b"<D:displayname>First</D:displayname></D:prop></D:set>"
        b"<D:set><D:prop><D:displayname>Second</D:displayname></D:prop></D:set>"
        b"</D:mkcol>"
    )

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request(
            "MKCOL", "/ordered/", body=body, headers=XML_HEADERS
        )
        after = await _inspect_collection_after(
            bridge, "/ordered/", b"<D:displayname/>"
        )
        assert (
            evaluate_raw(
                "extmkcol_collection_creation",
                operation={
                    "kind": "multiple_set_document_order",
                    "expected_resourcetypes": [_DAV_COLLECTION_TAG],
                    "expected_props": {_DAV_DISPLAYNAME_TAG: "Second"},
                    "requested_props": [_DAV_RESOURCETYPE_TAG, _DAV_DISPLAYNAME_TAG],
                },
                response=_success_response_obs(resp),
                after=after,
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@_XFAIL_UNIMPLEMENTED
@pytest.mark.spec_invariant("I-EXTMKCOL-003")
async def test_property_failure_atomic_rollback(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 5689 §3/§5.2: protected property failure rolls back atomically with DAV:mkcol-response."""
    store = _make_webdav_store(backend)
    app = create_webdav_app(store)
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:"><D:set><D:prop>'
        b"<D:resourcetype><D:collection/></D:resourcetype>"
        b"<D:displayname>ShouldNotExist</D:displayname>"
        b"<D:getetag>forged</D:getetag>"
        b"</D:prop></D:set></D:mkcol>"
    )

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request(
            "MKCOL", "/rollback/", body=body, headers=XML_HEADERS
        )
        root_tag, statuses, errors = _parse_mkcol_response_xml(resp.body)
        exists = (
            await bridge.request("PROPFIND", "/rollback/", headers={"Depth": "0"})
        ).status != 404
        assert (
            evaluate_raw(
                "extmkcol_atomicity_and_preconditions",
                operation={
                    "kind": "property_failure_atomic_rollback",
                    "failing_prop": _DAV_GETETAG_TAG,
                    "expected_error_condition": "{DAV:}cannot-modify-protected-property",
                    "unaffected_props": [_DAV_DISPLAYNAME_TAG],
                },
                response={
                    "status": resp.status,
                    "content_type_is_xml": _is_xml_content_type(resp),
                    "root_tag": root_tag,
                    "propstat_statuses": statuses,
                    "failing_prop_errors": errors.get(_DAV_GETETAG_TAG, []),
                },
                after={"collection_exists": exists},
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "resourcetype_xml",
    [
        b"<D:collection/><E:unsupported-type/>",
        b"",
        b"<C:calendar/>",
    ],
)
@_XFAIL_UNIMPLEMENTED
@pytest.mark.spec_invariant("I-EXTMKCOL-003")
async def test_invalid_resourcetype_precondition(
    backend: StoreBackend,
    resourcetype_xml: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """RFC 5689 §3.3: unsupported or non-collection DAV:resourcetype fails with <DAV:valid-resourcetype/>."""
    store = _make_webdav_store(backend)
    app = create_webdav_app(store)
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:" xmlns:E="http://example.com/ns/" '
        b'xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop>'
        b"<D:resourcetype>" + resourcetype_xml + b"</D:resourcetype>"
        b"<D:displayname>Invalid</D:displayname>"
        b"</D:prop></D:set></D:mkcol>"
    )

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request(
            "MKCOL", "/invalid-rt/", body=body, headers=XML_HEADERS
        )
        root_tag, statuses, errors = _parse_mkcol_response_xml(resp.body)
        exists = (
            await bridge.request("PROPFIND", "/invalid-rt/", headers={"Depth": "0"})
        ).status != 404
        assert (
            evaluate_raw(
                "extmkcol_atomicity_and_preconditions",
                operation={
                    "kind": "invalid_resourcetype_precondition",
                    "unaffected_props": [_DAV_DISPLAYNAME_TAG],
                },
                response={
                    "status": resp.status,
                    "content_type_is_xml": _is_xml_content_type(resp),
                    "root_tag": root_tag,
                    "propstat_statuses": statuses,
                    "failing_prop_errors": errors.get(_DAV_RESOURCETYPE_TAG, []),
                },
                after={"collection_exists": exists},
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@_XFAIL_UNIMPLEMENTED
@pytest.mark.spec_invariant("I-EXTMKCOL-004")
async def test_create_calendar_collection_via_extended_mkcol(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 5689 §4/§4.1: extended MKCOL with CALDAV:calendar creates a calendar collection with CalDAV props."""
    store = _make_caldav_store(backend)
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    app = create_caldav_app(store, default_user="alice")
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>"
        b"<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>"
        b"<D:displayname>Work</D:displayname>"
        b"<C:calendar-description>Work events</C:calendar-description>"
        b"</D:prop></D:set></D:mkcol>"
    )

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request(
            "MKCOL", "/calendars/work/", body=body, headers=XML_HEADERS
        )
        after = await _inspect_collection_after(
            bridge,
            "/calendars/work/",
            b"<D:displayname/><C:calendar-description/>",
        )
        assert (
            evaluate_raw(
                "extmkcol_caldav_parity",
                operation={
                    "kind": "create_calendar_collection",
                    "expected_props": {
                        _DAV_DISPLAYNAME_TAG: "Work",
                        _CALDAV_DESC_TAG: "Work events",
                    },
                    "requested_props": [
                        _DAV_RESOURCETYPE_TAG,
                        _DAV_DISPLAYNAME_TAG,
                        _CALDAV_DESC_TAG,
                    ],
                },
                response=_success_response_obs(resp),
                after=after,
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.spec_invariant("I-EXTMKCOL-001")
async def test_extended_mkcol_denied_without_auth_or_bind_privilege(
    backend: StoreBackend,
) -> None:
    """RFC 3744 §3.9 + RFC 5689 (passing security control): anonymous 401 and non-owner 403 reject extended MKCOL."""
    store = _make_caldav_store(backend)
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    principals = MemoryPrincipalStore(
        [
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/calendars/",
                email="mailto:alice@example.com",
                display_name="Alice",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/calendars/",
                email="mailto:bob@example.com",
                display_name="Bob",
            ),
        ]
    )
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret", "bob": "pw"}),
        allow_anonymous=False,
        require_tls_for_basic=False,
    )
    app = create_caldav_app(
        store,
        principal_store=principals,
        auth=auth,
        owner_href="/principals/alice/",
    )

    async with CalDavWireBridge(app=app) as bridge:
        anon = await bridge.request(
            "MKCOL",
            "/calendars/unauth/",
            body=_ORDINARY_MKCOL_BODY,
            headers=XML_HEADERS,
        )
        assert anon.status == 401

        bob = await bridge.request(
            "MKCOL",
            "/calendars/forbid/",
            body=_ORDINARY_MKCOL_BODY,
            headers={**XML_HEADERS, "Authorization": "Basic Ym9iOnB3"},
        )
        assert bob.status == 403
