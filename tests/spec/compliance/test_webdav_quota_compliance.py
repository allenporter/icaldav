"""Live wire compliance suite for `I-QUOTA-001` and `I-QUOTA-002` (RFC 4331)."""

from __future__ import annotations

import errno
import xml.etree.ElementTree as ET
from unittest.mock import patch

import pytest

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app as create_caldav_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, CollectionKind, PrincipalInfo
from icaldav.webdav.protocol import DAV, DavError, DavProp, qname
from icaldav.webdav.server.auth import dict_basic_verifier
from icaldav.webdav.server.router import create_app as create_webdav_app
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.sqlite import SQLiteStore as WebDavSQLiteStore
from icaldav.webdav.store.types import CollectionPath
from icaldav.webdav.xml.propfind import parse_multistatus_xml

from ..caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimMultiStatusEntry,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    BACKENDS,
    XML_HEADERS,
    extract_dav_error_tag,
    require_http_status_code,
)

_QUOTA_AVAILABLE_TAG = qname(DAV, DavProp.QUOTA_AVAILABLE_BYTES)
_QUOTA_USED_TAG = qname(DAV, DavProp.QUOTA_USED_BYTES)
_DAV_ERROR_NS = f"{{{DAV}}}"

_PROPFIND_QUOTA = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop>'
    b"<D:quota-available-bytes/><D:quota-used-bytes/>"
    b"</D:prop></D:propfind>"
)
_PROPFIND_ALLPROP = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)
_PROPFIND_ALLPROP_INCLUDE = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/>'
    b"<D:include><D:quota-available-bytes/><D:quota-used-bytes/></D:include>"
    b"</D:propfind>"
)
_PROPFIND_PROPNAME = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
)


def _make_webdav_store(backend: StoreBackend) -> WebDavStore:
    if backend == "memory":
        return MemoryWebDavStore()
    return WebDavSQLiteStore(":memory:")


def _make_caldav_store(backend: StoreBackend) -> CalendarStore:
    if backend == "memory":
        return MemoryStore()
    return SQLiteStore(":memory:")


def _prop_info(
    entry: VerbatimMultiStatusEntry, tag: str
) -> tuple[int, str | None, bool]:
    for ps in entry.propstats:
        for prop in ps.props:
            if prop.tag == tag:
                return (
                    require_http_status_code(ps.statuses[0]),
                    prop.text,
                    bool(prop.child_tags),
                )
    raise AssertionError(f"Property {tag} missing from multistatus response")


def _ok_tags(entry: VerbatimMultiStatusEntry) -> list[str]:
    tags: list[str] = []
    for ps in entry.propstats:
        if ps.statuses and require_http_status_code(ps.statuses[0]) == 200:
            tags.extend(prop.tag for prop in ps.props)
    return tags


def _propstat_errors(
    entry: VerbatimMultiStatusEntry, tag: str
) -> tuple[int, list[str]]:
    for ps in entry.propstats:
        if any(prop.tag == tag for prop in ps.props):
            conds: list[str] = []
            for err_xml in ps.errors:
                root = ET.fromstring(err_xml)
                conds.extend(child.tag for child in root)
            return require_http_status_code(ps.statuses[0]), conds
    raise AssertionError(f"Property {tag} missing from PROPPATCH multistatus response")


def _top_level_error_conditions(body: bytes) -> list[str]:
    tag = extract_dav_error_tag(body)
    return [tag] if tag is not None else []


def _quota_values_response(
    status: int, entry: VerbatimMultiStatusEntry
) -> dict[str, object]:
    avail_status, avail_text, avail_children = _prop_info(entry, _QUOTA_AVAILABLE_TAG)
    used_status, used_text, used_children = _prop_info(entry, _QUOTA_USED_TAG)
    return {
        "status": status,
        "available_status": avail_status,
        "available_text": avail_text,
        "available_has_child_elements": avail_children,
        "used_status": used_status,
        "used_text": used_text,
        "used_has_child_elements": used_children,
    }


async def _fetch_quota_snapshot(
    bridge: CalDavWireBridge, href: str
) -> tuple[int, VerbatimMultiStatusEntry]:
    resp = await bridge.request(
        "PROPFIND",
        href,
        body=_PROPFIND_QUOTA,
        headers={**XML_HEADERS, "Depth": "0"},
    )
    entries = parse_multistatus_verbatim(resp.body).entries
    assert len(entries) == 1
    return resp.status, entries[0]


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.spec_invariant("I-QUOTA-001")
async def test_quota_values_and_subresource_accounting(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 4331 §3/§4/§9: configured quota reports base-10 integers including sub-resources."""
    store = _make_webdav_store(backend)
    await store.create_collection(CollectionPath(path="/docs"))
    await store.create_collection(CollectionPath(path="/docs/sub"))
    app = create_webdav_app(store, quota_bytes=1000)

    async with CalDavWireBridge(app=app) as bridge:
        r1 = await bridge.request("PUT", "/docs/a.txt", body=b"a" * 150)
        assert r1.status == 201
        r2 = await bridge.request("PUT", "/docs/sub/b.txt", body=b"b" * 200)
        assert r2.status == 201

        status, entry = await _fetch_quota_snapshot(bridge, "/docs/")

        violations = evaluate_raw(
            "quota_properties",
            operation={
                "kind": "quota_values",
                "quota_limit_bytes": 1000,
                "min_used_bytes": 350,
            },
            response=_quota_values_response(status, entry),
            policy=spec_policy,
        )
        assert violations == []

        # Also verify PropfindItem convenience accessors on the wire response.
        raw_resp = await bridge.request(
            "PROPFIND",
            "/docs/",
            body=_PROPFIND_QUOTA,
            headers={**XML_HEADERS, "Depth": "0"},
        )
        items = parse_multistatus_xml(raw_resp.body)
        assert len(items) == 1
        assert items[0].quota_used_bytes == 350
        assert items[0].quota_available_bytes == 650


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.spec_invariant("I-QUOTA-001")
async def test_caldav_router_exposes_quota_properties(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 4331 §3/§4: CalDavRouter forwards `quota_bytes` and reports quota on calendars."""
    store = _make_caldav_store(backend)
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    await store.create_collection(
        CollectionPath(path="/calendars/work"), kind=CollectionKind.CALENDAR
    )
    app = create_caldav_app(store, default_user="alice", quota_bytes=4096)

    async with CalDavWireBridge(app=app) as bridge:
        status, entry = await _fetch_quota_snapshot(bridge, "/calendars/work/")

        violations = evaluate_raw(
            "quota_properties",
            operation={
                "kind": "quota_values",
                "quota_limit_bytes": 4096,
                "min_used_bytes": 0,
            },
            response=_quota_values_response(status, entry),
            policy=spec_policy,
        )
        assert violations == []


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.spec_invariant("I-QUOTA-001")
async def test_quota_unlimited_omits_properties(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 4331 §2/§3: without configured quota, properties return 404 and propname omits them."""
    store = _make_webdav_store(backend)
    await store.create_collection(CollectionPath(path="/docs"))
    app = create_webdav_app(store)

    async with CalDavWireBridge(app=app) as bridge:
        status, entry = await _fetch_quota_snapshot(bridge, "/docs/")
        avail_status, _, _ = _prop_info(entry, _QUOTA_AVAILABLE_TAG)
        used_status, _, _ = _prop_info(entry, _QUOTA_USED_TAG)

        violations = evaluate_raw(
            "quota_properties",
            operation={"kind": "quota_unlimited"},
            response={
                "status": status,
                "available_status": avail_status,
                "used_status": used_status,
            },
            policy=spec_policy,
        )
        assert violations == []

        propname_resp = await bridge.request(
            "PROPFIND",
            "/docs/",
            body=_PROPFIND_PROPNAME,
            headers={**XML_HEADERS, "Depth": "0"},
        )
        assert propname_resp.status == 207
        propname_tags = _ok_tags(
            parse_multistatus_verbatim(propname_resp.body).entries[0]
        )
        assert _QUOTA_AVAILABLE_TAG not in propname_tags
        assert _QUOTA_USED_TAG not in propname_tags


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("mode", "body"),
    [
        ("allprop", _PROPFIND_ALLPROP),
        ("allprop_include", _PROPFIND_ALLPROP_INCLUDE),
        ("propname", _PROPFIND_PROPNAME),
    ],
)
@pytest.mark.spec_invariant("I-QUOTA-001")
async def test_quota_discovery_modes(
    backend: StoreBackend,
    mode: str,
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """RFC 4331 §2: bare allprop omits quota; allprop+include and propname include quota."""
    store = _make_webdav_store(backend)
    await store.create_collection(CollectionPath(path="/docs"))
    app = create_webdav_app(store, quota_bytes=500)

    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request(
            "PROPFIND", "/docs/", body=body, headers={**XML_HEADERS, "Depth": "0"}
        )
        entries = parse_multistatus_verbatim(resp.body).entries
        assert len(entries) == 1

        violations = evaluate_raw(
            "quota_properties",
            operation={"kind": "quota_discovery_modes", "mode": mode},
            response={
                "status": resp.status,
                "returned_200_tags": _ok_tags(entries[0]),
            },
            policy=spec_policy,
        )
        assert violations == []


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("prop_local", "patch_body"),
    [
        (
            DavProp.QUOTA_AVAILABLE_BYTES,
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
            b"<D:quota-available-bytes>99999</D:quota-available-bytes>"
            b"</D:prop></D:set></D:propertyupdate>",
        ),
        (
            DavProp.QUOTA_USED_BYTES,
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
            b"<D:quota-used-bytes>99999</D:quota-used-bytes>"
            b"</D:prop></D:set></D:propertyupdate>",
        ),
        (
            DavProp.QUOTA_AVAILABLE_BYTES,
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop>'
            b"<D:quota-available-bytes/>"
            b"</D:prop></D:remove></D:propertyupdate>",
        ),
        (
            DavProp.QUOTA_USED_BYTES,
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop>'
            b"<D:quota-used-bytes/>"
            b"</D:prop></D:remove></D:propertyupdate>",
        ),
    ],
)
@pytest.mark.spec_invariant("I-QUOTA-001")
async def test_quota_properties_are_protected(
    backend: StoreBackend,
    prop_local: DavProp,
    patch_body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """RFC 4331 §3/§4: PROPPATCH on quota properties returns 403 <DAV:cannot-modify-protected-property/>."""
    store = _make_webdav_store(backend)
    await store.create_collection(CollectionPath(path="/docs"))
    app = create_webdav_app(store, quota_bytes=500)

    async with CalDavWireBridge(app=app) as bridge:
        _, before_entry = await _fetch_quota_snapshot(bridge, "/docs/")
        resp = await bridge.request(
            "PROPPATCH", "/docs/", body=patch_body, headers=XML_HEADERS
        )
        entries = parse_multistatus_verbatim(resp.body).entries
        assert len(entries) == 1
        tag = qname(DAV, prop_local)
        prop_status, error_conds = _propstat_errors(entries[0], tag)
        _, after_entry = await _fetch_quota_snapshot(bridge, "/docs/")

        violations = evaluate_raw(
            "quota_properties",
            operation={"kind": "quota_protected"},
            response={
                "status": resp.status,
                "prop_status": prop_status,
                "error_conditions": error_conds,
            },
            after={
                "unchanged": (
                    _prop_info(before_entry, _QUOTA_AVAILABLE_TAG)
                    == _prop_info(after_entry, _QUOTA_AVAILABLE_TAG)
                    and _prop_info(before_entry, _QUOTA_USED_TAG)
                    == _prop_info(after_entry, _QUOTA_USED_TAG)
                )
            },
            policy=spec_policy,
        )
        assert violations == []


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.spec_invariant("I-QUOTA-002")
async def test_put_post_and_copy_exceeding_quota_rejected_507(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 4331 §6: PUT, POST, and COPY exceeding quota return 507 <DAV:quota-not-exceeded/>."""
    store = _make_webdav_store(backend)
    await store.create_collection(CollectionPath(path="/docs"))
    await store.create_collection(CollectionPath(path="/dest"))
    app = create_webdav_app(store, quota_bytes=100)

    async with CalDavWireBridge(app=app) as bridge:
        assert (
            await bridge.request("PUT", "/docs/a.txt", body=b"x" * 60)
        ).status == 201

        # 1. New PUT exceeding remaining 40 bytes.
        put_new = await bridge.request("PUT", "/docs/b.txt", body=b"y" * 41)
        b_missing = (await bridge.request("GET", "/docs/b.txt")).status == 404
        assert (
            evaluate_raw(
                "quota_enforcement",
                operation={"kind": "quota_exceeded_rejection"},
                response={
                    "status": put_new.status,
                    "error_conditions": _top_level_error_conditions(put_new.body),
                },
                after={"unchanged": b_missing},
                policy=spec_policy,
            )
            == []
        )

        # 2. Overwrite PUT growing beyond quota preserves original content.
        put_grow = await bridge.request("PUT", "/docs/a.txt", body=b"z" * 101)
        after_a = await bridge.request("GET", "/docs/a.txt")
        assert (
            evaluate_raw(
                "quota_enforcement",
                operation={"kind": "quota_exceeded_rejection"},
                response={
                    "status": put_grow.status,
                    "error_conditions": _top_level_error_conditions(put_grow.body),
                },
                after={"unchanged": after_a.body == b"x" * 60},
                policy=spec_policy,
            )
            == []
        )

        # 3. POST add-member exceeding remaining 40 bytes.
        post_resp = await bridge.request(
            "POST", "/docs/", body=b"p" * 41, headers={"Content-Type": "text/plain"}
        )
        _, snap = await _fetch_quota_snapshot(bridge, "/docs/")
        _, used_text, _ = _prop_info(snap, _QUOTA_USED_TAG)
        assert (
            evaluate_raw(
                "quota_enforcement",
                operation={"kind": "quota_exceeded_rejection"},
                response={
                    "status": post_resp.status,
                    "error_conditions": _top_level_error_conditions(post_resp.body),
                },
                after={"unchanged": used_text == "60"},
                policy=spec_policy,
            )
            == []
        )

        # 4. Single-resource COPY exceeding remaining 40 bytes (60 + 60 > 100).
        copy_res = await bridge.request(
            "COPY", "/docs/a.txt", headers={"Destination": "/dest/a-copy.txt"}
        )
        copy_missing = (await bridge.request("GET", "/dest/a-copy.txt")).status == 404
        assert (
            evaluate_raw(
                "quota_enforcement",
                operation={"kind": "quota_exceeded_rejection"},
                response={
                    "status": copy_res.status,
                    "error_conditions": _top_level_error_conditions(copy_res.body),
                },
                after={"unchanged": copy_missing},
                policy=spec_policy,
            )
            == []
        )

        # 5. Collection COPY Depth: infinity exceeding remaining 40 bytes.
        copy_coll = await bridge.request(
            "COPY",
            "/docs/",
            headers={"Destination": "/docs-copy/", "Depth": "infinity"},
        )
        coll_missing = (
            await bridge.request(
                "PROPFIND",
                "/docs-copy/",
                body=_PROPFIND_QUOTA,
                headers={**XML_HEADERS, "Depth": "0"},
            )
        ).status == 404
        assert (
            evaluate_raw(
                "quota_enforcement",
                operation={"kind": "quota_exceeded_rejection"},
                response={
                    "status": copy_coll.status,
                    "error_conditions": _top_level_error_conditions(copy_coll.body),
                },
                after={"unchanged": coll_missing},
                policy=spec_policy,
            )
            == []
        )


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.spec_invariant("I-QUOTA-002")
async def test_zero_available_bytes_allows_equal_or_smaller_overwrite_and_move(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 4331 §3: at 0 available bytes, equal/smaller overwrites and same-store MOVE succeed."""
    store = _make_webdav_store(backend)
    await store.create_collection(CollectionPath(path="/docs"))
    await store.create_collection(CollectionPath(path="/dest"))
    app = create_webdav_app(store, quota_bytes=50)

    async with CalDavWireBridge(app=app) as bridge:
        assert (
            await bridge.request("PUT", "/docs/a.txt", body=b"a" * 50)
        ).status == 201

        # Equal-size overwrite at 0 available bytes must succeed.
        eq_resp = await bridge.request("PUT", "/docs/a.txt", body=b"b" * 50)
        _, snap_eq = await _fetch_quota_snapshot(bridge, "/docs/")
        _, avail_eq, _ = _prop_info(snap_eq, _QUOTA_AVAILABLE_TAG)
        assert (
            evaluate_raw(
                "quota_enforcement",
                operation={"kind": "quota_zero_overwrite_allowed"},
                response={"status": eq_resp.status},
                after={"available_bytes": int(avail_eq or "-1")},
                policy=spec_policy,
            )
            == []
        )
        assert (await bridge.request("GET", "/docs/a.txt")).body == b"b" * 50

        # Same-store MOVE at 0 available bytes must succeed (net delta == 0).
        move_resp = await bridge.request(
            "MOVE", "/docs/a.txt", headers={"Destination": "/dest/a.txt"}
        )
        _, snap_mv = await _fetch_quota_snapshot(bridge, "/dest/")
        _, avail_mv, _ = _prop_info(snap_mv, _QUOTA_AVAILABLE_TAG)
        assert (
            evaluate_raw(
                "quota_enforcement",
                operation={"kind": "quota_zero_overwrite_allowed"},
                response={"status": move_resp.status},
                after={"available_bytes": int(avail_mv or "-1")},
                policy=spec_policy,
            )
            == []
        )

        # Smaller overwrite at 0 available bytes must succeed and free quota.
        sm_resp = await bridge.request("PUT", "/dest/a.txt", body=b"c" * 20)
        _, snap_sm = await _fetch_quota_snapshot(bridge, "/dest/")
        _, avail_sm, _ = _prop_info(snap_sm, _QUOTA_AVAILABLE_TAG)
        assert (
            evaluate_raw(
                "quota_enforcement",
                operation={"kind": "quota_zero_overwrite_allowed"},
                response={"status": sm_resp.status},
                after={"available_bytes": int(avail_sm or "-1")},
                policy=spec_policy,
            )
            == []
        )
        assert avail_sm == "30"


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.spec_invariant("I-QUOTA-002")
async def test_enospc_returns_507_sufficient_disk_space(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 4331 §6: storage OSError(ENOSPC) maps to 507 <DAV:sufficient-disk-space/>."""
    store = _make_webdav_store(backend)
    await store.create_collection(CollectionPath(path="/docs"))
    app = create_webdav_app(store)

    async def _raise_enospc(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    async with CalDavWireBridge(app=app) as bridge:
        with patch.object(store, "write_resource", side_effect=_raise_enospc):
            resp = await bridge.request("PUT", "/docs/full.txt", body=b"hello")
        missing = (await bridge.request("GET", "/docs/full.txt")).status == 404
        violations = evaluate_raw(
            "quota_enforcement",
            operation={"kind": "sufficient_disk_space_rejection"},
            response={
                "status": resp.status,
                "error_conditions": _top_level_error_conditions(resp.body),
            },
            after={"unchanged": missing},
            policy=spec_policy,
        )
        assert violations == []
        assert _top_level_error_conditions(resp.body) == [
            f"{_DAV_ERROR_NS}{DavError.SUFFICIENT_DISK_SPACE}"
        ]


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.spec_invariant("I-QUOTA-001")
async def test_quota_depth1_collections_vs_leaf_and_root(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 4331 §3/§4: Depth: 1 PROPFIND reports quota on root and collections, 404 on leaf resources."""
    store = _make_webdav_store(backend)
    await store.create_collection(CollectionPath(path="/docs"))
    await store.create_collection(CollectionPath(path="/docs/sub"))
    app = create_webdav_app(store, quota_bytes=1000)

    async with CalDavWireBridge(app=app) as bridge:
        assert (
            await bridge.request("PUT", "/docs/a.txt", body=b"x" * 120)
        ).status == 201

        root_status, root_entry = await _fetch_quota_snapshot(bridge, "/")
        assert (
            evaluate_raw(
                "quota_properties",
                operation={
                    "kind": "quota_values",
                    "quota_limit_bytes": 1000,
                    "min_used_bytes": 120,
                },
                response=_quota_values_response(root_status, root_entry),
                policy=spec_policy,
            )
            == []
        )

        depth1 = await bridge.request(
            "PROPFIND",
            "/docs/",
            body=_PROPFIND_QUOTA,
            headers={**XML_HEADERS, "Depth": "1"},
        )
        assert depth1.status == 207
        by_href = {
            entry.hrefs[0]: entry
            for entry in parse_multistatus_verbatim(depth1.body).entries
        }
        for coll_href in ("/docs/", "/docs/sub/"):
            assert (
                evaluate_raw(
                    "quota_properties",
                    operation={
                        "kind": "quota_values",
                        "quota_limit_bytes": 1000,
                        "min_used_bytes": 120,
                    },
                    response=_quota_values_response(depth1.status, by_href[coll_href]),
                    policy=spec_policy,
                )
                == []
            )
        leaf_avail_s, _, _ = _prop_info(by_href["/docs/a.txt"], _QUOTA_AVAILABLE_TAG)
        leaf_used_s, _, _ = _prop_info(by_href["/docs/a.txt"], _QUOTA_USED_TAG)
        assert leaf_avail_s == 404
        assert leaf_used_s == 404


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.spec_invariant("I-QUOTA-001")
async def test_quota_omitted_on_virtual_principals(
    backend: StoreBackend, spec_policy: PolicyConfig
) -> None:
    """RFC 4331 §3: virtual /principals/ resources omit quota properties (404 + propname)."""
    store = _make_caldav_store(backend)
    app = create_caldav_app(store, default_user="alice", quota_bytes=1000)

    async with CalDavWireBridge(app=app) as bridge:
        for href in ("/principals/", "/principals/alice/"):
            status, entry = await _fetch_quota_snapshot(bridge, href)
            avail_status, _, _ = _prop_info(entry, _QUOTA_AVAILABLE_TAG)
            used_status, _, _ = _prop_info(entry, _QUOTA_USED_TAG)
            assert (
                evaluate_raw(
                    "quota_properties",
                    operation={"kind": "quota_unlimited"},
                    response={
                        "status": status,
                        "available_status": avail_status,
                        "used_status": used_status,
                    },
                    policy=spec_policy,
                )
                == []
            )
            pn_resp = await bridge.request(
                "PROPFIND",
                href,
                body=_PROPFIND_PROPNAME,
                headers={**XML_HEADERS, "Depth": "0"},
            )
            assert pn_resp.status == 207
            pn_tags = _ok_tags(parse_multistatus_verbatim(pn_resp.body).entries[0])
            assert _QUOTA_AVAILABLE_TAG not in pn_tags
            assert _QUOTA_USED_TAG not in pn_tags


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.spec_invariant("I-QUOTA-001")
async def test_quota_propfind_denied_without_auth_or_privilege(
    backend: StoreBackend,
) -> None:
    """RFC 3744 §8.1 + RFC 4331: unauthenticated (401) and non-owner (403) PROPFIND never leak quota."""
    store = _make_caldav_store(backend)
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    principals = InMemoryPrincipalStore(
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
        quota_bytes=1000,
    )

    async with CalDavWireBridge(app=app) as bridge:
        anon_resp = await bridge.request(
            "PROPFIND",
            "/calendars/",
            body=_PROPFIND_QUOTA,
            headers={**XML_HEADERS, "Depth": "0"},
        )
        assert anon_resp.status == 401
        assert b"quota-available-bytes" not in anon_resp.body
        assert b"quota-used-bytes" not in anon_resp.body

        bob_resp = await bridge.request(
            "PROPFIND",
            "/calendars/",
            body=_PROPFIND_QUOTA,
            headers={
                **XML_HEADERS,
                "Depth": "0",
                "Authorization": "Basic Ym9iOnB3",
            },
        )
        assert bob_resp.status == 403
        assert b"quota-available-bytes" not in bob_resp.body
        assert b"quota-used-bytes" not in bob_resp.body
