"""Transport-agnostic PROPFIND loader and evaluator for `WebDavStore` + sidecars."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from icaldav.webdav.engine.acl import (
    WEBDAV_SUPPORTED_PRIVILEGES,
    AccessControlEntry,
    SupportedPrivilege,
    deserialize_acl,
)
from icaldav.webdav.engine.models import (
    PropfindQuery,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.principals import (
    build_principal_group_snapshot,
    resolve_caller_principal_and_groups,
)
from icaldav.webdav.engine.property_specs import (
    WEBDAV_COLLECTION_PRINCIPAL_REPORTS,
    WEBDAV_PRINCIPAL_REPORTS,
    PropertySpec,
    WebDavResourceKind,
    WebDavResourceTarget,
    evaluate_target,
)
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    DavReport,
    decode_plain_text_property_value,
)
from icaldav.webdav.store.principals import WebDavPrincipal, WebDavPrincipalStore
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    WebDavStore,
)
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    LockRecord,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    normalize_path,
)

_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_SYNC_COLLECTION_TAG = PropertyTag(DAV, DavReport.SYNC_COLLECTION)

type CollectionKindClassifier = Callable[[CollectionMeta], str | None]
type SupportedReportsResolver = Callable[
    [WebDavResourceKind, str | None, tuple[PropertyTag, ...]],
    tuple[PropertyTag, ...],
]


@dataclass(frozen=True)
class PropfindDeps:
    """Bundled storage sidecars, principal lookup, and extension specs for PROPFIND."""

    store: WebDavStore
    specs: Mapping[PropertyTag, PropertySpec]
    property_store: PropertyStore | None = None
    lock_store: LockStore | None = None
    acl_store: AclStore | None = None
    sync_store: SyncStore | None = None
    principal_store: WebDavPrincipalStore | None = None
    owner_href: str | None = None
    extra_reports: tuple[PropertyTag, ...] = ()
    collection_classifier: CollectionKindClassifier | None = None
    supported_privileges: tuple[SupportedPrivilege, ...] = WEBDAV_SUPPORTED_PRIVILEGES
    supported_reports_resolver: SupportedReportsResolver | None = None


def _collection_href(path: CollectionPath) -> str:
    return "/" if path.canonical == "/" else f"{path.canonical}/"


def _principal_reports_for_kind(
    kind: WebDavResourceKind, deps: PropfindDeps
) -> tuple[PropertyTag, ...]:
    if deps.principal_store is None:
        return ()
    if kind in (WebDavResourceKind.ROOT, WebDavResourceKind.COLLECTION):
        return WEBDAV_COLLECTION_PRINCIPAL_REPORTS
    if kind == WebDavResourceKind.PRINCIPAL:
        return WEBDAV_PRINCIPAL_REPORTS
    if kind == WebDavResourceKind.RESOURCE and deps.acl_store is not None:
        return (WEBDAV_PRINCIPAL_REPORTS[0],)
    return ()


def _supported_reports(
    kind: WebDavResourceKind,
    deps: PropfindDeps,
    *,
    collection_kind: str | None = None,
) -> tuple[PropertyTag, ...]:
    reports: list[PropertyTag] = list(_principal_reports_for_kind(kind, deps))
    if deps.sync_store is not None and kind in (
        WebDavResourceKind.ROOT,
        WebDavResourceKind.COLLECTION,
    ):
        reports.append(_SYNC_COLLECTION_TAG)
    for tag in deps.extra_reports:
        if tag not in reports:
            reports.append(tag)
    resolved = tuple(reports)
    if deps.supported_reports_resolver is not None:
        return deps.supported_reports_resolver(kind, collection_kind, resolved)
    return resolved


@dataclass(frozen=True, slots=True)
class _SidecarState:
    props: dict[PropertyTag, str] | None
    displayname: str | None
    acl: tuple[AccessControlEntry, ...] | None
    active_locks: tuple[LockRecord, ...]
    sync_token: str | None


def _sidecar_state_from_raw(
    props: dict[PropertyTag, str] | None,
    raw_acl: str | None,
    active_locks: tuple[LockRecord, ...],
    sync_token: str | None,
    *,
    is_collection: bool,
) -> _SidecarState:
    displayname: str | None = None
    if is_collection and props and _DISPLAYNAME_TAG in props:
        try:
            displayname = decode_plain_text_property_value(props[_DISPLAYNAME_TAG])
        except ValueError:
            displayname = None
    acl = tuple(deserialize_acl(raw_acl)) if raw_acl is not None else None
    return _SidecarState(
        props=props,
        displayname=displayname,
        acl=acl,
        active_locks=active_locks,
        sync_token=sync_token,
    )


async def _load_sidecar_state(
    deps: PropfindDeps,
    path: CollectionPath | ResourcePath | str,
    *,
    is_collection: bool,
) -> _SidecarState:
    """Load optional dead props, displayname, ACL, active locks, and sync token."""
    props = (
        await deps.property_store.get_properties(path)
        if deps.property_store is not None
        else None
    )
    raw_acl = await deps.acl_store.get_acl(path) if deps.acl_store is not None else None
    active_locks = (
        tuple(await deps.lock_store.get_locks_in_scope(path))
        if deps.lock_store is not None
        else ()
    )
    sync_token = (
        await deps.sync_store.get_sync_token(
            path
            if isinstance(path, CollectionPath)
            else CollectionPath(path=normalize_path(path))
        )
        if is_collection and deps.sync_store is not None
        else None
    )
    return _sidecar_state_from_raw(
        props, raw_acl, active_locks, sync_token, is_collection=is_collection
    )


def _principal_collection_set(deps: PropfindDeps) -> tuple[str, ...]:
    return ("/principals/",) if deps.principal_store is not None else ()


def _make_collection_target(
    deps: PropfindDeps,
    meta: CollectionMeta,
    sidecar: _SidecarState,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> WebDavResourceTarget:
    kind = (
        WebDavResourceKind.ROOT
        if meta.path.canonical == "/"
        else WebDavResourceKind.COLLECTION
    )
    coll_kind = (
        deps.collection_classifier(meta)
        if deps.collection_classifier is not None
        and kind == WebDavResourceKind.COLLECTION
        else None
    )
    return WebDavResourceTarget(
        href=_collection_href(meta.path),
        kind=kind,
        etag=meta.etag,
        created_at=meta.created_at,
        last_modified=meta.last_modified,
        displayname=sidecar.displayname,
        custom_properties=sidecar.props,
        active_locks=sidecar.active_locks,
        locks_enabled=deps.lock_store is not None,
        acl_enabled=deps.acl_store is not None,
        acl=sidecar.acl,
        sync_token=sidecar.sync_token,
        owner_href=deps.owner_href,
        caller_principal=caller,
        caller_groups=caller_groups,
        principal_collection_set=_principal_collection_set(deps),
        supported_reports=_supported_reports(kind, deps, collection_kind=coll_kind),
        collection_kind=coll_kind,
        supported_privileges=deps.supported_privileges,
    )


def _make_resource_target(
    deps: PropfindDeps,
    meta: ResourceMeta,
    sidecar: _SidecarState,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
    parent_collection_kind: str | None = None,
) -> WebDavResourceTarget:
    return WebDavResourceTarget(
        href=meta.path.canonical,
        kind=WebDavResourceKind.RESOURCE,
        etag=meta.etag,
        content_type=meta.content_type,
        content_length=meta.content_length,
        created_at=meta.created_at,
        last_modified=meta.last_modified,
        custom_properties=sidecar.props,
        active_locks=sidecar.active_locks,
        locks_enabled=deps.lock_store is not None,
        acl_enabled=deps.acl_store is not None,
        acl=sidecar.acl,
        owner_href=deps.owner_href,
        caller_principal=caller,
        caller_groups=caller_groups,
        principal_collection_set=_principal_collection_set(deps),
        supported_reports=_supported_reports(
            WebDavResourceKind.RESOURCE, deps, collection_kind=parent_collection_kind
        ),
        parent_collection_kind=parent_collection_kind,
        supported_privileges=deps.supported_privileges,
    )


def _make_principals_collection_target(
    deps: PropfindDeps,
    sidecar: _SidecarState,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> WebDavResourceTarget:
    return WebDavResourceTarget(
        href="/principals/",
        kind=WebDavResourceKind.COLLECTION,
        displayname=sidecar.displayname,
        custom_properties=sidecar.props,
        active_locks=sidecar.active_locks,
        locks_enabled=deps.lock_store is not None,
        acl_enabled=deps.acl_store is not None,
        acl=sidecar.acl,
        sync_token=sidecar.sync_token,
        owner_href=deps.owner_href,
        caller_principal=caller,
        caller_groups=caller_groups,
        principal_collection_set=_principal_collection_set(deps),
        supported_reports=_supported_reports(WebDavResourceKind.COLLECTION, deps),
        supported_privileges=deps.supported_privileges,
    )


async def build_collection_target(
    deps: PropfindDeps,
    meta: CollectionMeta,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> WebDavResourceTarget:
    """Build a `WebDavResourceTarget` for an existing root or ordinary collection."""
    sidecar = await _load_sidecar_state(deps, meta.path, is_collection=True)
    return _make_collection_target(
        deps, meta, sidecar, caller=caller, caller_groups=caller_groups
    )


async def build_resource_target(
    deps: PropfindDeps,
    meta: ResourceMeta,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
    parent_collection_kind: str | None = None,
) -> WebDavResourceTarget:
    """Build a `WebDavResourceTarget` for an existing non-collection resource."""
    sidecar = await _load_sidecar_state(deps, meta.path, is_collection=False)
    return _make_resource_target(
        deps,
        meta,
        sidecar,
        caller=caller,
        caller_groups=caller_groups,
        parent_collection_kind=parent_collection_kind,
    )


def _make_principal_target(
    deps: PropfindDeps,
    principal: WebDavPrincipal,
    href: str,
    sidecar: _SidecarState,
    *,
    members: tuple[str, ...],
    membership: tuple[str, ...],
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> WebDavResourceTarget:
    return WebDavResourceTarget(
        href=href,
        kind=WebDavResourceKind.PRINCIPAL,
        custom_properties=sidecar.props,
        active_locks=sidecar.active_locks,
        locks_enabled=deps.lock_store is not None,
        acl_enabled=deps.acl_store is not None,
        acl=sidecar.acl,
        owner_href=deps.owner_href,
        caller_principal=caller,
        caller_groups=caller_groups,
        target_principal=principal,
        target_group_members=members,
        target_group_membership=membership,
        principal_collection_set=_principal_collection_set(deps),
        supported_reports=_supported_reports(WebDavResourceKind.PRINCIPAL, deps),
        supported_privileges=deps.supported_privileges,
    )


async def build_principal_target(
    deps: PropfindDeps,
    principal: WebDavPrincipal,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> WebDavResourceTarget:
    """Build a `WebDavResourceTarget` for a registered principal resource."""
    href = (
        principal.principal_path
        if principal.principal_path.endswith("/")
        else f"{principal.principal_path}/"
    )
    sidecar = await _load_sidecar_state(deps, href, is_collection=False)
    members: tuple[str, ...] = ()
    membership: tuple[str, ...] = ()
    if deps.principal_store is not None:
        members = tuple(await deps.principal_store.get_group_members(href))
        membership = tuple(await deps.principal_store.get_group_membership(href))
    return _make_principal_target(
        deps,
        principal,
        href,
        sidecar,
        members=members,
        membership=membership,
        caller=caller,
        caller_groups=caller_groups,
    )


async def _resolve_parent_collection_kind(
    deps: PropfindDeps, res_meta: ResourceMeta
) -> str | None:
    if deps.collection_classifier is None:
        return None
    parent_meta = await deps.store.get_collection_meta(res_meta.path.collection_path)
    return deps.collection_classifier(parent_meta) if parent_meta is not None else None


async def load_target_by_href(
    deps: PropfindDeps,
    href: str,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> WebDavResourceTarget | None:
    """Load a `WebDavResourceTarget` for a decoded local `href`, or `None` if unmapped."""
    norm = href.rstrip("/") or "/"
    if deps.principal_store is not None and norm.startswith("/principals/"):
        p_href = f"{norm}/"
        principal = await deps.principal_store.get_principal_by_path(p_href)
        if principal is None:
            return None
        return await build_principal_target(
            deps, principal, caller=caller, caller_groups=caller_groups
        )
    if deps.principal_store is not None and norm == "/principals":
        sidecar = await _load_sidecar_state(deps, "/principals", is_collection=True)
        return _make_principals_collection_target(
            deps, sidecar, caller=caller, caller_groups=caller_groups
        )
    coll_meta = await deps.store.get_collection_meta(CollectionPath(path=norm))
    if coll_meta is not None:
        return await build_collection_target(
            deps, coll_meta, caller=caller, caller_groups=caller_groups
        )
    if norm == "/" or href.endswith("/"):
        return None
    res_meta = await deps.store.get_resource_meta(ResourcePath(path=norm))
    if res_meta is None:
        return None
    parent_kind = await _resolve_parent_collection_kind(deps, res_meta)
    return await build_resource_target(
        deps,
        res_meta,
        caller=caller,
        caller_groups=caller_groups,
        parent_collection_kind=parent_kind,
    )


@dataclass(frozen=True, slots=True)
class _Depth1Entry:
    meta: CollectionMeta | ResourceMeta | WebDavPrincipal | None
    href: str
    key: str


type _GroupSnapshot = tuple[
    Mapping[str, tuple[str, ...]], Mapping[str, tuple[str, ...]]
]


async def _collect_principal_entries(
    deps: PropfindDeps,
) -> tuple[list[_Depth1Entry], _GroupSnapshot]:
    """Return direct `/principals/<id>/` entries and a consistent group snapshot."""
    if deps.principal_store is None:
        return [], ({}, {})
    principals = await deps.principal_store.list_principals()
    entries = [
        _Depth1Entry(p, f"{norm}/", norm)
        for p in principals
        if (norm := normalize_path(p.principal_path)).startswith("/principals/")
        and "/" not in norm[len("/principals/") :]
    ]
    return entries, build_principal_group_snapshot(principals)


def _collect_depth1_entries(
    children: Sequence[CollectionMeta | ResourceMeta],
    *,
    include_principals: bool,
) -> list[_Depth1Entry]:
    """Build ordered member entries (including virtual `/principals/` when requested)."""
    entries: list[_Depth1Entry] = []
    principals_pending = include_principals
    for child in children:
        if principals_pending and child.path.canonical > "/principals":
            entries.append(_Depth1Entry(None, "/principals/", "/principals"))
            principals_pending = False
        member_href = (
            _collection_href(child.path)
            if isinstance(child, CollectionMeta)
            else child.path.canonical
        )
        entries.append(_Depth1Entry(child, member_href, child.path.canonical))
    if principals_pending:
        entries.append(_Depth1Entry(None, "/principals/", "/principals"))
    return entries


async def _build_depth1_target(
    deps: PropfindDeps,
    entry: _Depth1Entry,
    *,
    props_by_key: Mapping[str, dict[PropertyTag, str]] | None,
    acls_by_key: Mapping[str, str],
    locks_by_key: Mapping[str, list[LockRecord]],
    group_snapshot: _GroupSnapshot,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
    parent_collection_kind: str | None,
) -> WebDavResourceTarget:
    meta = entry.meta
    is_collection = meta is None or isinstance(meta, CollectionMeta)
    sync_token = (
        await deps.sync_store.get_sync_token(CollectionPath(path=entry.key))
        if is_collection and deps.sync_store is not None
        else None
    )
    sidecar = _sidecar_state_from_raw(
        props_by_key.get(entry.key, {}) if props_by_key is not None else None,
        acls_by_key.get(entry.key),
        tuple(locks_by_key.get(entry.key, ())),
        sync_token,
        is_collection=is_collection,
    )
    if meta is None:
        return _make_principals_collection_target(
            deps, sidecar, caller=caller, caller_groups=caller_groups
        )
    if isinstance(meta, WebDavPrincipal):
        members_by_key, membership_by_key = group_snapshot
        return _make_principal_target(
            deps,
            meta,
            entry.href,
            sidecar,
            members=members_by_key.get(entry.key, ()),
            membership=membership_by_key.get(entry.key, ()),
            caller=caller,
            caller_groups=caller_groups,
        )
    if isinstance(meta, CollectionMeta):
        return _make_collection_target(
            deps, meta, sidecar, caller=caller, caller_groups=caller_groups
        )
    return _make_resource_target(
        deps,
        meta,
        sidecar,
        caller=caller,
        caller_groups=caller_groups,
        parent_collection_kind=parent_collection_kind,
    )


async def _append_depth1_members(
    deps: PropfindDeps,
    root_target: WebDavResourceTarget,
    query: PropfindQuery,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
    caller_known: bool,
    allow_member: Callable[[str, str | None], bool] | None,
    responses: list[WebDavResourceStatus],
) -> None:
    norm = root_target.href.rstrip("/") or "/"
    group_snapshot: _GroupSnapshot = ({}, {})
    if deps.principal_store is not None and norm == "/principals":
        entries, group_snapshot = await _collect_principal_entries(deps)
    else:
        children: Sequence[
            CollectionMeta | ResourceMeta
        ] = await deps.store.list_children(CollectionPath(path=norm))
        entries = _collect_depth1_entries(
            children,
            include_principals=(norm == "/" and deps.principal_store is not None),
        )
    if not entries:
        return
    acls_by_key = (
        await deps.acl_store.get_acls_batch([e.key for e in entries])
        if deps.acl_store is not None
        else {}
    )
    allowed_entries = (
        [e for e in entries if allow_member(e.href, acls_by_key.get(e.key))]
        if allow_member is not None
        else entries
    )
    if not allowed_entries:
        return
    allowed_keys = [e.key for e in allowed_entries]
    props_by_key = (
        await deps.property_store.get_properties_batch(allowed_keys)
        if deps.property_store is not None
        else None
    )
    locks_by_key = (
        await deps.lock_store.get_locks_in_scope_batch(allowed_keys)
        if deps.lock_store is not None
        else {}
    )
    for entry in allowed_entries:
        child_target = await _build_depth1_target(
            deps,
            entry,
            props_by_key=props_by_key,
            acls_by_key=acls_by_key,
            locks_by_key=locks_by_key,
            group_snapshot=group_snapshot,
            caller=caller,
            caller_groups=caller_groups,
            parent_collection_kind=root_target.collection_kind,
        )
        responses.append(
            evaluate_target(
                child_target, query.request, deps.specs, caller_known=caller_known
            )
        )


async def evaluate_webdav_propfind(
    deps: PropfindDeps,
    query: PropfindQuery,
    *,
    allow_member: Callable[[str, str | None], bool] | None = None,
) -> WebDavMultiStatus:
    """Evaluate a Depth 0 or 1 PROPFIND against `WebDavStore` and optional sidecars."""
    caller_known, caller, caller_groups = await resolve_caller_principal_and_groups(
        deps.principal_store, query.user_id
    )
    root_target = await load_target_by_href(
        deps, query.href, caller=caller, caller_groups=caller_groups
    )
    if root_target is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")
    responses = [
        evaluate_target(
            root_target, query.request, deps.specs, caller_known=caller_known
        )
    ]
    if query.depth > 0 and root_target.kind in (
        WebDavResourceKind.ROOT,
        WebDavResourceKind.COLLECTION,
    ):
        await _append_depth1_members(
            deps,
            root_target,
            query,
            caller=caller,
            caller_groups=caller_groups,
            caller_known=caller_known,
            allow_member=allow_member,
            responses=responses,
        )
    return WebDavMultiStatus(responses=responses)
