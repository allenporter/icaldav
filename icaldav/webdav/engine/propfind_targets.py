"""PROPFIND dependency bundle, sidecar loading, and target builders for `WebDavStore`."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from icaldav.webdav.engine.acl import (
    WEBDAV_SUPPORTED_PRIVILEGES,
    AccessControlEntry,
    SupportedPrivilege,
    deserialize_acl,
)
from icaldav.webdav.engine.paths import collection_href
from icaldav.webdav.engine.property_specs import (
    WEBDAV_COLLECTION_PRINCIPAL_REPORTS,
    WEBDAV_PRINCIPAL_REPORTS,
    PropertySpec,
    WebDavResourceKind,
    WebDavResourceTarget,
)
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    DavReport,
)
from icaldav.webdav.protocol.infoset import decode_plain_text_property_value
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
    quota_available_bytes: int | None = None
    quota_used_bytes: int | None = None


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
class SidecarState:
    """Preloaded sidecar metadata for a single target."""

    props: dict[PropertyTag, str] | None
    displayname: str | None
    acl: tuple[AccessControlEntry, ...] | None
    active_locks: tuple[LockRecord, ...]
    sync_token: str | None


def sidecar_state_from_raw(
    props: dict[PropertyTag, str] | None,
    raw_acl: str | None,
    active_locks: tuple[LockRecord, ...],
    sync_token: str | None,
    *,
    is_collection: bool,
) -> SidecarState:
    """Decode raw sidecar values into a `SidecarState`."""
    displayname: str | None = None
    if is_collection and props and _DISPLAYNAME_TAG in props:
        try:
            displayname = decode_plain_text_property_value(props[_DISPLAYNAME_TAG])
        except ValueError:
            displayname = None
    acl = tuple(deserialize_acl(raw_acl)) if raw_acl is not None else None
    return SidecarState(
        props=props,
        displayname=displayname,
        acl=acl,
        active_locks=active_locks,
        sync_token=sync_token,
    )


async def load_sidecar_state(
    deps: PropfindDeps,
    path: CollectionPath | ResourcePath | str,
    *,
    is_collection: bool,
) -> SidecarState:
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
    return sidecar_state_from_raw(
        props, raw_acl, active_locks, sync_token, is_collection=is_collection
    )


def _principal_collection_set(deps: PropfindDeps) -> tuple[str, ...]:
    return ("/principals/",) if deps.principal_store is not None else ()


def make_target(
    deps: PropfindDeps,
    *,
    href: str,
    kind: WebDavResourceKind,
    sidecar: SidecarState,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
    meta: CollectionMeta | ResourceMeta | None = None,
    collection_kind: str | None = None,
    parent_collection_kind: str | None = None,
    target_principal: WebDavPrincipal | None = None,
    target_group_members: tuple[str, ...] = (),
    target_group_membership: tuple[str, ...] = (),
) -> WebDavResourceTarget:
    """Construct a `WebDavResourceTarget` for any WebDAV resource, collection, or principal."""
    report_kind = (
        parent_collection_kind
        if kind == WebDavResourceKind.RESOURCE
        else collection_kind
    )
    is_collection_kind = kind in (
        WebDavResourceKind.ROOT,
        WebDavResourceKind.COLLECTION,
    )
    return WebDavResourceTarget(
        href=href,
        kind=kind,
        etag=meta.etag if meta is not None else None,
        content_type=meta.content_type if isinstance(meta, ResourceMeta) else None,
        content_length=meta.content_length if isinstance(meta, ResourceMeta) else None,
        created_at=meta.created_at if meta is not None else None,
        last_modified=meta.last_modified if meta is not None else None,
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
        target_principal=target_principal,
        target_group_members=target_group_members,
        target_group_membership=target_group_membership,
        principal_collection_set=_principal_collection_set(deps),
        supported_reports=_supported_reports(kind, deps, collection_kind=report_kind),
        collection_kind=collection_kind,
        parent_collection_kind=parent_collection_kind,
        supported_privileges=deps.supported_privileges,
        quota_available_bytes=(
            deps.quota_available_bytes if is_collection_kind else None
        ),
        quota_used_bytes=deps.quota_used_bytes if is_collection_kind else None,
    )


def make_collection_target(
    deps: PropfindDeps,
    meta: CollectionMeta,
    sidecar: SidecarState,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> WebDavResourceTarget:
    """Construct a `WebDavResourceTarget` for a root or ordinary collection."""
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
    return make_target(
        deps,
        href=collection_href(meta.path),
        kind=kind,
        sidecar=sidecar,
        caller=caller,
        caller_groups=caller_groups,
        meta=meta,
        collection_kind=coll_kind,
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
    sidecar = await load_sidecar_state(deps, meta.path, is_collection=False)
    return make_target(
        deps,
        href=meta.path.canonical,
        kind=WebDavResourceKind.RESOURCE,
        sidecar=sidecar,
        caller=caller,
        caller_groups=caller_groups,
        meta=meta,
        parent_collection_kind=parent_collection_kind,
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
    sidecar = await load_sidecar_state(deps, href, is_collection=False)
    members = (
        tuple(await deps.principal_store.get_group_members(href))
        if deps.principal_store is not None
        else ()
    )
    membership = (
        tuple(await deps.principal_store.get_group_membership(href))
        if deps.principal_store is not None
        else ()
    )
    return make_target(
        deps,
        href=href,
        kind=WebDavResourceKind.PRINCIPAL,
        sidecar=sidecar,
        caller=caller,
        caller_groups=caller_groups,
        target_principal=principal,
        target_group_members=members,
        target_group_membership=membership,
    )
