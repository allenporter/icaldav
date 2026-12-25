"""Transport-agnostic PROPFIND loader and evaluator for `WebDavStore` + sidecars."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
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
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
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
    PropertyTag,
    ResourceMeta,
    ResourcePath,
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


async def _load_sidecar_state(
    deps: PropfindDeps,
    path: CollectionPath | ResourcePath | str,
    *,
    is_collection: bool,
) -> tuple[
    dict[PropertyTag, str] | None,
    str | None,
    tuple[AccessControlEntry, ...] | None,
    tuple,
    str | None,
]:
    """Load optional dead props, displayname, ACL, active locks, and sync token."""
    props = (
        await deps.property_store.get_properties(path)
        if deps.property_store is not None
        else None
    )
    displayname: str | None = None
    if is_collection and props and _DISPLAYNAME_TAG in props:
        try:
            displayname = decode_plain_text_property_value(props[_DISPLAYNAME_TAG])
        except ValueError:
            displayname = None
    raw_acl = await deps.acl_store.get_acl(path) if deps.acl_store is not None else None
    acl = tuple(deserialize_acl(raw_acl)) if raw_acl is not None else None
    active_locks = (
        tuple(await deps.lock_store.get_locks_in_scope(path))
        if deps.lock_store is not None
        else ()
    )
    sync_token = (
        await deps.sync_store.get_sync_token(
            path if isinstance(path, CollectionPath) else CollectionPath(path=str(path))
        )
        if is_collection and deps.sync_store is not None
        else None
    )
    return props, displayname, acl, active_locks, sync_token


def _principal_collection_set(deps: PropfindDeps) -> tuple[str, ...]:
    return ("/principals/",) if deps.principal_store is not None else ()


async def build_collection_target(
    deps: PropfindDeps,
    meta: CollectionMeta,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> WebDavResourceTarget:
    """Build a `WebDavResourceTarget` for an existing root or ordinary collection."""
    kind = (
        WebDavResourceKind.ROOT
        if meta.path.canonical == "/"
        else WebDavResourceKind.COLLECTION
    )
    props, displayname, acl, locks, sync_token = await _load_sidecar_state(
        deps, meta.path, is_collection=True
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
        displayname=displayname,
        custom_properties=props,
        active_locks=locks,
        locks_enabled=deps.lock_store is not None,
        acl_enabled=deps.acl_store is not None,
        acl=acl,
        sync_token=sync_token,
        owner_href=deps.owner_href,
        caller_principal=caller,
        caller_groups=caller_groups,
        principal_collection_set=_principal_collection_set(deps),
        supported_reports=_supported_reports(kind, deps, collection_kind=coll_kind),
        collection_kind=coll_kind,
        supported_privileges=deps.supported_privileges,
    )


async def build_resource_target(
    deps: PropfindDeps,
    meta: ResourceMeta,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> WebDavResourceTarget:
    """Build a `WebDavResourceTarget` for an existing non-collection resource."""
    props, _displayname, acl, locks, _sync = await _load_sidecar_state(
        deps, meta.path, is_collection=False
    )
    return WebDavResourceTarget(
        href=meta.path.canonical,
        kind=WebDavResourceKind.RESOURCE,
        etag=meta.etag,
        content_type=meta.content_type,
        content_length=meta.content_length,
        created_at=meta.created_at,
        last_modified=meta.last_modified,
        custom_properties=props,
        active_locks=locks,
        locks_enabled=deps.lock_store is not None,
        acl_enabled=deps.acl_store is not None,
        acl=acl,
        owner_href=deps.owner_href,
        caller_principal=caller,
        caller_groups=caller_groups,
        principal_collection_set=_principal_collection_set(deps),
        supported_reports=_supported_reports(WebDavResourceKind.RESOURCE, deps),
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
    props, _displayname, acl, locks, _sync = await _load_sidecar_state(
        deps, href, is_collection=False
    )
    members: tuple[str, ...] = ()
    membership: tuple[str, ...] = ()
    if deps.principal_store is not None:
        members = tuple(await deps.principal_store.get_group_members(href))
        membership = tuple(await deps.principal_store.get_group_membership(href))
    return WebDavResourceTarget(
        href=href,
        kind=WebDavResourceKind.PRINCIPAL,
        custom_properties=props,
        active_locks=locks,
        locks_enabled=deps.lock_store is not None,
        acl_enabled=deps.acl_store is not None,
        acl=acl,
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
        props, displayname, acl, locks, sync_token = await _load_sidecar_state(
            deps, "/principals/", is_collection=True
        )
        return WebDavResourceTarget(
            href="/principals/",
            kind=WebDavResourceKind.COLLECTION,
            displayname=displayname,
            custom_properties=props,
            active_locks=locks,
            locks_enabled=deps.lock_store is not None,
            acl_enabled=deps.acl_store is not None,
            acl=acl,
            sync_token=sync_token,
            owner_href=deps.owner_href,
            caller_principal=caller,
            caller_groups=caller_groups,
            principal_collection_set=_principal_collection_set(deps),
            supported_reports=_supported_reports(WebDavResourceKind.COLLECTION, deps),
            supported_privileges=deps.supported_privileges,
        )
    coll_meta = await deps.store.get_collection_meta(CollectionPath(path=norm))
    if coll_meta is not None:
        return await build_collection_target(
            deps, coll_meta, caller=caller, caller_groups=caller_groups
        )
    if norm == "/" or href.endswith("/"):
        return None
    res_meta = await deps.store.get_resource_meta(ResourcePath(path=norm))
    if res_meta is not None:
        return await build_resource_target(
            deps, res_meta, caller=caller, caller_groups=caller_groups
        )
    return None


async def _append_root_principals_entry(
    deps: PropfindDeps,
    query: PropfindQuery,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
    caller_known: bool,
    filter_href: Callable[[str], Awaitable[bool]] | None,
    responses: list[WebDavResourceStatus],
) -> None:
    if deps.principal_store is None:
        return
    if filter_href is not None and not await filter_href("/principals/"):
        return
    p_coll = await load_target_by_href(
        deps, "/principals/", caller=caller, caller_groups=caller_groups
    )
    if p_coll is not None:
        responses.append(
            evaluate_target(
                p_coll, query.request, deps.specs, caller_known=caller_known
            )
        )


async def _append_depth1_members(
    deps: PropfindDeps,
    root_target: WebDavResourceTarget,
    query: PropfindQuery,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
    caller_known: bool,
    filter_href: Callable[[str], Awaitable[bool]] | None,
    responses: list[WebDavResourceStatus],
) -> None:
    norm = root_target.href.rstrip("/") or "/"
    if deps.principal_store is not None and norm == "/principals":
        # Avoid enumerating principals on Depth: 1 PROPFIND /principals/.
        return
    children: Sequence[CollectionMeta | ResourceMeta] = await deps.store.list_children(
        CollectionPath(path=norm)
    )
    principals_pending = norm == "/" and deps.principal_store is not None
    for child in children:
        child_href = (
            _collection_href(child.path)
            if isinstance(child, CollectionMeta)
            else child.path.canonical
        )
        if principals_pending and child.path.canonical > "/principals":
            await _append_root_principals_entry(
                deps,
                query,
                caller=caller,
                caller_groups=caller_groups,
                caller_known=caller_known,
                filter_href=filter_href,
                responses=responses,
            )
            principals_pending = False
        if filter_href is not None and not await filter_href(child_href):
            continue
        child_target = (
            await build_collection_target(
                deps, child, caller=caller, caller_groups=caller_groups
            )
            if isinstance(child, CollectionMeta)
            else await build_resource_target(
                deps, child, caller=caller, caller_groups=caller_groups
            )
        )
        responses.append(
            evaluate_target(
                child_target, query.request, deps.specs, caller_known=caller_known
            )
        )
    if principals_pending:
        await _append_root_principals_entry(
            deps,
            query,
            caller=caller,
            caller_groups=caller_groups,
            caller_known=caller_known,
            filter_href=filter_href,
            responses=responses,
        )


async def evaluate_webdav_propfind(
    deps: PropfindDeps,
    query: PropfindQuery,
    *,
    filter_href: Callable[[str], Awaitable[bool]] | None = None,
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
            filter_href=filter_href,
            responses=responses,
        )
    return WebDavMultiStatus(responses=responses)
