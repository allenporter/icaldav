"""Transport-agnostic PROPFIND loader and evaluator for `WebDavStore` + sidecars."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from icaldav.webdav.engine.models import (
    PropfindQuery,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.principals import (
    build_principal_group_snapshot,
    collect_principal_collection_children,
    is_principal_collection_prefix,
    resolve_caller_principal_and_groups,
)
from icaldav.webdav.engine.prop_eval import evaluate_target
from icaldav.webdav.engine.property_specs import (
    WebDavResourceKind,
    WebDavResourceTarget,
)
from icaldav.webdav.engine.propfind_targets import (
    CollectionKindClassifier as CollectionKindClassifier,
)
from icaldav.webdav.engine.propfind_targets import (
    PropfindDeps as PropfindDeps,
)
from icaldav.webdav.engine.propfind_targets import (
    SupportedReportsResolver as SupportedReportsResolver,
)
from icaldav.webdav.engine.propfind_targets import (
    build_principal_target,
    collection_href,
    load_sidecar_state,
    make_collection_target,
    make_target,
    sidecar_state_from_raw,
)
from icaldav.webdav.engine.propfind_targets import (
    build_resource_target as build_resource_target,
)
from icaldav.webdav.store.principals import WebDavPrincipal
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    LockRecord,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
)


async def _resolve_parent_collection_kind(
    deps: PropfindDeps, res_meta: ResourceMeta
) -> str | None:
    if deps.collection_classifier is None:
        return None
    parent_meta = await deps.store.get_collection_meta(res_meta.path.collection_path)
    return deps.collection_classifier(parent_meta) if parent_meta is not None else None


async def _load_principal_area_target(
    deps: PropfindDeps,
    norm: str,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> tuple[WebDavResourceTarget | None, Sequence[WebDavPrincipal] | None]:
    if deps.principal_store is None:
        return None, None
    if norm == "/principals":
        sidecar = await load_sidecar_state(deps, "/principals", is_collection=True)
        return (
            make_target(
                deps,
                href="/principals/",
                kind=WebDavResourceKind.COLLECTION,
                sidecar=sidecar,
                caller=caller,
                caller_groups=caller_groups,
            ),
            None,
        )
    if "//" in norm:
        return None, None
    p_href = f"{norm}/"
    principal = await deps.principal_store.get_principal_by_path(p_href)
    if principal is not None:
        return (
            await build_principal_target(
                deps, principal, caller=caller, caller_groups=caller_groups
            ),
            None,
        )
    principals = await deps.principal_store.list_principals()
    if is_principal_collection_prefix(principals, norm):
        sidecar = await load_sidecar_state(deps, norm, is_collection=True)
        return (
            make_target(
                deps,
                href=p_href,
                kind=WebDavResourceKind.COLLECTION,
                sidecar=sidecar,
                caller=caller,
                caller_groups=caller_groups,
            ),
            principals,
        )
    return None, principals


async def load_target_by_href(
    deps: PropfindDeps,
    href: str,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> WebDavResourceTarget | None:
    """Load a `WebDavResourceTarget` for a decoded local `href`, or `None` if unmapped."""
    norm = href.rstrip("/") or "/"
    if deps.principal_store is not None and (
        norm == "/principals" or norm.startswith("/principals/")
    ):
        target, _ = await _load_principal_area_target(
            deps, norm, caller=caller, caller_groups=caller_groups
        )
        return target
    coll_meta = await deps.store.get_collection_meta(CollectionPath(path=norm))
    if coll_meta is not None:
        sidecar = await load_sidecar_state(deps, coll_meta.path, is_collection=True)
        return make_collection_target(
            deps, coll_meta, sidecar, caller=caller, caller_groups=caller_groups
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
    parent_norm: str,
    prefetched_principals: Sequence[WebDavPrincipal] | None,
) -> tuple[list[_Depth1Entry], _GroupSnapshot]:
    """Return direct child principal/virtual-collection entries and a group snapshot."""
    if deps.principal_store is None:
        return [], ({}, {})
    principals = (
        prefetched_principals
        if prefetched_principals is not None
        else await deps.principal_store.list_principals()
    )
    entries = [
        _Depth1Entry(principal, f"{child_norm}/", child_norm)
        for principal, child_norm in collect_principal_collection_children(
            principals, parent_norm
        )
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
            collection_href(child.path)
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
    sidecar = sidecar_state_from_raw(
        props_by_key.get(entry.key, {}) if props_by_key is not None else None,
        acls_by_key.get(entry.key),
        tuple(locks_by_key.get(entry.key, ())),
        sync_token,
        is_collection=is_collection,
    )
    if meta is None:
        return make_target(
            deps,
            href=entry.href,
            kind=WebDavResourceKind.COLLECTION,
            sidecar=sidecar,
            caller=caller,
            caller_groups=caller_groups,
        )
    if isinstance(meta, WebDavPrincipal):
        members_by_key, membership_by_key = group_snapshot
        return make_target(
            deps,
            href=entry.href,
            kind=WebDavResourceKind.PRINCIPAL,
            sidecar=sidecar,
            caller=caller,
            caller_groups=caller_groups,
            target_principal=meta,
            target_group_members=members_by_key.get(entry.key, ()),
            target_group_membership=membership_by_key.get(entry.key, ()),
        )
    if isinstance(meta, CollectionMeta):
        return make_collection_target(
            deps, meta, sidecar, caller=caller, caller_groups=caller_groups
        )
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


async def _append_depth1_members(
    deps: PropfindDeps,
    root_target: WebDavResourceTarget,
    query: PropfindQuery,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
    caller_known: bool,
    allow_member: Callable[[str, str | None], bool] | None,
    prefetched_principals: Sequence[WebDavPrincipal] | None,
    responses: list[WebDavResourceStatus],
) -> None:
    norm = root_target.href.rstrip("/") or "/"
    group_snapshot: _GroupSnapshot = ({}, {})
    if deps.principal_store is not None and (
        norm == "/principals" or norm.startswith("/principals/")
    ):
        entries, group_snapshot = await _collect_principal_entries(
            deps, norm, prefetched_principals
        )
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
    prefetched_principals: Sequence[WebDavPrincipal] | None = None
    norm_href = query.href.rstrip("/") or "/"
    if deps.principal_store is not None and (
        norm_href == "/principals" or norm_href.startswith("/principals/")
    ):
        root_target, prefetched_principals = await _load_principal_area_target(
            deps, norm_href, caller=caller, caller_groups=caller_groups
        )
    else:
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
    can_enumerate = root_target.kind in (
        WebDavResourceKind.ROOT,
        WebDavResourceKind.COLLECTION,
    ) or (
        root_target.kind == WebDavResourceKind.PRINCIPAL
        and deps.principal_store is not None
        and root_target.href.startswith("/principals/")
    )
    if query.depth > 0 and can_enumerate:
        await _append_depth1_members(
            deps,
            root_target,
            query,
            caller=caller,
            caller_groups=caller_groups,
            caller_known=caller_known,
            allow_member=allow_member,
            prefetched_principals=prefetched_principals,
            responses=responses,
        )
    return WebDavMultiStatus(responses=responses)
