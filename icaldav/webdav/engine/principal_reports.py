"""Domain evaluation for RFC 3744 §9.2–§9.5 principal REPORTs on `WebDavStore`."""

from __future__ import annotations

from collections.abc import Sequence

from icaldav.webdav.engine.acl import (
    PrincipalMatchKind,
    default_owner_acl,
    evaluate_privileges,
    normalize_principal_href,
    principal_matches,
)
from icaldav.webdav.engine.models import (
    AclPrincipalPropSetQuery,
    PrincipalMatchQuery,
    PrincipalSearchQuery,
    SearchCriteria,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.principals import (
    principal_display_name,
    resolve_caller_principal_and_groups,
)
from icaldav.webdav.engine.property_specs import (
    WebDavResourceKind,
    WebDavResourceTarget,
    evaluate_resource_properties,
    required_privilege_for_prop,
    resolve_single_prop,
)
from icaldav.webdav.engine.propfind import (
    PropfindDeps,
    build_collection_target,
    build_principal_target,
    build_resource_target,
    load_target_by_href,
)
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp
from icaldav.webdav.store.principals import WebDavPrincipal
from icaldav.webdav.store.types import CollectionMeta, CollectionPath, PropertyTag

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_OWNER_TAG = PropertyTag(DAV, DavProp.OWNER)
_SEARCHABLE_PRINCIPAL_PROPS = frozenset({_DISPLAYNAME_TAG})

SEARCHABLE_PRINCIPAL_PROPERTY_DESCRIPTIONS: tuple[tuple[PropertyTag, str], ...] = (
    (_DISPLAYNAME_TAG, "Display name"),
)
"""Advertised RFC 3744 §9.5 searchable principal properties."""


class UnsupportedReportError(ValueError):
    """Raised when a principal REPORT is invoked on an unsupported target kind."""


def _granted_on_target(
    target: WebDavResourceTarget,
    *,
    caller_known: bool,
) -> set[PropertyTag]:
    if not target.acl_enabled:
        return {_READ_PRIV}
    if not caller_known:
        return set()
    aces = (
        target.acl if target.acl is not None else default_owner_acl(target.owner_href)
    )
    return set(
        evaluate_privileges(
            aces,
            current_principal_href=(
                target.caller_principal.principal_path
                if target.caller_principal
                else None
            ),
            principal_groups=target.caller_groups,
            owner_href=target.owner_href,
            resource_href=target.href,
            supported_privileges=target.supported_privileges,
        )
    )


def _project_target(
    deps: PropfindDeps,
    target: WebDavResourceTarget,
    props: Sequence[PropertyTag] | None,
    granted: set[PropertyTag],
) -> WebDavResourceStatus:
    if props is None:
        return WebDavResourceStatus(href=target.href, status_code=200)
    return evaluate_resource_properties(
        target, props, deps.specs, granted=granted if target.acl_enabled else None
    )


async def evaluate_acl_principal_prop_set(
    deps: PropfindDeps,
    query: AclPrincipalPropSetQuery,
) -> WebDavMultiStatus:
    """Evaluate RFC 3744 §9.2 `DAV:acl-principal-prop-set` against `target`'s ACL."""
    caller_known, caller, caller_groups = await resolve_caller_principal_and_groups(
        deps.principal_store, query.user_id
    )
    target = await load_target_by_href(
        deps, query.href, caller=caller, caller_groups=caller_groups
    )
    if target is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")
    if deps.principal_store is None:
        return WebDavMultiStatus(responses=[])
    aces = (
        target.acl if target.acl is not None else default_owner_acl(target.owner_href)
    )
    responses: list[WebDavResourceStatus] = []
    seen: set[str] = set()
    for ace in aces:
        if ace.principal_kind != PrincipalMatchKind.HREF or not ace.principal_href:
            continue
        p_href = normalize_principal_href(ace.principal_href)
        p_slash = f"{p_href}/" if p_href != "/" else "/"
        if p_slash in seen:
            continue
        seen.add(p_slash)
        principal = await deps.principal_store.get_principal_by_path(p_slash)
        if principal is None:
            continue
        p_target = await build_principal_target(
            deps, principal, caller=caller, caller_groups=caller_groups
        )
        granted = _granted_on_target(p_target, caller_known=caller_known)
        if _READ_PRIV not in granted:
            continue
        responses.append(_project_target(deps, p_target, query.props, granted))
    return WebDavMultiStatus(responses=responses)


def _matches_self(
    candidate: WebDavResourceTarget,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> bool:
    if caller is None or candidate.kind != WebDavResourceKind.PRINCIPAL:
        return False
    return principal_matches(
        normalize_principal_href(candidate.href),
        normalize_principal_href(caller.principal_path),
        caller_groups,
    )


def _matches_principal_property(
    candidate: WebDavResourceTarget,
    prop_tag: PropertyTag,
    deps: PropfindDeps,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
) -> bool:
    if caller is None or prop_tag != _OWNER_TAG:
        return False
    val = resolve_single_prop(candidate, prop_tag, deps.specs)
    if not isinstance(val, str):
        return False
    return principal_matches(
        normalize_principal_href(val),
        normalize_principal_href(caller.principal_path),
        caller_groups,
    )


async def _collect_self_matches(
    deps: PropfindDeps,
    norm_root: str,
    query: PrincipalMatchQuery,
    *,
    caller: WebDavPrincipal,
    caller_groups: frozenset[str],
    caller_known: bool,
) -> list[WebDavResourceStatus]:
    if deps.principal_store is None:
        return []
    prefix = "/" if norm_root == "/" else f"{norm_root}/"
    responses: list[WebDavResourceStatus] = []
    for principal in await deps.principal_store.list_principals():
        if not normalize_principal_href(principal.principal_path).startswith(prefix):
            continue
        p_target = await build_principal_target(
            deps, principal, caller=caller, caller_groups=caller_groups
        )
        if not _matches_self(p_target, caller, caller_groups):
            continue
        granted = _granted_on_target(p_target, caller_known=caller_known)
        if _READ_PRIV in granted:
            responses.append(_project_target(deps, p_target, query.props, granted))
    return responses


async def _match_store_subtree(
    deps: PropfindDeps,
    root_coll: CollectionPath,
    prop_tag: PropertyTag,
    query: PrincipalMatchQuery,
    *,
    caller: WebDavPrincipal,
    caller_groups: frozenset[str],
    caller_known: bool,
) -> list[WebDavResourceStatus]:
    responses: list[WebDavResourceStatus] = []
    queue: list[CollectionPath] = [root_coll]
    while queue:
        current = queue.pop()
        for child in await deps.store.list_children(current):
            if isinstance(child, CollectionMeta):
                queue.append(child.path)
                c_target = await build_collection_target(
                    deps, child, caller=caller, caller_groups=caller_groups
                )
            else:
                c_target = await build_resource_target(
                    deps, child, caller=caller, caller_groups=caller_groups
                )
            if not _matches_principal_property(
                c_target, prop_tag, deps, caller, caller_groups
            ):
                continue
            granted = _granted_on_target(c_target, caller_known=caller_known)
            if _READ_PRIV in granted:
                responses.append(_project_target(deps, c_target, query.props, granted))
    return responses


async def _collect_property_matches(
    deps: PropfindDeps,
    norm_root: str,
    query: PrincipalMatchQuery,
    *,
    caller: WebDavPrincipal,
    caller_groups: frozenset[str],
    caller_known: bool,
) -> list[WebDavResourceStatus]:
    prop_tag = query.principal_property
    if prop_tag is None:
        return []
    responses: list[WebDavResourceStatus] = []
    prefix = "/" if norm_root == "/" else f"{norm_root}/"
    if deps.principal_store is not None and norm_root in ("/", "/principals"):
        for principal in await deps.principal_store.list_principals():
            if not normalize_principal_href(principal.principal_path).startswith(
                prefix
            ):
                continue
            p_target = await build_principal_target(
                deps, principal, caller=caller, caller_groups=caller_groups
            )
            if not _matches_principal_property(
                p_target, prop_tag, deps, caller, caller_groups
            ):
                continue
            granted = _granted_on_target(p_target, caller_known=caller_known)
            if _READ_PRIV in granted:
                responses.append(_project_target(deps, p_target, query.props, granted))
    if deps.principal_store is not None and (
        norm_root == "/principals" or norm_root.startswith("/principals/")
    ):
        return responses
    root_coll = CollectionPath(path=norm_root)
    responses.extend(
        await _match_store_subtree(
            deps,
            root_coll,
            prop_tag,
            query,
            caller=caller,
            caller_groups=caller_groups,
            caller_known=caller_known,
        )
    )
    return responses


async def evaluate_principal_match(
    deps: PropfindDeps,
    query: PrincipalMatchQuery,
) -> WebDavMultiStatus:
    """Evaluate RFC 3744 §9.3 `DAV:principal-match` on a collection resource."""
    caller_known, caller, caller_groups = await resolve_caller_principal_and_groups(
        deps.principal_store, query.user_id
    )
    target = await load_target_by_href(
        deps, query.href, caller=caller, caller_groups=caller_groups
    )
    if target is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")
    if target.kind == WebDavResourceKind.RESOURCE:
        raise UnsupportedReportError("principal-match requires a collection target")
    if deps.principal_store is None or caller is None:
        return WebDavMultiStatus(responses=[])
    norm_root = target.href.rstrip("/") or "/"
    responses = (
        await _collect_self_matches(
            deps,
            norm_root,
            query,
            caller=caller,
            caller_groups=caller_groups,
            caller_known=caller_known,
        )
        if query.self_match
        else await _collect_property_matches(
            deps,
            norm_root,
            query,
            caller=caller,
            caller_groups=caller_groups,
            caller_known=caller_known,
        )
    )
    return WebDavMultiStatus(responses=responses)


def _searchable_value(principal: WebDavPrincipal, tag: PropertyTag) -> str | None:
    if tag == _DISPLAYNAME_TAG:
        return principal_display_name(principal)
    return None


def _valid_search_criteria(
    criteria: Sequence[SearchCriteria],
) -> list[SearchCriteria] | None:
    active: list[SearchCriteria] = []
    for crit in criteria:
        if crit.prop_tag not in _SEARCHABLE_PRINCIPAL_PROPS:
            return None
        term = crit.match.strip()
        if not term:
            return None
        active.append(SearchCriteria(prop_tag=crit.prop_tag, match=term))
    return active


def _principal_matches_criteria(
    principal: WebDavPrincipal,
    criteria: Sequence[SearchCriteria],
) -> bool:
    for crit in criteria:
        val = _searchable_value(principal, crit.prop_tag)
        if val is None or crit.match.casefold() not in val.casefold():
            return False
    return True


def _in_any_scope(principal_path: str, scopes: tuple[str, ...]) -> bool:
    norm_p = normalize_principal_href(principal_path)
    return any(
        norm_p.startswith("/" if s == "/" else f"{s.rstrip('/')}/") for s in scopes
    )


async def _evaluate_search_candidate(
    deps: PropfindDeps,
    principal: WebDavPrincipal,
    criteria: Sequence[SearchCriteria],
    query: PrincipalSearchQuery,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
    caller_known: bool,
) -> WebDavResourceStatus | None:
    if not _principal_matches_criteria(principal, criteria):
        return None
    p_target = await build_principal_target(
        deps, principal, caller=caller, caller_groups=caller_groups
    )
    granted = _granted_on_target(p_target, caller_known=caller_known)
    if _READ_PRIV not in granted:
        return None
    if p_target.acl_enabled and any(
        required_privilege_for_prop(c.prop_tag, deps.specs) not in granted
        for c in criteria
    ):
        return None
    return _project_target(deps, p_target, query.props, granted)


async def _can_read_principals_root(
    deps: PropfindDeps,
    *,
    caller: WebDavPrincipal | None,
    caller_groups: frozenset[str],
    caller_known: bool,
) -> bool:
    principals_target = await load_target_by_href(
        deps, "/principals/", caller=caller, caller_groups=caller_groups
    )
    return principals_target is not None and _READ_PRIV in _granted_on_target(
        principals_target, caller_known=caller_known
    )


async def evaluate_principal_search(
    deps: PropfindDeps,
    query: PrincipalSearchQuery,
) -> WebDavMultiStatus:
    """Evaluate RFC 3744 §9.4 `DAV:principal-property-search` against `WebDavPrincipalStore`."""
    caller_known, caller, caller_groups = await resolve_caller_principal_and_groups(
        deps.principal_store, query.user_id
    )
    target = await load_target_by_href(
        deps, query.href, caller=caller, caller_groups=caller_groups
    )
    if target is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")
    if target.kind == WebDavResourceKind.RESOURCE:
        raise UnsupportedReportError(
            "principal-property-search requires a collection target"
        )
    criteria = _valid_search_criteria(query.criteria) if query.criteria else None
    if not criteria or deps.principal_store is None:
        return WebDavMultiStatus(responses=[])
    scopes = (
        ("/principals/",)
        if query.apply_to_principal_collection_set
        else (target.href.rstrip("/") or "/",)
    )
    if (
        not query.apply_to_principal_collection_set
        and target.href == "/"
        and not await _can_read_principals_root(
            deps,
            caller=caller,
            caller_groups=caller_groups,
            caller_known=caller_known,
        )
    ):
        return WebDavMultiStatus(responses=[])
    responses: list[WebDavResourceStatus] = []
    for principal in await deps.principal_store.list_principals():
        if not _in_any_scope(principal.principal_path, scopes):
            continue
        status = await _evaluate_search_candidate(
            deps,
            principal,
            criteria,
            query,
            caller=caller,
            caller_groups=caller_groups,
            caller_known=caller_known,
        )
        if status is not None:
            responses.append(status)
    return WebDavMultiStatus(responses=responses)
