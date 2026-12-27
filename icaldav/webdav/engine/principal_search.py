"""Domain evaluation for RFC 3744 §9.4 `DAV:principal-property-search` REPORT."""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import nullcontext

from icaldav.webdav.engine.acl import normalize_principal_href
from icaldav.webdav.engine.expand import (
    DEFAULT_PRINCIPAL_REPORT_CONFIG,
    ExpandState,
    PrincipalReportConfig,
    extract_property_hrefs,
)
from icaldav.webdav.engine.models import (
    PrincipalSearchQuery,
    SearchCriteria,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.paths import (
    normalize_decoded_local_path,
    resolve_internal_href,
)
from icaldav.webdav.engine.principal_reports import (
    UnsupportedReportError,
    evaluate_privileged_props,
)
from icaldav.webdav.engine.principals import (
    principal_display_name,
    resolve_caller_principal_and_groups,
)
from icaldav.webdav.engine.prop_eval import (
    required_privilege_for_prop,
    resolve_single_prop,
)
from icaldav.webdav.engine.property_specs import (
    WebDavResourceKind,
    WebDavResourceTarget,
)
from icaldav.webdav.engine.propfind import PropfindDeps
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp
from icaldav.webdav.store.principals import WebDavPrincipal
from icaldav.webdav.store.protocols import TransactionalStore
from icaldav.webdav.store.types import PropertyTag

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_PRINCIPAL_COLLECTION_SET_TAG = PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET)


class PrincipalCollectionPrivilegeError(PermissionError):
    """Raised when `apply-to-principal-collection-set` lacks `DAV:read` on a principal collection."""

    def __init__(self, href: str) -> None:
        super().__init__(f"DAV:read required on principal collection {href}")
        self.href = href


def _parse_search_criteria(
    criteria: Sequence[SearchCriteria],
    config: PrincipalReportConfig,
) -> list[SearchCriteria] | None:
    """Validate and trim search criteria; return None if any criterion is empty or unsearchable."""
    active: list[SearchCriteria] = []
    for crit in criteria:
        trimmed = crit.match.strip()
        if not trimmed or crit.prop_tag not in config.searchable_props:
            return None
        active.append(SearchCriteria(prop_tag=crit.prop_tag, match=trimmed))
    return active


def _searchable_principal_value(
    principal: WebDavPrincipal,
    prop_tag: PropertyTag,
    config: PrincipalReportConfig,
) -> str | None:
    if config.searchable_value_resolver is not None:
        val = config.searchable_value_resolver(principal, prop_tag)
        if val is not None:
            return val
    if prop_tag == _DISPLAYNAME_TAG:
        return principal_display_name(principal)
    return None


def _matches_criterion(
    principal: WebDavPrincipal,
    criterion: SearchCriteria,
    config: PrincipalReportConfig,
) -> bool:
    val = _searchable_principal_value(principal, criterion.prop_tag, config)
    return val is not None and criterion.match.casefold() in val.casefold()


async def _resolve_search_scopes(
    state: ExpandState,
    target: WebDavResourceTarget,
    canonical_href: str,
    apply_to_pcs: bool,
) -> tuple[str, ...]:
    """Resolve collection prefixes searched by `DAV:principal-property-search`."""
    if not apply_to_pcs:
        return (canonical_href,)
    raw_pcs = resolve_single_prop(
        target, _PRINCIPAL_COLLECTION_SET_TAG, state.deps.specs
    )
    if raw_pcs is None:
        return ()
    scopes: list[str] = []
    seen: set[str] = set()
    for raw_href in extract_property_hrefs(
        _PRINCIPAL_COLLECTION_SET_TAG,
        raw_pcs,
        extra_href_set_props=state.config.extra_href_set_props,
    ):
        local_href = resolve_internal_href(raw_href, state.origin)
        if local_href is None or local_href in seen:
            continue
        seen.add(local_href)
        if _READ_PRIV not in await state.granted_privileges(local_href):
            raise PrincipalCollectionPrivilegeError(local_href)
        scopes.append(local_href)
    return tuple(scopes)


def _principal_in_scopes(principal_path: str, scopes: tuple[str, ...]) -> bool:
    """Return True when `principal_path` is a strict descendant of at least one scope prefix."""
    norm_p = normalize_principal_href(principal_path)
    return any(
        norm_p != prefix and norm_p.startswith(prefix)
        for scope in scopes
        if (prefix := scope if scope.endswith("/") else f"{scope}/")
    )


async def _evaluate_search_candidate(
    state: ExpandState,
    principal: WebDavPrincipal,
    active_criteria: Sequence[SearchCriteria],
    props: Sequence[PropertyTag] | None,
) -> WebDavResourceStatus | None:
    """Match criteria, enforce per-principal and per-property ACLs, and project props."""
    if not all(
        _matches_criterion(principal, crit, state.config) for crit in active_criteria
    ):
        return None
    granted = await state.granted_privileges(principal.principal_path)
    if _READ_PRIV not in granted:
        return None
    if any(
        required_privilege_for_prop(c.prop_tag, state.deps.specs) not in granted
        for c in active_criteria
    ):
        return None
    state.consume_expansion()
    p_target = await state.load_target(principal.principal_path)
    if p_target is None:
        return None
    return evaluate_privileged_props(state.deps, p_target, props, granted)


async def _collect_principal_search_responses(
    state: ExpandState,
    active_criteria: Sequence[SearchCriteria],
    query: PrincipalSearchQuery,
    canonical_href: str,
    scopes: tuple[str, ...],
) -> list[WebDavResourceStatus]:
    """Filter principals by scope, criteria, and ACLs, returning 207 response entries."""
    if state.deps.principal_store is None:
        return []
    can_read_principals = (
        True
        if query.apply_to_principal_collection_set or canonical_href != "/"
        else _READ_PRIV in await state.granted_privileges("/principals/")
    )
    responses: list[WebDavResourceStatus] = []
    for p in await state.deps.principal_store.list_principals():
        if not _principal_in_scopes(p.principal_path, scopes):
            continue
        if not can_read_principals and normalize_principal_href(
            p.principal_path
        ).startswith("/principals/"):
            continue
        if entry := await _evaluate_search_candidate(
            state, p, active_criteria, query.props
        ):
            responses.append(entry)
    return responses


async def evaluate_principal_search(
    deps: PropfindDeps,
    query: PrincipalSearchQuery,
    *,
    origin: tuple[str, str, int] | None = None,
    config: PrincipalReportConfig = DEFAULT_PRINCIPAL_REPORT_CONFIG,
) -> WebDavMultiStatus:
    """Evaluate an RFC 3744 §9.4 `DAV:principal-property-search` REPORT."""
    canonical_href = normalize_decoded_local_path(query.href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")

    active_criteria = (
        _parse_search_criteria(query.criteria, config) if query.criteria else None
    )
    store_tx = (
        deps.store.transaction(write=False)
        if isinstance(deps.store, TransactionalStore)
        else nullcontext()
    )
    principal_tx = (
        deps.principal_store.transaction(write=False)
        if isinstance(deps.principal_store, TransactionalStore)
        else nullcontext()
    )
    # Lock order is always store -> principal_store to prevent AB-BA deadlocks with handlers.
    async with store_tx:
        async with principal_tx:
            (
                caller_known,
                caller,
                caller_groups,
            ) = await resolve_caller_principal_and_groups(
                deps.principal_store, query.user_id
            )
            state = ExpandState(
                deps=deps,
                caller_known=caller_known,
                caller=caller,
                caller_groups=caller_groups,
                origin=origin,
                config=config,
            )
            target = await state.load_target(canonical_href)
            if target is None:
                raise FileNotFoundError(f"Resource not found: {query.href}")
            if target.kind == WebDavResourceKind.RESOURCE:
                raise UnsupportedReportError(
                    f"DAV:principal-property-search REPORT is not supported on {target.kind}"
                )
            scopes = await _resolve_search_scopes(
                state,
                target,
                canonical_href,
                query.apply_to_principal_collection_set,
            )
            if not active_criteria or not scopes:
                return WebDavMultiStatus(responses=[])
            responses = await _collect_principal_search_responses(
                state,
                active_criteria,
                query,
                canonical_href,
                scopes,
            )
    return WebDavMultiStatus(responses=responses)
