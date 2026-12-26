"""Domain evaluation for RFC 3744 §9.4 `DAV:principal-property-search` REPORT."""

from __future__ import annotations

from collections.abc import Sequence

from icaldav.engine.collections import (
    normalize_decoded_local_path,
    resolve_internal_href,
)
from icaldav.engine.expand import _ExpandState, extract_property_hrefs
from icaldav.engine.models import ResourceKind, ResourceTarget
from icaldav.engine.principal_reports import (
    UnsupportedReportError,
    evaluate_privileged_props,
)
from icaldav.engine.property_specs import (
    required_privilege_for_prop,
    resolve_single_prop,
)
from icaldav.engine.target_loader import resolve_caller_principal_and_groups
from icaldav.protocol import CALDAV, CalDavProp
from icaldav.store.principal import PrincipalInfo
from icaldav.store.types import CalendarStore, PrincipalStore
from icaldav.webdav.engine.acl import normalize_principal_href
from icaldav.webdav.engine.models import (
    PrincipalSearchQuery,
    SearchCriteria,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.principals import principal_display_name
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp
from icaldav.webdav.store.types import PropertyTag

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_EMAIL_TAG = PropertyTag(DAV, "email")
_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)
_GROUP_MEMBER_SET_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBER_SET)
_GROUP_MEMBERSHIP_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBERSHIP)
_PRINCIPAL_COLLECTION_SET_TAG = PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET)
_CALENDAR_USER_ADDRESS_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET
)
_SEARCHABLE_PRINCIPAL_PROPS = frozenset(
    {_DISPLAYNAME_TAG, _EMAIL_TAG, _CALENDAR_USER_ADDRESS_SET_TAG}
)


class PrincipalCollectionPrivilegeError(PermissionError):
    """Raised when the caller lacks `DAV:read` on a target `DAV:principal-collection-set` href."""

    def __init__(self, href: str) -> None:
        super().__init__(f"DAV:read privilege required on {href}")
        self.href = href


def _searchable_principal_value(
    principal: PrincipalInfo, prop_tag: PropertyTag
) -> str | None:
    """Return the searchable text value for `prop_tag` on `principal`, or None if absent."""
    if prop_tag == _DISPLAYNAME_TAG:
        return principal_display_name(principal)
    if prop_tag in (_EMAIL_TAG, _CALENDAR_USER_ADDRESS_SET_TAG):
        return principal.email or None
    return None


def _parse_search_criteria(
    criteria: Sequence[SearchCriteria],
) -> list[SearchCriteria] | None:
    """Validate and trim criteria, returning None if any prop is unsearchable or match is blank."""
    active: list[SearchCriteria] = []
    for criterion in criteria:
        if criterion.prop_tag not in _SEARCHABLE_PRINCIPAL_PROPS:
            return None
        term = criterion.match.strip()
        if not term:
            return None
        active.append(SearchCriteria(prop_tag=criterion.prop_tag, match=term))
    return active


def _matches_criterion(principal: PrincipalInfo, criterion: SearchCriteria) -> bool:
    val = _searchable_principal_value(principal, criterion.prop_tag)
    return val is not None and criterion.match.casefold() in val.casefold()


async def _resolve_search_scopes(
    state: _ExpandState,
    target: ResourceTarget,
    canonical_href: str,
    apply_to_pcs: bool,
) -> tuple[str, ...]:
    """Resolve collection prefixes searched by `DAV:principal-property-search`."""
    if not apply_to_pcs:
        return (canonical_href,)
    raw_pcs = resolve_single_prop(target, _PRINCIPAL_COLLECTION_SET_TAG)
    if raw_pcs is None:
        return ()
    scopes: list[str] = []
    seen: set[str] = set()
    for raw_href in extract_property_hrefs(_PRINCIPAL_COLLECTION_SET_TAG, raw_pcs):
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
    state: _ExpandState,
    principal: PrincipalInfo,
    active_criteria: Sequence[SearchCriteria],
    props: Sequence[PropertyTag] | None,
) -> WebDavResourceStatus | None:
    """Match criteria, enforce per-principal and per-property ACLs, and project props."""
    if not all(_matches_criterion(principal, crit) for crit in active_criteria):
        return None
    granted = await state.granted_privileges(principal.principal_path)
    if _READ_PRIV not in granted:
        return None
    if any(
        required_privilege_for_prop(c.prop_tag) not in granted for c in active_criteria
    ):
        return None
    state.consume_expansion()
    p_target = await state.load_target(principal.principal_path)
    if p_target is None:
        return None
    return evaluate_privileged_props(p_target, props, granted)


async def _collect_principal_search_responses(
    state: _ExpandState,
    principal_store: PrincipalStore,
    active_criteria: Sequence[SearchCriteria],
    query: PrincipalSearchQuery,
    canonical_href: str,
    scopes: tuple[str, ...],
) -> list[WebDavResourceStatus]:
    """Filter principals by scope, criteria, and ACLs, returning 207 response entries."""
    can_read_principals = (
        True
        if query.apply_to_principal_collection_set or canonical_href != "/"
        else _READ_PRIV in await state.granted_privileges("/principals/")
    )
    responses: list[WebDavResourceStatus] = []
    for p in await principal_store.list_principals():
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
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: PrincipalSearchQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
) -> WebDavMultiStatus:
    """Evaluate an RFC 3744 §9.4 `DAV:principal-property-search` REPORT."""
    canonical_href = normalize_decoded_local_path(query.href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")

    active_criteria = _parse_search_criteria(query.criteria) if query.criteria else None
    spec_tags = tuple(query.props or ())
    # Lock order is always store -> principal_store to prevent AB-BA deadlocks with handlers.
    async with store.transaction(write=False):
        async with principal_store.transaction(write=False):
            (
                caller_known,
                caller,
                caller_groups,
            ) = await resolve_caller_principal_and_groups(
                principal_store, query.user_id
            )
            state = _ExpandState(
                store=store,
                principal_store=principal_store,
                caller_known=caller_known,
                caller=caller,
                caller_groups=caller_groups,
                owner_href=owner_href,
                max_resource_size=max_resource_size,
                origin=origin,
                include_locks=_LOCKDISCOVERY_TAG in spec_tags,
                include_group_members=_GROUP_MEMBER_SET_TAG in spec_tags,
                include_group_membership=_GROUP_MEMBERSHIP_TAG in spec_tags,
            )
            target = await state.load_target(canonical_href)
            if target is None:
                raise FileNotFoundError(f"Resource not found: {query.href}")
            if target.kind == ResourceKind.RESOURCE:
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
                principal_store,
                active_criteria,
                query,
                canonical_href,
                scopes,
            )
    return WebDavMultiStatus(responses=responses)
