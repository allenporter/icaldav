"""Domain evaluation for RFC 3744 §9.2 `DAV:acl-principal-prop-set` and §9.3 `DAV:principal-match` REPORTs."""

from __future__ import annotations

from collections.abc import Sequence

from icaldav.engine.collections import (
    normalize_decoded_local_path,
    resolve_internal_href,
)
from icaldav.engine.expand import _ExpandState, extract_property_hrefs
from icaldav.engine.models import ResourceKind, ResourceTarget
from icaldav.engine.property_specs import (
    _resolve_acl,
    _resolve_explicit_props,
    required_privilege_for_prop,
    resolve_single_prop,
)
from icaldav.engine.target_loader import (
    PRINCIPALS_COLLECTION_PATH,
    list_root_child_collections,
    load_calendar_resource_target,
    load_resource_target,
    resolve_caller_principal_and_groups,
    resolve_local_href,
)
from icaldav.protocol import CALDAV, CalDavProp
from icaldav.store.types import CalendarStore, PrincipalStore
from icaldav.webdav.engine.acl import (
    PrincipalMatchKind,
    normalize_principal_href,
    principal_matches,
)
from icaldav.webdav.engine.models import (
    AclPrincipalPropSetQuery,
    PrincipalMatchQuery,
    PropertyValue,
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp, is_infoset_value
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourceMeta

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)
_GROUP_MEMBER_SET_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBER_SET)
_GROUP_MEMBERSHIP_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBERSHIP)
_CALENDAR_USER_ADDRESS_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET
)

SEARCHABLE_PRINCIPAL_PROPERTY_DESCRIPTIONS: tuple[tuple[PropertyTag, str], ...] = (
    (_DISPLAYNAME_TAG, "Display name"),
    (_CALENDAR_USER_ADDRESS_SET_TAG, "Calendar user address"),
)
"""Advertised RFC 3744 §9.5 searchable principal properties and English descriptions."""


class UnsupportedReportError(ValueError):
    """Raised when a REPORT is invoked on a resource kind that does not support it."""


_CALLER_DEPENDENT_PRINCIPAL_PROPS = frozenset(
    {
        PropertyTag(DAV, DavProp.PRINCIPAL_URL),
        PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET),
        _CALENDAR_USER_ADDRESS_SET_TAG,
    }
)
_NON_PRINCIPAL_MATCH_PROPS = frozenset(
    {
        PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL),
        PropertyTag(DAV, DavProp.ACL),
        PropertyTag(DAV, DavProp.INHERITED_ACL_SET),
        PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET),
        PropertyTag(DAV, DavProp.SUPPORTED_REPORT_SET),
    }
)


def evaluate_privileged_props(
    target: ResourceTarget,
    props: Sequence[PropertyTag] | None,
    granted: set[PropertyTag],
) -> WebDavResourceStatus:
    """Evaluate optional `props` on `target` enforcing per-property privileges."""
    if props is None:
        return WebDavResourceStatus(href=target.href, status_code=200)
    unique_props = tuple(dict.fromkeys(props))
    permitted: list[PropertyTag] = []
    forbidden: dict[PropertyTag, PropertyValue | None] = {}
    for tag in unique_props:
        if required_privilege_for_prop(tag) in granted:
            permitted.append(tag)
        else:
            forbidden[tag] = None
    if unique_props and not permitted:
        return WebDavResourceStatus(
            href=target.href,
            propstats=[PropstatBlock(status_code=403, properties=forbidden)],
        )
    ok_props, err_props = _resolve_explicit_props(target, permitted)
    blocks: list[PropstatBlock] = []
    if ok_props or (not unique_props and not err_props and not forbidden):
        blocks.append(PropstatBlock(status_code=200, properties=ok_props))
    if forbidden:
        blocks.append(PropstatBlock(status_code=403, properties=forbidden))
    if err_props:
        blocks.append(PropstatBlock(status_code=404, properties=err_props))
    return WebDavResourceStatus(href=target.href, propstats=blocks)


def _extract_property_ace_href(
    target: ResourceTarget, prop_tag: PropertyTag
) -> tuple[str, bool] | None:
    """Resolve a single principal href and dead-XML flag from an ACE's `<DAV:property>` element."""
    raw_val = resolve_single_prop(target, prop_tag)
    if raw_val is None:
        return None
    hrefs = extract_property_hrefs(prop_tag, raw_val)
    if len(hrefs) != 1:
        return None
    return hrefs[0], is_infoset_value(raw_val)


def _collect_acl_principal_refs(
    target: ResourceTarget,
    origin: tuple[str, str, int] | None,
    *,
    base_path: str = "",
) -> list[tuple[str, str | None]]:
    """Extract ordered, deduplicated `(display_href, canonical_local_href)` pairs from `target`'s ACL."""
    seen: set[str] = set()
    refs: list[tuple[str, str | None]] = []
    for ace in _resolve_acl(target):
        raw_href: str | None = None
        is_dead_xml = False
        if ace.principal_kind == PrincipalMatchKind.HREF:
            raw_href = ace.principal_href
        elif (
            ace.principal_kind == PrincipalMatchKind.PROPERTY
            and ace.principal_property is not None
        ):
            extracted = _extract_property_ace_href(target, ace.principal_property)
            if extracted is not None:
                raw_href, is_dead_xml = extracted
        if not raw_href:
            continue
        local_href = (
            resolve_local_href(raw_href, origin, base_path=base_path)
            if is_dead_xml
            else resolve_internal_href(raw_href, origin)
        )
        # Skip cross-prefix path-absolute dead-XML hrefs rather than fabricating <base_path>/other/... on output.
        if (
            local_href is None
            and is_dead_xml
            and base_path
            and raw_href.startswith("/")
            and not raw_href.startswith("//")
        ):
            continue
        dedup_key = local_href if local_href is not None else raw_href
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        refs.append((dedup_key, local_href))
    return refs


async def _evaluate_acl_principal_entry(
    state: _ExpandState,
    display_href: str,
    local_href: str | None,
    props: tuple[PropertyTag, ...],
) -> WebDavResourceStatus:
    """Evaluate requested properties for one principal referenced in a resource ACL."""
    state.consume_expansion()
    if local_href is None:
        return WebDavResourceStatus(href=display_href, status_code=404)
    granted = await state.granted_privileges(local_href)
    if _READ_PRIV not in granted:
        return WebDavResourceStatus(href=display_href, status_code=403)
    target = await state.load_target(local_href)
    if target is None or target.kind != ResourceKind.PRINCIPAL:
        return WebDavResourceStatus(href=display_href, status_code=404)
    return evaluate_privileged_props(target, props, granted)


async def evaluate_acl_principal_prop_set(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: AclPrincipalPropSetQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
) -> WebDavMultiStatus:
    """Evaluate an RFC 3744 §9.2 `DAV:acl-principal-prop-set` REPORT."""
    canonical_href = normalize_decoded_local_path(query.href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")

    props = query.props if query.props is not None else ()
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
                include_locks=_LOCKDISCOVERY_TAG in props,
                include_group_members=_GROUP_MEMBER_SET_TAG in props,
                include_group_membership=_GROUP_MEMBERSHIP_TAG in props,
            )
            target_acl = await state.get_acl(canonical_href)
            target = await load_resource_target(
                store,
                principal_store,
                query.href,
                canonical_href,
                caller=caller,
                principal_groups=caller_groups,
                owner_href=owner_href,
                max_resource_size=max_resource_size,
                acl=target_acl,
                include_locks=False,
                include_group_members=False,
                include_group_membership=False,
            )
            if target is None:
                raise FileNotFoundError(f"Resource not found: {query.href}")

            refs = _collect_acl_principal_refs(target, origin, base_path=base_path)
            responses = [
                await _evaluate_acl_principal_entry(
                    state, display_href, local_href, props
                )
                for display_href, local_href in refs
            ]
    return WebDavMultiStatus(responses=responses)


def _is_matchable_principal_property(
    target_kind: ResourceKind, prop_tag: PropertyTag
) -> bool:
    """Return True when `prop_tag` identifies target-owned principal hrefs on `target_kind`."""
    if prop_tag in _NON_PRINCIPAL_MATCH_PROPS:
        return False
    if (
        target_kind != ResourceKind.PRINCIPAL
        and prop_tag in _CALLER_DEPENDENT_PRINCIPAL_PROPS
    ):
        return False
    return True


def _target_matches_principal_property(
    target: ResourceTarget,
    prop_tag: PropertyTag,
    norm_caller: str | None,
    norm_groups: frozenset[str],
    origin: tuple[str, str, int] | None,
    *,
    base_path: str = "",
) -> bool:
    """Return True when `prop_tag` on `target` contains an href matching the current user."""
    if norm_caller is None or not _is_matchable_principal_property(
        target.kind, prop_tag
    ):
        return False
    raw_val = resolve_single_prop(target, prop_tag)
    if raw_val is None:
        return False
    is_dead_xml = is_infoset_value(raw_val)
    for raw_href in extract_property_hrefs(prop_tag, raw_val):
        local_href = (
            resolve_local_href(raw_href, origin, base_path=base_path)
            if is_dead_xml
            else resolve_internal_href(raw_href, origin)
        )
        if local_href is None:
            continue
        if principal_matches(
            normalize_principal_href(local_href), norm_caller, norm_groups
        ):
            return True
    return False


def _match_spec_tags(query: PrincipalMatchQuery) -> frozenset[PropertyTag]:
    """Return all property tags referenced by `query` (search property + requested props)."""
    tags = set(query.props or ())
    if query.principal_property is not None:
        tags.add(query.principal_property)
    return frozenset(tags)


async def _evaluate_match_self(
    state: _ExpandState,
    cand_href: str,
    query: PrincipalMatchQuery,
    granted: set[PropertyTag],
    norm_caller: str | None,
    norm_groups: frozenset[str],
    cand_target: ResourceTarget | None,
) -> WebDavResourceStatus | None:
    """Evaluate `<DAV:self/>` matching for a single readable candidate."""
    if norm_caller is None or not principal_matches(
        normalize_principal_href(cand_href), norm_caller, norm_groups
    ):
        return None
    target = cand_target or await state.load_target(cand_href)
    if target is None or target.kind != ResourceKind.PRINCIPAL:
        return None
    return evaluate_privileged_props(target, query.props, granted)


async def _evaluate_match_candidate(
    state: _ExpandState,
    cand_href: str,
    query: PrincipalMatchQuery,
    norm_caller: str | None,
    norm_groups: frozenset[str],
    *,
    cand_target: ResourceTarget | None = None,
) -> WebDavResourceStatus | None:
    """Check ACL visibility and `<DAV:self>` / `<DAV:principal-property>` match for one candidate."""
    granted = await state.granted_privileges(cand_href)
    if _READ_PRIV not in granted:
        return None
    if query.self_match:
        return await _evaluate_match_self(
            state, cand_href, query, granted, norm_caller, norm_groups, cand_target
        )
    assert query.principal_property is not None
    if required_privilege_for_prop(query.principal_property) not in granted:
        return None
    target = cand_target or await state.load_target(cand_href)
    if target is None:
        return None
    if not _target_matches_principal_property(
        target,
        query.principal_property,
        norm_caller,
        norm_groups,
        state.origin,
        base_path=state.base_path,
    ):
        return None
    return evaluate_privileged_props(target, query.props, granted)


async def _evaluate_match_principals(
    state: _ExpandState,
    query: PrincipalMatchQuery,
    norm_caller: str | None,
    norm_groups: frozenset[str],
) -> list[WebDavResourceStatus]:
    """Evaluate `DAV:principal-match` across all registered principal resources."""
    principals = await state.principal_store.list_principals()
    results: list[WebDavResourceStatus] = []
    for p in principals:
        entry = await _evaluate_match_candidate(
            state, p.principal_path, query, norm_caller, norm_groups
        )
        if entry is not None:
            results.append(entry)
    return results


async def _evaluate_match_collection_resources(
    state: _ExpandState,
    coll: CollectionPath,
    query: PrincipalMatchQuery,
    norm_caller: str | None,
    norm_groups: frozenset[str],
) -> list[WebDavResourceStatus]:
    """Evaluate `DAV:principal-match` across member resources of `coll`."""
    if query.self_match:
        return []
    need_acl = bool(
        query.props
        and any(required_privilege_for_prop(tag) != _READ_PRIV for tag in query.props)
    )
    results: list[WebDavResourceStatus] = []
    items = (
        [
            child
            for child in await state.store.list_children(coll)
            if isinstance(child, ResourceMeta)
        ]
        if isinstance(state.store, WebDavStore)
        else await state.store.get_resources(coll)
    )
    coll_kind = await state.store.get_collection_kind(coll)
    if coll_kind is None:
        return []
    for res in items:
        cand_target = await load_calendar_resource_target(
            state.store,
            res,
            caller=state.caller,
            owner_href=state.owner_href,
            include_props=True,
            include_acl=need_acl,
            include_locks=state.include_locks,
            principal_groups=state.caller_groups,
            parent_collection_kind=coll_kind,
        )
        entry = await _evaluate_match_candidate(
            state,
            res.href,
            query,
            norm_caller,
            norm_groups,
            cand_target=cand_target,
        )
        if entry is not None:
            results.append(entry)
    return results


async def _evaluate_match_root_collections(
    state: _ExpandState,
    query: PrincipalMatchQuery,
    norm_caller: str | None,
    norm_groups: frozenset[str],
) -> list[WebDavResourceStatus]:
    """Evaluate `DAV:principal-match` across readable non-principal collections and their members."""
    results: list[WebDavResourceStatus] = []
    for coll in await list_root_child_collections(state.store):
        if coll == PRINCIPALS_COLLECTION_PATH:
            continue
        coll_href = f"{coll.canonical}/"
        if _READ_PRIV not in await state.granted_privileges(coll_href):
            continue
        if entry := await _evaluate_match_candidate(
            state, coll_href, query, norm_caller, norm_groups
        ):
            results.append(entry)
        results.extend(
            await _evaluate_match_collection_resources(
                state, coll, query, norm_caller, norm_groups
            )
        )
    return results


async def _evaluate_match_root_members(
    state: _ExpandState,
    query: PrincipalMatchQuery,
    norm_caller: str | None,
    norm_groups: frozenset[str],
) -> list[WebDavResourceStatus]:
    """Evaluate `DAV:principal-match` across all readable descendants beneath `/`."""
    results: list[WebDavResourceStatus] = []
    if _READ_PRIV in await state.granted_privileges("/principals/"):
        if not query.self_match and (
            entry := await _evaluate_match_candidate(
                state, "/principals/", query, norm_caller, norm_groups
            )
        ):
            results.append(entry)
        results.extend(
            await _evaluate_match_principals(state, query, norm_caller, norm_groups)
        )
    if not query.self_match:
        results.extend(
            await _evaluate_match_root_collections(
                state, query, norm_caller, norm_groups
            )
        )
    return results


async def evaluate_principal_match(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: PrincipalMatchQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
) -> WebDavMultiStatus:
    """Evaluate an RFC 3744 §9.3 `DAV:principal-match` REPORT."""
    canonical_href = normalize_decoded_local_path(query.href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")

    spec_tags = _match_spec_tags(query)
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
                base_path=base_path,
                include_locks=_LOCKDISCOVERY_TAG in spec_tags,
                include_group_members=_GROUP_MEMBER_SET_TAG in spec_tags,
                include_group_membership=_GROUP_MEMBERSHIP_TAG in spec_tags,
            )
            target = await state.load_target(canonical_href)
            if target is None:
                raise FileNotFoundError(f"Resource not found: {query.href}")
            if target.kind in (ResourceKind.PRINCIPAL, ResourceKind.RESOURCE):
                raise UnsupportedReportError(
                    f"DAV:principal-match REPORT is not supported on {target.kind}"
                )

            norm_caller = (
                normalize_principal_href(caller.principal_path)
                if caller_known and caller is not None
                else None
            )
            norm_groups = (
                frozenset(normalize_principal_href(g) for g in caller_groups)
                if norm_caller is not None
                else frozenset()
            )

            if canonical_href == "/principals/":
                responses = await _evaluate_match_principals(
                    state, query, norm_caller, norm_groups
                )
            elif target.kind == ResourceKind.ROOT:
                responses = await _evaluate_match_root_members(
                    state, query, norm_caller, norm_groups
                )
            else:
                responses = await _evaluate_match_collection_resources(
                    state,
                    CollectionPath(path=canonical_href.rstrip("/") or "/"),
                    query,
                    norm_caller,
                    norm_groups,
                )
    return WebDavMultiStatus(responses=responses)
