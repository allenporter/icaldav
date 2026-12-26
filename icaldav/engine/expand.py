"""WebDAV `DAV:expand-property` REPORT evaluation (RFC 3253 §3.8)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from icaldav.engine.acl import evaluate_privileges
from icaldav.engine.collections import (
    normalize_decoded_local_path,
    resolve_internal_href,
    select_child_collections,
)
from icaldav.engine.models import ResourceKind, ResourceTarget
from icaldav.engine.property_specs import (
    required_privilege_for_prop,
    required_privileges_for_props,
    resolve_single_prop,
)
from icaldav.engine.target_loader import (
    load_resource_target,
    parse_acl,
    resolve_caller_principal_and_groups,
    resolve_local_href,
)
from icaldav.protocol import CALDAV, CalDavProp
from icaldav.store.principal import PrincipalInfo, PrincipalStore
from icaldav.store.types import CalendarResource, CalendarStore
from icaldav.webdav.engine.acl import AccessControlEntry, default_owner_acl
from icaldav.webdav.engine.models import (
    BasePropertyValue,
    ExpandedPropertyValue,
    ExpandPropertyQuery,
    PropertyExpandSpec,
    PropertyValue,
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    DavProp,
    decode_infoset_hrefs,
    is_infoset_value,
)
from icaldav.webdav.store.types import CollectionPath, PropertyTag

MAX_EXPAND_PROPERTY_EXPANSIONS = 1024
"""Maximum total href expansion occurrences evaluated in a single DAV:expand-property REPORT."""

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_ACL_TAG = PropertyTag(DAV, DavProp.ACL)
_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)
_GROUP_MEMBER_SET_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBER_SET)
_GROUP_MEMBERSHIP_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBERSHIP)
_CALENDAR_HOME_SET_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET)
_CALENDAR_USER_ADDRESS_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET
)

_SINGLE_HREF_PROPS = frozenset(
    {
        PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL),
        PropertyTag(DAV, DavProp.PRINCIPAL_URL),
        PropertyTag(DAV, DavProp.OWNER),
        PropertyTag(DAV, DavProp.GROUP),
    }
)
_HREF_SET_PROPS = frozenset(
    {
        PropertyTag(DAV, DavProp.INHERITED_ACL_SET),
        PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET),
        PropertyTag(DAV, DavProp.ALTERNATE_URI_SET),
        PropertyTag(DAV, DavProp.GROUP_MEMBER_SET),
        PropertyTag(DAV, DavProp.GROUP_MEMBERSHIP),
        _CALENDAR_HOME_SET_TAG,
        _CALENDAR_USER_ADDRESS_SET_TAG,
    }
)


class ExpandLimitError(ValueError):
    """Raised when a DAV:expand-property REPORT exceeds the expansion occurrence budget."""


def _dedup_non_empty(hrefs: Sequence[str | None]) -> list[str]:
    """Return unique stripped non-empty href strings preserving order."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in hrefs:
        if raw and (cleaned := raw.strip()) and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def _extract_href_set_values(tag: PropertyTag, val: Any) -> list[str]:
    """Extract hrefs from an href-set property without iterating plain `str`/`bytes`."""
    if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
        return _dedup_non_empty(val)
    if isinstance(val, str) and tag in (
        _CALENDAR_HOME_SET_TAG,
        _CALENDAR_USER_ADDRESS_SET_TAG,
    ):
        return _dedup_non_empty([val])
    return []


def extract_property_hrefs(tag: PropertyTag, val: Any) -> list[str]:
    """Extract unique non-empty leaf `<DAV:href>` URIs from a resolved property value.

    Skips nested `<DAV:response>` subtrees so embedded multi-status payloads are not
    rewritten into invalid nested responses (RFC 4918 §14.24).
    """
    if is_infoset_value(val):
        return decode_infoset_hrefs(val)
    if tag == _ACL_TAG:
        raw_aces: list[str | None] = []
        for ace in val:
            raw_aces.append(ace.principal_href)
            raw_aces.append(ace.inherited_href)
        return _dedup_non_empty(raw_aces)
    if tag in _SINGLE_HREF_PROPS:
        return _dedup_non_empty([val]) if isinstance(val, str) else []
    if tag in _HREF_SET_PROPS:
        return _extract_href_set_values(tag, val)
    return []


@dataclass
class _ExpandState:
    """Per-request caches and expansion counter for `evaluate_expand_property`."""

    store: CalendarStore
    principal_store: PrincipalStore
    caller_known: bool
    caller: PrincipalInfo | None
    caller_groups: frozenset[str]
    owner_href: str | None
    max_resource_size: int | None
    origin: tuple[str, str, int] | None
    base_path: str = ""
    include_locks: bool = False
    include_group_members: bool = False
    include_group_membership: bool = False
    expansions: int = 0
    acl_cache: dict[str, tuple[AccessControlEntry, ...] | None] = field(
        default_factory=dict
    )
    priv_cache: dict[str, set[PropertyTag]] = field(default_factory=dict)
    target_cache: dict[str, ResourceTarget | None] = field(default_factory=dict)

    async def get_acl(
        self, canonical_href: str
    ) -> tuple[AccessControlEntry, ...] | None:
        """Return cached deserialized ACL entries for `canonical_href`."""
        if canonical_href not in self.acl_cache:
            self.acl_cache[canonical_href] = parse_acl(
                await self.store.get_acl(canonical_href)
            )
        return self.acl_cache[canonical_href]

    async def granted_privileges(self, canonical_href: str) -> set[PropertyTag]:
        """Return cached effective privileges for the caller on `canonical_href`."""
        if not self.caller_known:
            return set()
        cached = self.priv_cache.get(canonical_href)
        if cached is not None:
            return cached
        parsed_acl = await self.get_acl(canonical_href)
        aces = (
            parsed_acl if parsed_acl is not None else default_owner_acl(self.owner_href)
        )
        granted = set(
            evaluate_privileges(
                aces,
                current_principal_href=(
                    self.caller.principal_path if self.caller else None
                ),
                principal_groups=self.caller_groups,
                owner_href=self.owner_href,
                resource_href=canonical_href,
            )
        )
        self.priv_cache[canonical_href] = granted
        return granted

    async def load_target(self, canonical_href: str) -> ResourceTarget | None:
        """Load and cache target metadata for `canonical_href`, or None if unmapped."""
        if canonical_href in self.target_cache:
            return self.target_cache[canonical_href]
        acl = await self.get_acl(canonical_href)
        target = await load_resource_target(
            self.store,
            self.principal_store,
            canonical_href,
            canonical_href,
            caller=self.caller,
            principal_groups=self.caller_groups,
            owner_href=self.owner_href,
            max_resource_size=self.max_resource_size,
            acl=acl,
            include_locks=self.include_locks,
            include_group_members=self.include_group_members,
            include_group_membership=self.include_group_membership,
        )
        self.target_cache[canonical_href] = target
        return target

    def consume_expansion(self, count: int = 1) -> None:
        """Increment total rendered href expansions and raise on budget overflow."""
        self.expansions += count
        if self.expansions > MAX_EXPAND_PROPERTY_EXPANSIONS:
            raise ExpandLimitError(
                f"DAV:expand-property exceeded limit of {MAX_EXPAND_PROPERTY_EXPANSIONS} expansions"
            )


def _partition_specs_by_privilege(
    specs: Sequence[PropertyExpandSpec],
    granted: set[PropertyTag],
) -> tuple[list[PropertyExpandSpec], dict[PropertyTag, PropertyValue | None]]:
    """Split requested specs into permitted specs and 403-denied placeholder tags."""
    permitted: list[PropertyExpandSpec] = []
    forbidden: dict[PropertyTag, PropertyValue | None] = {}
    for spec in specs:
        if required_privilege_for_prop(spec.tag) in granted:
            permitted.append(spec)
        else:
            forbidden[spec.tag] = None
    return permitted, forbidden


def _build_expand_propstats(
    ok_props: dict[PropertyTag, PropertyValue],
    err_props: dict[PropertyTag, PropertyValue | None],
    forbidden_props: dict[PropertyTag, PropertyValue | None],
    specs: Sequence[PropertyExpandSpec],
) -> list[PropstatBlock]:
    """Assemble RFC 4918 propstat blocks, emitting an empty 200 propstat for empty requests."""
    blocks: list[PropstatBlock] = []
    if ok_props or (not specs and not err_props and not forbidden_props):
        blocks.append(PropstatBlock(status_code=200, properties=ok_props))
    if forbidden_props:
        blocks.append(PropstatBlock(status_code=403, properties=forbidden_props))
    if err_props:
        blocks.append(PropstatBlock(status_code=404, properties=err_props))
    return blocks


async def _expand_property_value(
    state: _ExpandState,
    source_canonical: str,
    spec: PropertyExpandSpec,
    raw_val: BasePropertyValue,
    ancestors: frozenset[tuple[str, PropertyTag]],
    multiplicity: int = 1,
) -> PropertyValue:
    """Recursively expand leaf `<DAV:href>` values inside `raw_val` per `spec.children`."""
    if not spec.children:
        return raw_val
    edge = (source_canonical, spec.tag)
    # Keying on (source_href, prop_tag) skips cyclic re-traversal while keeping
    # finite 1-hop self-references (e.g. principal-URL -> displayname) expanded.
    if edge in ancestors:
        return raw_val
    next_ancestors = ancestors | {edge}
    expanded_map: dict[str, WebDavResourceStatus] = {}
    is_dead_xml = is_infoset_value(raw_val)
    for raw_href, count in Counter(extract_property_hrefs(spec.tag, raw_val)).items():
        target_href = (
            resolve_local_href(raw_href, state.origin, base_path=state.base_path)
            if is_dead_xml
            else resolve_internal_href(raw_href, state.origin)
        )
        if target_href is None:
            continue
        next_mult = multiplicity * count
        state.consume_expansion(next_mult)
        display_href = target_href if raw_href.startswith("/") else raw_href
        expanded_map[raw_href] = await _evaluate_expanded_href(
            state, display_href, target_href, spec.children, next_ancestors, next_mult
        )
    if not expanded_map:
        return raw_val
    return ExpandedPropertyValue(raw_value=raw_val, expanded_hrefs=expanded_map)


async def _evaluate_expanded_href(
    state: _ExpandState,
    display_href: str,
    canonical_href: str,
    specs: Sequence[PropertyExpandSpec],
    ancestors: frozenset[tuple[str, PropertyTag]],
    multiplicity: int = 1,
) -> WebDavResourceStatus:
    """Check privileges before existence for an expanded target href and evaluate `specs`."""
    granted = await state.granted_privileges(canonical_href)
    permitted, forbidden = _partition_specs_by_privilege(specs, granted)
    if not permitted:
        return WebDavResourceStatus(href=display_href, status_code=403)
    target = await state.load_target(canonical_href)
    if target is None:
        return WebDavResourceStatus(href=display_href, status_code=404)
    return await _evaluate_expand_target(
        state,
        display_href,
        canonical_href,
        target,
        permitted,
        forbidden,
        ancestors,
        multiplicity,
    )


async def _evaluate_expand_target(
    state: _ExpandState,
    display_href: str,
    canonical_href: str,
    target: ResourceTarget,
    permitted_specs: Sequence[PropertyExpandSpec],
    forbidden_props: dict[PropertyTag, PropertyValue | None],
    ancestors: frozenset[tuple[str, PropertyTag]],
    multiplicity: int = 1,
) -> WebDavResourceStatus:
    """Resolve permitted property specs on `target` and package 200/403/404 propstats."""
    ok_props: dict[PropertyTag, PropertyValue] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    for spec in permitted_specs:
        raw_val = resolve_single_prop(target, spec.tag)
        if raw_val is None:
            err_props[spec.tag] = None
            continue
        ok_props[spec.tag] = await _expand_property_value(
            state, canonical_href, spec, raw_val, ancestors, multiplicity
        )
    blocks = _build_expand_propstats(
        ok_props, err_props, forbidden_props, permitted_specs
    )
    return WebDavResourceStatus(href=display_href, propstats=blocks)


async def _evaluate_expand_member(
    state: _ExpandState,
    res: CalendarResource,
    specs: Sequence[PropertyExpandSpec],
    required_privs: tuple[PropertyTag, ...],
) -> WebDavResourceStatus | None:
    """Evaluate `specs` on a collection member if the caller holds all `required_privs`."""
    granted = await state.granted_privileges(res.href)
    if not all(priv in granted for priv in required_privs):
        return None
    child_locks = (
        tuple(await state.store.get_locks_in_scope(res.path))
        if state.include_locks
        else ()
    )
    child_ctx = ResourceTarget(
        href=res.href,
        kind=ResourceKind.RESOURCE,
        principal=state.caller,
        etag=res.etag,
        content_type=res.content_type,
        content_length=res.content_length,
        created_at=res.created_at,
        last_modified=res.last_modified,
        custom_properties=await state.store.get_properties(res.path),
        acl=await state.get_acl(res.href),
        owner_href=state.owner_href,
        active_locks=child_locks,
        principal_groups=state.caller_groups,
    )
    return await _evaluate_expand_target(
        state, res.href, res.href, child_ctx, specs, {}, frozenset()
    )


def _specs_contain_tag(
    specs: Sequence[PropertyExpandSpec], target_tag: PropertyTag
) -> bool:
    """Return True if `target_tag` appears anywhere in the expand-property tree."""
    return any(
        spec.tag == target_tag or _specs_contain_tag(spec.children, target_tag)
        for spec in specs
    )


async def _expand_collection_children(
    state: _ExpandState,
    parent_coll: CollectionPath,
    specs: Sequence[PropertyExpandSpec],
    required_privs: tuple[PropertyTag, ...],
    collections: Sequence[CollectionPath] | None,
) -> list[WebDavResourceStatus]:
    """Expand `specs` on authorized direct child collections of `parent_coll`."""
    child_colls = await select_child_collections(
        state.store, parent_coll, collections, None
    )
    entries: list[WebDavResourceStatus] = []
    for coll in child_colls:
        child_href = f"{coll.canonical}/"
        granted = await state.granted_privileges(child_href)
        if all(p in granted for p in required_privs) and (
            (child_target := await state.load_target(child_href)) is not None
        ):
            entries.append(
                await _evaluate_expand_target(
                    state, child_href, child_href, child_target, specs, {}, frozenset()
                )
            )
    return entries


async def _expand_depth_children(
    state: _ExpandState,
    target: ResourceTarget,
    canonical_href: str,
    specs: Sequence[PropertyExpandSpec],
    *,
    resources: Sequence[CalendarResource] | None,
    collections: Sequence[CollectionPath] | None,
) -> list[WebDavResourceStatus]:
    """Expand `specs` on authorized direct members or child collections at Depth: 1."""
    target_coll = CollectionPath(path=canonical_href.rstrip("/") or "/")
    required_privs = required_privileges_for_props([s.tag for s in specs])
    if target.kind == ResourceKind.CALENDAR:
        if resources is None:
            resources = await state.store.get_resources(target_coll)
        return [
            e
            for res in resources
            if (e := await _evaluate_expand_member(state, res, specs, required_privs))
            is not None
        ]
    if (
        target.kind == ResourceKind.COLLECTION
        and target_coll.canonical != "/principals"
    ):
        return await _expand_collection_children(
            state, target_coll, specs, required_privs, collections
        )
    return []


async def evaluate_expand_property(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: ExpandPropertyQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
    resources: Sequence[CalendarResource] | None = None,
    collections: Sequence[CollectionPath] | None = None,
) -> WebDavMultiStatus:
    """Evaluate an RFC 3253 §3.8 `DAV:expand-property` REPORT with per-target ACL checks."""
    canonical_href = normalize_decoded_local_path(query.href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")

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
                include_locks=_specs_contain_tag(query.properties, _LOCKDISCOVERY_TAG),
                include_group_members=_specs_contain_tag(
                    query.properties, _GROUP_MEMBER_SET_TAG
                ),
                include_group_membership=_specs_contain_tag(
                    query.properties, _GROUP_MEMBERSHIP_TAG
                ),
            )
            top_granted = await state.granted_privileges(canonical_href)
            if not query.properties and _READ_PRIV not in top_granted:
                return WebDavMultiStatus(
                    responses=[WebDavResourceStatus(href=query.href, status_code=403)]
                )
            permitted, forbidden = _partition_specs_by_privilege(
                query.properties, top_granted
            )
            if query.properties and not permitted:
                return WebDavMultiStatus(
                    responses=[
                        WebDavResourceStatus(
                            href=query.href,
                            propstats=[
                                PropstatBlock(status_code=403, properties=forbidden)
                            ],
                        )
                    ]
                )

            target = await state.load_target(canonical_href)
            if target is None:
                raise FileNotFoundError(f"Resource not found: {query.href}")

            responses = [
                await _evaluate_expand_target(
                    state,
                    query.href,
                    canonical_href,
                    target,
                    permitted,
                    forbidden,
                    frozenset(),
                )
            ]

            if query.depth > 0:
                responses.extend(
                    await _expand_depth_children(
                        state,
                        target,
                        canonical_href,
                        query.properties,
                        resources=resources,
                        collections=collections,
                    )
                )

    return WebDavMultiStatus(responses=responses)
