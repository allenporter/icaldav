"""WebDAV `DAV:expand-property` REPORT evaluation (RFC 3253 §3.8) and shared report state."""

from __future__ import annotations

from collections import Counter
from collections.abc import AsyncGenerator, Callable, Sequence
from contextlib import asynccontextmanager, nullcontext
from dataclasses import dataclass, field
from typing import Any

from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    default_owner_acl,
    deserialize_acl,
    evaluate_privileges,
    flatten_non_abstract_privileges,
)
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
from icaldav.webdav.engine.paths import (
    normalize_decoded_local_path,
    resolve_internal_href,
    resolve_local_href,
)
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
from icaldav.webdav.engine.prop_eval import (
    build_propstat_blocks,
    required_privilege_for_prop,
    required_privileges_for_props,
    resolve_single_prop,
)
from icaldav.webdav.engine.property_specs import (
    WebDavResourceKind,
    WebDavResourceTarget,
)
from icaldav.webdav.engine.propfind import load_target_by_href
from icaldav.webdav.engine.propfind_targets import (
    PropfindDeps,
    build_resource_target,
)
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    DavProp,
)
from icaldav.webdav.protocol.infoset import (
    decode_infoset_hrefs,
    is_infoset_value,
)
from icaldav.webdav.store.principals import WebDavPrincipal
from icaldav.webdav.store.protocols import TransactionalStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
)

MAX_EXPAND_PROPERTY_EXPANSIONS = 1024
"""Maximum total href expansion occurrences evaluated in a single DAV:expand-property REPORT."""

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_ACL_TAG = PropertyTag(DAV, DavProp.ACL)
_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)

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
    }
)


@dataclass(frozen=True)
class PrincipalReportConfig:
    """Protocol extension hooks for RFC 3253 `expand-property` and RFC 3744 principal REPORTs."""

    extra_href_set_props: frozenset[PropertyTag] = frozenset()
    extra_caller_dependent_principal_props: frozenset[PropertyTag] = frozenset()
    searchable_property_descriptions: tuple[tuple[PropertyTag, str], ...] = (
        (_DISPLAYNAME_TAG, "Display name"),
    )
    searchable_props: frozenset[PropertyTag] = frozenset({_DISPLAYNAME_TAG})
    searchable_value_resolver: (
        Callable[[WebDavPrincipal, PropertyTag], str | None] | None
    ) = None


DEFAULT_PRINCIPAL_REPORT_CONFIG = PrincipalReportConfig()


class ExpandLimitError(ValueError):
    """Raised when a REPORT exceeds the expansion occurrence budget."""


def _dedup_non_empty(hrefs: Sequence[str | None]) -> list[str]:
    """Return unique stripped non-empty href strings preserving order."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in hrefs:
        if raw and (cleaned := raw.strip()) and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def extract_property_hrefs(
    tag: PropertyTag,
    val: Any,
    *,
    extra_href_set_props: frozenset[PropertyTag] = frozenset(),
) -> list[str]:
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
    if tag in _HREF_SET_PROPS or tag in extra_href_set_props:
        if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
            return _dedup_non_empty(val)
        if isinstance(val, str) and tag in extra_href_set_props:
            return _dedup_non_empty([val])
    return []


@dataclass
class ExpandState:
    """Per-request caches and expansion counter shared by `expand-property` and principal REPORTs."""

    deps: PropfindDeps
    caller_known: bool
    caller: WebDavPrincipal | None
    caller_groups: frozenset[str]
    origin: tuple[str, str, int] | None = None
    base_path: str = ""
    config: PrincipalReportConfig = DEFAULT_PRINCIPAL_REPORT_CONFIG
    expansions: int = 0
    acl_cache: dict[str, tuple[AccessControlEntry, ...] | None] = field(
        default_factory=dict
    )
    priv_cache: dict[str, set[PropertyTag]] = field(default_factory=dict)
    target_cache: dict[str, WebDavResourceTarget | None] = field(default_factory=dict)

    async def get_acl(
        self, canonical_href: str
    ) -> tuple[AccessControlEntry, ...] | None:
        """Return cached deserialized ACL entries for `canonical_href`."""
        if self.deps.acl_store is None:
            return None
        if canonical_href not in self.acl_cache:
            raw = await self.deps.acl_store.get_acl(canonical_href)
            self.acl_cache[canonical_href] = (
                tuple(deserialize_acl(raw)) if raw is not None else None
            )
        return self.acl_cache[canonical_href]

    async def granted_privileges(self, canonical_href: str) -> set[PropertyTag]:
        """Return cached effective privileges for the caller on `canonical_href`."""
        if self.deps.acl_store is None:
            return set(flatten_non_abstract_privileges(self.deps.supported_privileges))
        if not self.caller_known:
            return set()
        cached = self.priv_cache.get(canonical_href)
        if cached is not None:
            return cached
        parsed_acl = await self.get_acl(canonical_href)
        aces = (
            parsed_acl
            if parsed_acl is not None
            else default_owner_acl(self.deps.owner_href)
        )
        granted = set(
            evaluate_privileges(
                aces,
                current_principal_href=(
                    self.caller.principal_path if self.caller else None
                ),
                principal_groups=self.caller_groups,
                owner_href=self.deps.owner_href,
                resource_href=canonical_href,
                supported_privileges=self.deps.supported_privileges,
            )
        )
        self.priv_cache[canonical_href] = granted
        return granted

    async def load_target(self, canonical_href: str) -> WebDavResourceTarget | None:
        """Load and cache target metadata for `canonical_href`, or None if unmapped."""
        if canonical_href in self.target_cache:
            return self.target_cache[canonical_href]
        target = await load_target_by_href(
            self.deps,
            canonical_href,
            caller=self.caller,
            caller_groups=self.caller_groups,
        )
        self.target_cache[canonical_href] = target
        return target

    async def build_resource_target(
        self, meta: ResourceMeta, *, parent_collection_kind: str | None = None
    ) -> WebDavResourceTarget:
        """Build a `WebDavResourceTarget` for an already-listed `ResourceMeta` child."""
        return await build_resource_target(
            self.deps,
            meta,
            caller=self.caller,
            caller_groups=self.caller_groups,
            parent_collection_kind=parent_collection_kind,
        )

    def resolve_href(self, raw_href: str, *, is_dead_xml: bool) -> str | None:
        """Resolve a live or dead-XML `<DAV:href>` into a canonical local path, or `None`."""
        return (
            resolve_local_href(raw_href, self.origin, base_path=self.base_path)
            if is_dead_xml
            else resolve_internal_href(raw_href, self.origin)
        )

    def consume_expansion(self, count: int = 1) -> None:
        """Increment total rendered href expansions and raise on budget overflow."""
        self.expansions += count
        if self.expansions > MAX_EXPAND_PROPERTY_EXPANSIONS:
            raise ExpandLimitError(
                f"DAV:expand-property exceeded limit of {MAX_EXPAND_PROPERTY_EXPANSIONS} expansions"
            )


@asynccontextmanager
async def open_report_session(
    deps: PropfindDeps,
    href: str,
    user_id: str | None,
    *,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
    config: PrincipalReportConfig = DEFAULT_PRINCIPAL_REPORT_CONFIG,
) -> AsyncGenerator[tuple[ExpandState, str], None]:
    """Open consistent read transactions (`store -> principal_store`) and resolve caller state."""
    canonical_href = normalize_decoded_local_path(href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {href}")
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
            ) = await resolve_caller_principal_and_groups(deps.principal_store, user_id)
            yield (
                ExpandState(
                    deps=deps,
                    caller_known=caller_known,
                    caller=caller,
                    caller_groups=caller_groups,
                    origin=origin,
                    base_path=base_path,
                    config=config,
                ),
                canonical_href,
            )


def _partition_specs_by_privilege(
    state: ExpandState,
    specs: Sequence[PropertyExpandSpec],
    granted: set[PropertyTag],
) -> tuple[list[PropertyExpandSpec], dict[PropertyTag, PropertyValue | None]]:
    """Split requested specs into permitted specs and 403-denied placeholder tags."""
    permitted: list[PropertyExpandSpec] = []
    forbidden: dict[PropertyTag, PropertyValue | None] = {}
    for spec in specs:
        if required_privilege_for_prop(spec.tag, state.deps.specs) in granted:
            permitted.append(spec)
        else:
            forbidden[spec.tag] = None
    return permitted, forbidden


async def _expand_property_value(
    state: ExpandState,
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
    if edge in ancestors:
        return raw_val
    next_ancestors = ancestors | {edge}
    expanded_map: dict[str, WebDavResourceStatus] = {}
    is_dead_xml = is_infoset_value(raw_val)
    hrefs = extract_property_hrefs(
        spec.tag, raw_val, extra_href_set_props=state.config.extra_href_set_props
    )
    for raw_href, count in Counter(hrefs).items():
        target_href = state.resolve_href(raw_href, is_dead_xml=is_dead_xml)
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
    state: ExpandState,
    display_href: str,
    canonical_href: str,
    specs: Sequence[PropertyExpandSpec],
    ancestors: frozenset[tuple[str, PropertyTag]],
    multiplicity: int = 1,
) -> WebDavResourceStatus:
    """Check privileges before existence for an expanded target href and evaluate `specs`."""
    granted = await state.granted_privileges(canonical_href)
    permitted, forbidden = _partition_specs_by_privilege(state, specs, granted)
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
    state: ExpandState,
    display_href: str,
    canonical_href: str,
    target: WebDavResourceTarget,
    permitted_specs: Sequence[PropertyExpandSpec],
    forbidden_props: dict[PropertyTag, PropertyValue | None],
    ancestors: frozenset[tuple[str, PropertyTag]],
    multiplicity: int = 1,
) -> WebDavResourceStatus:
    """Resolve permitted property specs on `target` and package 200/403/404 propstats."""
    ok_props: dict[PropertyTag, PropertyValue] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    for spec in permitted_specs:
        raw_val = resolve_single_prop(target, spec.tag, state.deps.specs)
        if raw_val is None:
            err_props[spec.tag] = None
            continue
        ok_props[spec.tag] = await _expand_property_value(
            state, canonical_href, spec, raw_val, ancestors, multiplicity
        )
    blocks = build_propstat_blocks(
        ok_props, forbidden_props, err_props, empty_200=not permitted_specs
    )
    return WebDavResourceStatus(href=display_href, propstats=blocks)


async def _expand_single_child(
    state: ExpandState,
    child: CollectionMeta | ResourceMeta,
    specs: Sequence[PropertyExpandSpec],
    required_privs: tuple[PropertyTag, ...],
    *,
    parent_collection_kind: str | None,
    allowed_child_hrefs: frozenset[str] | None,
) -> WebDavResourceStatus | None:
    is_resource = isinstance(child, ResourceMeta)
    child_href = child.path.canonical if is_resource else f"{child.path.canonical}/"
    if allowed_child_hrefs is not None and child_href not in allowed_child_hrefs:
        return None
    granted = await state.granted_privileges(child_href)
    if not all(priv in granted for priv in required_privs):
        return None
    child_target = (
        await state.build_resource_target(
            child, parent_collection_kind=parent_collection_kind
        )
        if isinstance(child, ResourceMeta)
        else await state.load_target(child_href)
    )
    if child_target is None:
        return None
    return await _evaluate_expand_target(
        state, child_href, child_href, child_target, specs, {}, frozenset()
    )


async def _expand_depth_children(
    state: ExpandState,
    target: WebDavResourceTarget,
    canonical_href: str,
    specs: Sequence[PropertyExpandSpec],
    *,
    allowed_child_hrefs: frozenset[str] | None,
) -> list[WebDavResourceStatus]:
    """Expand `specs` on authorized direct members or child collections at Depth: 1."""
    if target.kind != WebDavResourceKind.COLLECTION:
        return []
    target_coll = CollectionPath(path=canonical_href.rstrip("/") or "/")
    if target_coll.canonical == "/principals" or target_coll.canonical.startswith(
        "/principals/"
    ):
        return []
    required_privs = required_privileges_for_props(
        [s.tag for s in specs], state.deps.specs
    )
    entries: list[WebDavResourceStatus] = []
    for child in await state.deps.store.list_children(target_coll):
        entry = await _expand_single_child(
            state,
            child,
            specs,
            required_privs,
            parent_collection_kind=target.collection_kind,
            allowed_child_hrefs=allowed_child_hrefs,
        )
        if entry is not None:
            entries.append(entry)
    return entries


async def evaluate_expand_property(
    deps: PropfindDeps,
    query: ExpandPropertyQuery,
    *,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
    config: PrincipalReportConfig = DEFAULT_PRINCIPAL_REPORT_CONFIG,
    allowed_child_hrefs: frozenset[str] | None = None,
) -> WebDavMultiStatus:
    """Evaluate an RFC 3253 §3.8 `DAV:expand-property` REPORT on `deps`."""
    async with open_report_session(
        deps,
        query.href,
        query.user_id,
        origin=origin,
        base_path=base_path,
        config=config,
    ) as (state, canonical_href):
        top_granted = await state.granted_privileges(canonical_href)
        if not query.properties and _READ_PRIV not in top_granted:
            return WebDavMultiStatus(
                responses=[WebDavResourceStatus(href=query.href, status_code=403)]
            )
        permitted, forbidden = _partition_specs_by_privilege(
            state, query.properties, top_granted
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
                    allowed_child_hrefs=allowed_child_hrefs,
                )
            )
    return WebDavMultiStatus(responses=responses)
