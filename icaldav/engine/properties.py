"""WebDAV / CalDAV property resolution, PROPFIND, DAV:expand-property, and principal-property-search evaluation.

RFC References:
    - RFC 4918: WebDAV Core (PROPFIND)
    - RFC 3253 Section 3.8: DAV:expand-property REPORT
    - RFC 4791: CalDAV Core
    - RFC 3744: WebDAV Access Control Protocol
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field
from urllib.parse import SplitResult, unquote, urlsplit

from icaldav.engine.acl import (
    DEFAULT_SUPPORTED_PRIVILEGES,
    AccessControlEntry,
    default_owner_acl,
    deserialize_acl,
    evaluate_privileges,
)
from icaldav.engine.lock import SUPPORTED_LOCKS
from icaldav.engine.models import (
    BasePropertyValue,
    ExpandedPropertyValue,
    ExpandPropertyQuery,
    PrincipalSearchQuery,
    PropertyExpandSpec,
    PropertyValue,
    PropfindQuery,
    PropstatBlock,
    ResourceKind,
    ResourceTarget,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.store.principal import PrincipalInfo, PrincipalStore
from icaldav.store.types import (
    CalendarResource,
    CollectionKind,
    CollectionPath,
    LocalStore,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.namespaces import (
    CALDAV,
    CALSERVER,
    DAV,
    DEFAULT_SUPPORTED_COMPONENTS,
    CalDavProp,
    CalDavReport,
    CalServerProp,
    DavPrivilege,
    DavProp,
    DavReport,
)
from icaldav.xml.propfind import extract_property_hrefs

type _PropertyResolver = Callable[[ResourceTarget], BasePropertyValue | None]

MAX_EXPAND_PROPERTY_EXPANSIONS = 1024
"""Maximum total href expansion occurrences evaluated in a single DAV:expand-property REPORT."""

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
_ACL_TAG = PropertyTag(DAV, DavProp.ACL)
_CUPS_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_READ_ACL_PRIV = PropertyTag(DAV, DavPrivilege.READ_ACL)
_READ_CUPS_PRIV = PropertyTag(DAV, DavPrivilege.READ_CURRENT_USER_PRIVILEGE_SET)


class ExpandLimitError(ValueError):
    """Raised when a DAV:expand-property REPORT exceeds the expansion occurrence budget."""


_RESOURCETYPE_BY_KIND: dict[ResourceKind, tuple[str, ...]] = {
    ResourceKind.PRINCIPAL: ("collection", "principal"),
    ResourceKind.COLLECTION: ("collection",),
    ResourceKind.ROOT: ("collection",),
    ResourceKind.CALENDAR: ("collection", "calendar"),
}

# DAV:sync-collection is advertised only on calendars because root/principal targets
# do not define DAV:sync-token (RFC 6578 §4).
_BASE_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
    PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
)

_CALENDAR_REPORTS: tuple[PropertyTag, ...] = (
    *_BASE_REPORTS,
    PropertyTag(DAV, DavReport.SYNC_COLLECTION),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
    PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
)


def _principal_subject(ctx: ResourceTarget) -> PrincipalInfo | None:
    """Return target principal metadata for principal resources, or caller principal otherwise."""
    if ctx.kind == ResourceKind.PRINCIPAL:
        return ctx.target_principal
    return ctx.principal


def _resolve_owner(ctx: ResourceTarget) -> str:
    return ctx.owner_href or ""


def _resolve_acl(ctx: ResourceTarget) -> list[AccessControlEntry]:
    if ctx.acl_json is not None:
        return deserialize_acl(ctx.acl_json)
    return default_owner_acl(_resolve_owner(ctx) or None)


def _resolve_current_user_privilege_set(ctx: ResourceTarget) -> list[PropertyTag]:
    return evaluate_privileges(
        _resolve_acl(ctx),
        current_principal_href=ctx.principal_path,
        owner_href=_resolve_owner(ctx) or None,
        resource_href=ctx.href,
    )


def _resolve_supported_report_set(ctx: ResourceTarget) -> list[PropertyTag] | None:
    if ctx.kind == ResourceKind.CALENDAR:
        return list(_CALENDAR_REPORTS)
    if ctx.kind in (ResourceKind.ROOT, ResourceKind.PRINCIPAL, ResourceKind.COLLECTION):
        return list(_BASE_REPORTS)
    if ctx.kind == ResourceKind.RESOURCE:
        return [PropertyTag(DAV, DavReport.EXPAND_PROPERTY)]
    return None


def _resolve_displayname(ctx: ResourceTarget) -> str | None:
    if ctx.kind == ResourceKind.ROOT:
        return "root"
    if ctx.kind == ResourceKind.PRINCIPAL:
        return ctx.target_principal.display_name if ctx.target_principal else None
    if ctx.kind in (ResourceKind.CALENDAR, ResourceKind.COLLECTION) and ctx.displayname:
        return ctx.displayname
    return None


def _resolve_principal_url(ctx: ResourceTarget) -> str | None:
    subject = _principal_subject(ctx)
    return subject.principal_path if subject else None


def _resolve_calendar_home_set(ctx: ResourceTarget) -> str | None:
    subject = _principal_subject(ctx)
    return subject.calendar_home_path if subject else None


def _resolve_calendar_user_address_set(ctx: ResourceTarget) -> str | None:
    subject = _principal_subject(ctx)
    return subject.email if subject else None


RESOLVER_REGISTRY: dict[PropertyTag, _PropertyResolver] = {
    PropertyTag(DAV, DavProp.RESOURCETYPE): lambda ctx: list(
        _RESOURCETYPE_BY_KIND.get(ctx.kind, ())
    ),
    PropertyTag(DAV, DavProp.GETETAG): lambda ctx: ctx.etag,
    PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL): lambda ctx: (
        ctx.current_user_principal
    ),
    PropertyTag(DAV, DavProp.PRINCIPAL_URL): _resolve_principal_url,
    PropertyTag(DAV, DavProp.OWNER): _resolve_owner,
    PropertyTag(DAV, DavProp.GROUP): lambda _ctx: "",
    PropertyTag(DAV, DavProp.SUPPORTED_PRIVILEGE_SET): lambda _ctx: list(
        DEFAULT_SUPPORTED_PRIVILEGES
    ),
    PropertyTag(
        DAV, DavProp.CURRENT_USER_PRIVILEGE_SET
    ): _resolve_current_user_privilege_set,
    PropertyTag(DAV, DavProp.ACL): _resolve_acl,
    PropertyTag(DAV, DavProp.ACL_RESTRICTIONS): lambda _ctx: [],
    PropertyTag(DAV, DavProp.INHERITED_ACL_SET): lambda _ctx: [],
    PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET): lambda _ctx: ["/principals/"],
    PropertyTag(DAV, DavProp.SUPPORTED_REPORT_SET): _resolve_supported_report_set,
    PropertyTag(DAV, DavProp.SYNC_TOKEN): lambda ctx: ctx.sync_token,
    PropertyTag(DAV, DavProp.SUPPORTEDLOCK): lambda _ctx: list(SUPPORTED_LOCKS),
    PropertyTag(DAV, DavProp.LOCKDISCOVERY): lambda ctx: list(ctx.active_locks),
    PropertyTag(DAV, DavProp.DISPLAYNAME): _resolve_displayname,
    PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET): _resolve_calendar_home_set,
    PropertyTag(
        CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET
    ): _resolve_calendar_user_address_set,
    PropertyTag(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET): (
        lambda ctx: (
            list(DEFAULT_SUPPORTED_COMPONENTS)
            if ctx.kind == ResourceKind.CALENDAR
            else None
        )
    ),
    PropertyTag(CALDAV, CalDavProp.MAX_RESOURCE_SIZE): (
        lambda ctx: (
            str(ctx.max_resource_size)
            if ctx.kind == ResourceKind.CALENDAR and ctx.max_resource_size is not None
            else None
        )
    ),
    PropertyTag(CALSERVER, CalServerProp.GETCTAG): (
        lambda ctx: (
            f'"ctag-{ctx.sync_token or "default"}"'
            if ctx.kind == ResourceKind.CALENDAR
            else None
        )
    ),
}


_ALLPROP_EXCLUDED_PROPS = frozenset(
    {
        PropertyTag(DAV, DavProp.OWNER),
        PropertyTag(DAV, DavProp.GROUP),
        PropertyTag(DAV, DavProp.SUPPORTED_PRIVILEGE_SET),
        PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET),
        PropertyTag(DAV, DavProp.ACL),
        PropertyTag(DAV, DavProp.ACL_RESTRICTIONS),
        PropertyTag(DAV, DavProp.INHERITED_ACL_SET),
        PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET),
        PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION),
        PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE),
        PropertyTag(CALDAV, CalDavProp.MAX_RESOURCE_SIZE),
    }
)


def _resolve_all_props(ctx: ResourceTarget) -> dict[PropertyTag, PropertyValue]:
    ok_props: dict[PropertyTag, PropertyValue] = {}
    for tag, resolver in RESOLVER_REGISTRY.items():
        if tag in _ALLPROP_EXCLUDED_PROPS:
            continue
        val = resolver(ctx)
        if val is not None:
            ok_props[tag] = val
    if ctx.custom_properties:
        for tag, custom_val in ctx.custom_properties.items():
            if tag not in ok_props and tag not in _ALLPROP_EXCLUDED_PROPS:
                ok_props[tag] = custom_val
    return ok_props


def _required_privilege_for_prop(tag: PropertyTag) -> PropertyTag:
    """Return the RFC 3744 Appendix B privilege required to read `tag`."""
    if tag == _ACL_TAG:
        return _READ_ACL_PRIV
    if tag == _CUPS_TAG:
        return _READ_CUPS_PRIV
    return _READ_PRIV


def required_privileges_for_props(
    requested_props: Sequence[PropertyTag] | None,
) -> tuple[PropertyTag, ...]:
    """Return RFC 3744 Appendix B privileges required to read `requested_props`."""
    if not requested_props:
        return (_READ_PRIV,)
    required: list[PropertyTag] = []
    for tag in requested_props:
        priv = _required_privilege_for_prop(tag)
        if priv not in required:
            required.append(priv)
    return tuple(required)


def _resolve_single_prop(
    ctx: ResourceTarget, tag: PropertyTag
) -> BasePropertyValue | None:
    """Resolve one property tag against live resolvers or stored dead properties."""
    resolver = RESOLVER_REGISTRY.get(tag)
    if resolver is not None:
        val = resolver(ctx)
        if val is not None:
            return val
    if ctx.custom_properties and tag in ctx.custom_properties:
        return ctx.custom_properties[tag]
    return None


def _resolve_explicit_props(
    ctx: ResourceTarget,
    requested_props: list[PropertyTag],
) -> tuple[dict[PropertyTag, PropertyValue], dict[PropertyTag, PropertyValue]]:
    ok_props: dict[PropertyTag, PropertyValue] = {}
    err_props: dict[PropertyTag, PropertyValue] = {}
    for tag in requested_props:
        val = _resolve_single_prop(ctx, tag)
        if val is not None:
            ok_props[tag] = val
        else:
            err_props[tag] = ""
    return ok_props, err_props


def _evaluate_target(
    ctx: ResourceTarget,
    requested_props: list[PropertyTag] | None,
) -> WebDavResourceStatus:
    """Evaluate properties of a target resource context, returning a structured status block."""
    if requested_props is None:
        ok_props = _resolve_all_props(ctx)
        err_props: dict[PropertyTag, PropertyValue] = {}
    else:
        ok_props, err_props = _resolve_explicit_props(ctx, requested_props)

    blocks = []
    if ok_props:
        blocks.append(PropstatBlock(status_code=200, properties=ok_props))
    if err_props:
        blocks.append(PropstatBlock(status_code=404, properties=err_props))

    return WebDavResourceStatus(href=ctx.href, propstats=blocks)


async def _resolve_caller_principal(
    principal_store: PrincipalStore, user_id: str | None
) -> tuple[bool, PrincipalInfo | None]:
    """Return `(is_known, principal)` without downgrading unregistered users to anonymous."""
    if not user_id or not user_id.strip():
        return True, None
    try:
        return True, await principal_store.get_principal(user_id)
    except KeyError:
        return False, None


async def _safe_get_principal(
    principal_store: PrincipalStore, user_id: str | None
) -> PrincipalInfo | None:
    """Look up `user_id` in `principal_store`, returning None if unauthenticated or unregistered."""
    _, principal = await _resolve_caller_principal(principal_store, user_id)
    return principal


async def _load_resource_target(
    store: LocalStore,
    principal_store: PrincipalStore,
    display_href: str,
    canonical_href: str,
    *,
    caller: PrincipalInfo | None,
    owner_href: str | None,
    max_resource_size: int | None,
    acl_json: str | None,
    require_existing_collection: bool,
    include_locks: bool,
) -> ResourceTarget | None:
    """Classify and load a target resource, returning None when unmapped."""
    active_locks = (
        tuple(await store.get_locks_in_scope(canonical_href)) if include_locks else ()
    )
    if canonical_href == "/":
        return ResourceTarget(
            href=display_href,
            kind=ResourceKind.ROOT,
            principal=caller,
            acl_json=acl_json,
            owner_href=owner_href,
            active_locks=active_locks,
        )
    if canonical_href == "/principals/":
        return ResourceTarget(
            href=display_href,
            kind=ResourceKind.COLLECTION,
            principal=caller,
            acl_json=acl_json,
            owner_href=owner_href,
            active_locks=active_locks,
        )
    if canonical_href.startswith("/principals/"):
        target_p = await principal_store.get_principal_by_path(canonical_href)
        if target_p is None:
            return None
        return ResourceTarget(
            href=display_href,
            kind=ResourceKind.PRINCIPAL,
            principal=caller,
            target_principal=target_p,
            acl_json=acl_json,
            owner_href=owner_href,
            active_locks=active_locks,
        )
    segments = [s for s in canonical_href.strip("/").split("/") if s]
    if len(segments) == 1:
        coll_path = CollectionPath.parse(canonical_href)
        coll_kind = await store.get_collection_kind(coll_path)
        if require_existing_collection and coll_kind is None:
            return None
        is_ordinary = coll_kind == CollectionKind.COLLECTION
        custom_props = await store.get_properties(coll_path)
        return ResourceTarget(
            href=display_href,
            kind=ResourceKind.COLLECTION if is_ordinary else ResourceKind.CALENDAR,
            principal=caller,
            sync_token=None if is_ordinary else await store.get_sync_token(coll_path),
            displayname=custom_props.get(PropertyTag(DAV, DavProp.DISPLAYNAME))
            or coll_path.path.strip("/"),
            custom_properties=custom_props,
            max_resource_size=None if is_ordinary else max_resource_size,
            acl_json=acl_json,
            owner_href=owner_href,
            active_locks=active_locks,
        )
    res_path = ResourcePath.parse(canonical_href)
    res = await store.get_resource(res_path)
    if res is None:
        return None
    return ResourceTarget(
        href=display_href,
        kind=ResourceKind.RESOURCE,
        principal=caller,
        etag=res.etag,
        custom_properties=await store.get_properties(res_path),
        acl_json=acl_json,
        owner_href=owner_href,
        active_locks=active_locks,
    )


_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)


async def _build_target_context(
    store: LocalStore,
    principal_store: PrincipalStore,
    href: str,
    principal: PrincipalInfo | None,
    owner_href: str | None,
    max_resource_size: int | None,
    *,
    include_locks: bool,
) -> ResourceTarget:
    """Classify `href` and load its store metadata into a ResourceTarget."""
    canonical_href = _canonicalize_local_path(href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {href}")
    acl_json = await store.get_acl(canonical_href)
    target = await _load_resource_target(
        store,
        principal_store,
        href,
        canonical_href,
        caller=principal,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
        acl_json=acl_json,
        require_existing_collection=False,
        include_locks=include_locks,
    )
    if target is None:
        raise FileNotFoundError(f"Resource not found: {href}")
    return target


async def evaluate_propfind(
    store: LocalStore,
    principal_store: PrincipalStore,
    query: PropfindQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    allowed_child_hrefs: Collection[str] | None = None,
    resources: Sequence[CalendarResource] | None = None,
) -> WebDavMultiStatus:
    """Perform a logical WebDAV PROPFIND query against the storage layer."""
    principal = await _safe_get_principal(principal_store, query.user_id)

    include_locks = (
        query.requested_props is None or _LOCKDISCOVERY_TAG in query.requested_props
    )
    ctx = await _build_target_context(
        store,
        principal_store,
        query.href,
        principal,
        owner_href,
        max_resource_size,
        include_locks=include_locks,
    )
    responses: list[WebDavResourceStatus] = [
        _evaluate_target(ctx, query.requested_props)
    ]

    if query.depth > 0 and ctx.kind == ResourceKind.CALENDAR:
        child_list = (
            await store.get_resources(CollectionPath.parse(query.href))
            if resources is None
            else resources
        )
        for res in child_list:
            if allowed_child_hrefs is not None and res.href not in allowed_child_hrefs:
                continue
            child_props = await store.get_properties(res.path)
            child_acl = await store.get_acl(res.path)
            child_locks = (
                tuple(await store.get_locks_in_scope(res.path)) if include_locks else ()
            )
            child_ctx = ResourceTarget(
                href=res.href,
                kind=ResourceKind.RESOURCE,
                principal=principal,
                etag=res.etag,
                custom_properties=child_props,
                acl_json=child_acl,
                owner_href=owner_href,
                active_locks=child_locks,
            )
            responses.append(_evaluate_target(child_ctx, query.requested_props))

    return WebDavMultiStatus(responses=responses)


async def evaluate_principal_search(
    principal_store: PrincipalStore,
    query: PrincipalSearchQuery,
    *,
    owner_href: str | None = None,
) -> WebDavMultiStatus:
    """Search principals directory matching criteria, mapping to WebDavMultiStatus."""
    caller = await _safe_get_principal(principal_store, query.user_id)
    principals: list[PrincipalInfo] = []
    match_terms = [c.match for c in query.criteria if c.match]

    if match_terms:
        for term in match_terms:
            for found_p in await principal_store.search_principals(term):
                if found_p not in principals:
                    principals.append(found_p)
    elif caller is not None:
        principals.append(caller)

    responses = [
        _evaluate_target(
            ResourceTarget(
                href=p.principal_path,
                kind=ResourceKind.PRINCIPAL,
                principal=caller,
                target_principal=p,
                owner_href=owner_href,
            ),
            query.props,
        )
        for p in principals
    ]
    return WebDavMultiStatus(responses=responses)


def normalized_origin(
    scheme: str, host: str | None, port: int | None
) -> tuple[str, str, int] | None:
    """Return normalized `(scheme, host, port)` applying default HTTP/HTTPS ports."""
    norm_scheme = scheme.lower()
    norm_host = (host or "").lower()
    eff_port = port if port is not None else _DEFAULT_PORTS.get(norm_scheme)
    if not norm_scheme or not norm_host or eff_port is None:
        return None
    return norm_scheme, norm_host, eff_port


def _is_same_origin_url(
    parsed: SplitResult, origin: tuple[str, str, int] | None
) -> bool:
    """Return True when `parsed` matches `origin` with default HTTP/HTTPS port normalization."""
    if origin is None or not parsed.netloc or not parsed.hostname:
        return False
    try:
        parsed_port = parsed.port
    except ValueError:
        return False
    return normalized_origin(parsed.scheme, parsed.hostname, parsed_port) == origin


def _canonicalize_local_path(raw_path: str) -> str | None:
    """Reject dot-segments/encoded slashes and normalize a local URI path."""
    segments: list[str] = []
    for seg in raw_path.split("/"):
        if not seg:
            continue
        decoded = unquote(seg)
        if (
            decoded in (".", "..")
            or "/" in decoded
            or "\\" in decoded
            or any(ord(c) < 0x20 or ord(c) >= 0x7F for c in decoded)
        ):
            return None
        segments.append(decoded)
    if not segments:
        return "/"
    if segments[0] == "principals" or len(segments) == 1:
        return f"/{'/'.join(segments)}/"
    return f"/{'/'.join(segments)}"


def _resolve_local_href(raw: str, origin: tuple[str, str, int] | None) -> str | None:
    """Resolve a path-absolute or same-origin URL to a canonical local path, or None."""
    if (
        not raw
        or "?" in raw
        or "#" in raw
        or "\\" in raw
        or any(ord(c) < 0x21 or ord(c) >= 0x7F for c in raw)
    ):
        return None
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.scheme:
        if not _is_same_origin_url(parsed, origin):
            return None
    elif parsed.netloc or not parsed.path.startswith("/"):
        return None
    return _canonicalize_local_path(parsed.path)


@dataclass
class _ExpandState:
    """Per-request caches and expansion counter for `evaluate_expand_property`."""

    store: LocalStore
    principal_store: PrincipalStore
    caller_known: bool
    caller: PrincipalInfo | None
    owner_href: str | None
    max_resource_size: int | None
    origin: tuple[str, str, int] | None
    include_locks: bool = False
    expansions: int = 0
    acl_cache: dict[str, str | None] = field(default_factory=dict)
    priv_cache: dict[str, set[PropertyTag]] = field(default_factory=dict)
    target_cache: dict[str, ResourceTarget | None] = field(default_factory=dict)

    async def get_acl_json(self, canonical_href: str) -> str | None:
        """Return cached raw ACL JSON for `canonical_href`."""
        if canonical_href not in self.acl_cache:
            self.acl_cache[canonical_href] = await self.store.get_acl(canonical_href)
        return self.acl_cache[canonical_href]

    async def granted_privileges(self, canonical_href: str) -> set[PropertyTag]:
        """Return cached effective privileges for the caller on `canonical_href`."""
        if not self.caller_known:
            return set()
        cached = self.priv_cache.get(canonical_href)
        if cached is not None:
            return cached
        raw_acl = await self.get_acl_json(canonical_href)
        aces = (
            deserialize_acl(raw_acl)
            if raw_acl is not None
            else default_owner_acl(self.owner_href)
        )
        granted = set(
            evaluate_privileges(
                aces,
                current_principal_href=(
                    self.caller.principal_path if self.caller else None
                ),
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
        acl_json = await self.get_acl_json(canonical_href)
        target = await _load_resource_target(
            self.store,
            self.principal_store,
            canonical_href,
            canonical_href,
            caller=self.caller,
            owner_href=self.owner_href,
            max_resource_size=self.max_resource_size,
            acl_json=acl_json,
            require_existing_collection=True,
            include_locks=self.include_locks,
        )
        self.target_cache[canonical_href] = target
        return target

    def consume_expansion(self) -> None:
        """Increment total rendered href expansions and raise on budget overflow."""
        self.expansions += 1
        if self.expansions > MAX_EXPAND_PROPERTY_EXPANSIONS:
            raise ExpandLimitError(
                f"DAV:expand-property exceeded limit of {MAX_EXPAND_PROPERTY_EXPANSIONS} expansions"
            )


def _partition_specs_by_privilege(
    specs: Sequence[PropertyExpandSpec],
    granted: set[PropertyTag],
) -> tuple[list[PropertyExpandSpec], dict[PropertyTag, PropertyValue]]:
    """Split requested specs into permitted specs and 403-denied placeholder tags."""
    permitted: list[PropertyExpandSpec] = []
    forbidden: dict[PropertyTag, PropertyValue] = {}
    for spec in specs:
        if _required_privilege_for_prop(spec.tag) in granted:
            permitted.append(spec)
        else:
            forbidden[spec.tag] = ""
    return permitted, forbidden


def _build_expand_propstats(
    ok_props: dict[PropertyTag, PropertyValue],
    err_props: dict[PropertyTag, PropertyValue],
    forbidden_props: dict[PropertyTag, PropertyValue],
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
    for raw_href in extract_property_hrefs(spec.tag, raw_val):
        target_href = _resolve_local_href(raw_href, state.origin)
        if target_href is None:
            continue
        state.consume_expansion()
        expanded_map[raw_href] = await _evaluate_expanded_href(
            state, raw_href, target_href, spec.children, next_ancestors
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
        state, display_href, canonical_href, target, permitted, forbidden, ancestors
    )


async def _evaluate_expand_target(
    state: _ExpandState,
    display_href: str,
    canonical_href: str,
    target: ResourceTarget,
    permitted_specs: Sequence[PropertyExpandSpec],
    forbidden_props: dict[PropertyTag, PropertyValue],
    ancestors: frozenset[tuple[str, PropertyTag]],
) -> WebDavResourceStatus:
    """Resolve permitted property specs on `target` and package 200/403/404 propstats."""
    ok_props: dict[PropertyTag, PropertyValue] = {}
    err_props: dict[PropertyTag, PropertyValue] = {}
    for spec in permitted_specs:
        raw_val = _resolve_single_prop(target, spec.tag)
        if raw_val is None:
            err_props[spec.tag] = ""
            continue
        ok_props[spec.tag] = await _expand_property_value(
            state, canonical_href, spec, raw_val, ancestors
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
        custom_properties=await state.store.get_properties(res.path),
        acl_json=await state.get_acl_json(res.href),
        owner_href=state.owner_href,
        active_locks=child_locks,
    )
    return await _evaluate_expand_target(
        state, res.href, res.href, child_ctx, specs, {}, frozenset()
    )


def _specs_request_lockdiscovery(specs: Sequence[PropertyExpandSpec]) -> bool:
    """Return True if `DAV:lockdiscovery` appears anywhere in the expand-property tree."""
    return any(
        spec.tag == _LOCKDISCOVERY_TAG or _specs_request_lockdiscovery(spec.children)
        for spec in specs
    )


async def evaluate_expand_property(
    store: LocalStore,
    principal_store: PrincipalStore,
    query: ExpandPropertyQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    resources: Sequence[CalendarResource] | None = None,
) -> WebDavMultiStatus:
    """Evaluate an RFC 3253 §3.8 `DAV:expand-property` REPORT with per-target ACL checks."""
    caller_known, caller = await _resolve_caller_principal(
        principal_store, query.user_id
    )
    canonical_href = _canonicalize_local_path(query.href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")

    state = _ExpandState(
        store=store,
        principal_store=principal_store,
        caller_known=caller_known,
        caller=caller,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
        origin=origin,
        include_locks=_specs_request_lockdiscovery(query.properties),
    )
    top_granted = await state.granted_privileges(canonical_href)
    if not query.properties and _READ_PRIV not in top_granted:
        return WebDavMultiStatus(
            responses=[WebDavResourceStatus(href=query.href, status_code=403)]
        )
    permitted, forbidden = _partition_specs_by_privilege(query.properties, top_granted)
    if query.properties and not permitted:
        return WebDavMultiStatus(
            responses=[
                WebDavResourceStatus(
                    href=query.href,
                    propstats=[PropstatBlock(status_code=403, properties=forbidden)],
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

    if query.depth > 0 and target.kind == ResourceKind.CALENDAR:
        child_list = (
            await store.get_resources(CollectionPath.parse(canonical_href))
            if resources is None
            else resources
        )
        required_privs = required_privileges_for_props(
            [s.tag for s in query.properties]
        )
        for res in child_list:
            entry = await _evaluate_expand_member(
                state, res, query.properties, required_privs
            )
            if entry is not None:
                responses.append(entry)

    return WebDavMultiStatus(responses=responses)
