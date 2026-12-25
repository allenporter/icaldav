"""Store-backed resource target classification, path canonicalization, and metadata loading."""

from __future__ import annotations

from urllib.parse import SplitResult, unquote

from icaldav.engine.acl import (
    AccessControlEntry,
    deserialize_acl,
    normalized_origin,
    parse_safe_href,
)
from icaldav.engine.models import ResourceKind, ResourceTarget
from icaldav.protocol import DAV, DavProp
from icaldav.store.principal import PrincipalInfo, PrincipalStore
from icaldav.store.types import (
    CalendarResource,
    CollectionKind,
    CollectionPath,
    LocalStore,
    LockRecord,
    PropertyTag,
    ResourcePath,
)

RESERVED_TOP_LEVEL_SEGMENTS: frozenset[str] = frozenset({"principals", ".well-known"})
PRINCIPALS_COLLECTION_PATH = CollectionPath(path="/principals")


def is_direct_child_collection(coll: CollectionPath) -> bool:
    """Return True when `coll` is a valid non-reserved direct child of `/`."""
    canonical = coll.canonical
    if not canonical.startswith("/") or canonical == "/":
        return False
    segments = canonical[1:].split("/")
    if len(segments) != 1:
        return False
    seg = segments[0]
    return (
        bool(seg) and seg not in (".", "..") and seg not in RESERVED_TOP_LEVEL_SEGMENTS
    )


def is_enumerable_root_collection(coll: CollectionPath) -> bool:
    """Allow valid top-level collections plus the virtual `/principals` collection."""
    return coll == PRINCIPALS_COLLECTION_PATH or is_direct_child_collection(coll)


async def list_root_child_collections(store: LocalStore) -> list[CollectionPath]:
    """Return sorted direct child collections of `/` plus the virtual `/principals` collection."""
    return sorted(
        [
            *[
                coll
                for coll in await store.list_collections()
                if is_direct_child_collection(coll)
            ],
            PRINCIPALS_COLLECTION_PATH,
        ],
        key=lambda c: c.canonical,
    )


def parse_acl(raw: str | None) -> tuple[AccessControlEntry, ...] | None:
    """Deserialize optional ACL JSON into an immutable tuple, preserving empty ACLs."""
    return tuple(deserialize_acl(raw)) if raw is not None else None


def _is_same_origin_url(
    parsed: SplitResult, origin: tuple[str, str, int] | None
) -> bool:
    """Return True when `parsed` matches `origin` with default HTTP/HTTPS port normalization."""
    if origin is None or not parsed.netloc or not parsed.hostname:
        return False
    return normalized_origin(parsed.scheme, parsed.hostname, parsed.port) == origin


def canonicalize_local_path(raw_path: str) -> str | None:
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


def resolve_local_href(raw: str, origin: tuple[str, str, int] | None) -> str | None:
    """Resolve a path-absolute or same-origin URL to a canonical local path, or None."""
    parsed = parse_safe_href(raw)
    if parsed is None:
        return None
    if parsed.scheme:
        if not _is_same_origin_url(parsed, origin):
            return None
    elif parsed.netloc or not parsed.path.startswith("/"):
        return None
    return canonicalize_local_path(parsed.path)


async def load_calendar_resource_target(
    store: LocalStore,
    res: CalendarResource,
    *,
    caller: PrincipalInfo | None,
    owner_href: str | None,
    include_props: bool,
    include_acl: bool,
    include_locks: bool,
    principal_groups: frozenset[str] = frozenset(),
) -> ResourceTarget:
    """Load requested store metadata for a calendar object resource into a ResourceTarget."""
    custom_props = await store.get_properties(res.path) if include_props else None
    acl = parse_acl(await store.get_acl(res.path)) if include_acl else None
    active_locks = (
        tuple(await store.get_locks_in_scope(res.path)) if include_locks else ()
    )
    return ResourceTarget(
        href=res.href,
        kind=ResourceKind.RESOURCE,
        principal=caller,
        etag=res.etag,
        last_modified=res.last_modified,
        custom_properties=custom_props,
        acl=acl,
        owner_href=owner_href,
        active_locks=active_locks,
        principal_groups=principal_groups,
    )


async def resolve_caller_principal_and_groups(
    principal_store: PrincipalStore, user_id: str | None
) -> tuple[bool, PrincipalInfo | None, frozenset[str]]:
    """Return `(is_known, principal, recursive_group_hrefs)` from one read snapshot."""
    if not user_id or not user_id.strip():
        return True, None, frozenset()
    async with principal_store.transaction(write=False):
        try:
            principal = await principal_store.get_principal(user_id)
        except KeyError:
            return False, None, frozenset()
        groups = await principal_store.get_recursive_group_membership(
            principal.principal_path
        )
    return True, principal, groups


async def _build_collection_target(
    store: LocalStore,
    coll_path: CollectionPath,
    display_href: str,
    *,
    coll_kind: CollectionKind,
    caller: PrincipalInfo | None,
    principal_groups: frozenset[str],
    owner_href: str | None,
    max_resource_size: int | None,
    acl: tuple[AccessControlEntry, ...] | None,
    active_locks: tuple[LockRecord, ...],
) -> ResourceTarget:
    """Load metadata for an existing single-segment collection."""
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
        acl=acl,
        owner_href=owner_href,
        active_locks=active_locks,
        principal_groups=principal_groups,
    )


async def load_resource_target(
    store: LocalStore,
    principal_store: PrincipalStore,
    display_href: str,
    canonical_href: str,
    *,
    caller: PrincipalInfo | None,
    principal_groups: frozenset[str],
    owner_href: str | None,
    max_resource_size: int | None,
    acl: tuple[AccessControlEntry, ...] | None,
    include_locks: bool,
    include_group_members: bool,
    include_group_membership: bool,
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
            acl=acl,
            owner_href=owner_href,
            active_locks=active_locks,
            principal_groups=principal_groups,
        )
    if canonical_href == "/principals/":
        return ResourceTarget(
            href=display_href,
            kind=ResourceKind.COLLECTION,
            principal=caller,
            acl=acl,
            owner_href=owner_href,
            active_locks=active_locks,
            principal_groups=principal_groups,
        )
    if canonical_href.startswith("/principals/"):
        target_p = await principal_store.get_principal_by_path(canonical_href)
        if target_p is None:
            return None
        group_members = (
            tuple(await principal_store.get_group_members(target_p.principal_path))
            if include_group_members
            else ()
        )
        group_membership = (
            tuple(await principal_store.get_group_membership(target_p.principal_path))
            if include_group_membership
            else ()
        )
        return ResourceTarget(
            href=display_href,
            kind=ResourceKind.PRINCIPAL,
            principal=caller,
            target_principal=target_p,
            acl=acl,
            owner_href=owner_href,
            active_locks=active_locks,
            principal_groups=principal_groups,
            target_group_members=group_members,
            target_group_membership=group_membership,
        )
    segments = [s for s in canonical_href.strip("/").split("/") if s]
    if len(segments) == 1:
        coll_path = CollectionPath.parse(canonical_href)
        coll_kind = await store.get_collection_kind(coll_path)
        if coll_kind is None:
            return None
        return await _build_collection_target(
            store,
            coll_path,
            display_href,
            coll_kind=coll_kind,
            caller=caller,
            principal_groups=principal_groups,
            owner_href=owner_href,
            max_resource_size=max_resource_size,
            acl=acl,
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
        last_modified=res.last_modified,
        custom_properties=await store.get_properties(res_path),
        acl=acl,
        owner_href=owner_href,
        active_locks=active_locks,
        principal_groups=principal_groups,
    )


async def build_target_context(
    store: LocalStore,
    principal_store: PrincipalStore,
    href: str,
    principal: PrincipalInfo | None,
    principal_groups: frozenset[str],
    owner_href: str | None,
    max_resource_size: int | None,
    *,
    include_locks: bool,
    include_acl: bool,
    include_group_members: bool,
    include_group_membership: bool,
) -> ResourceTarget:
    """Classify `href` and load its store metadata into a ResourceTarget."""
    canonical_href = canonicalize_local_path(href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {href}")
    acl = parse_acl(await store.get_acl(canonical_href)) if include_acl else None
    target = await load_resource_target(
        store,
        principal_store,
        href,
        canonical_href,
        caller=principal,
        principal_groups=principal_groups,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
        acl=acl,
        include_locks=include_locks,
        include_group_members=include_group_members,
        include_group_membership=include_group_membership,
    )
    if target is None:
        raise FileNotFoundError(f"Resource not found: {href}")
    return target


async def load_root_child_target(
    store: LocalStore,
    coll: CollectionPath,
    *,
    principal: PrincipalInfo | None,
    principal_groups: frozenset[str],
    owner_href: str | None,
    max_resource_size: int | None,
    include_locks: bool,
    include_acl: bool,
) -> ResourceTarget | None:
    """Load target metadata for one direct child collection of `/`."""
    child_href = f"{coll.canonical}/"
    if coll == PRINCIPALS_COLLECTION_PATH:
        child_acl = parse_acl(await store.get_acl(coll)) if include_acl else None
        child_locks = (
            tuple(await store.get_locks_in_scope(coll)) if include_locks else ()
        )
        return ResourceTarget(
            href=child_href,
            kind=ResourceKind.COLLECTION,
            principal=principal,
            acl=child_acl,
            owner_href=owner_href,
            active_locks=child_locks,
            principal_groups=principal_groups,
        )
    # Check existence before fetching ACL/locks so stale caller-supplied paths skip extra reads.
    coll_kind = await store.get_collection_kind(coll)
    if coll_kind is None:
        return None
    # Pass CollectionPath directly to avoid yarl.URL percent-decoding or `?` truncation.
    child_acl = parse_acl(await store.get_acl(coll)) if include_acl else None
    child_locks = tuple(await store.get_locks_in_scope(coll)) if include_locks else ()
    return await _build_collection_target(
        store,
        coll,
        child_href,
        coll_kind=coll_kind,
        caller=principal,
        principal_groups=principal_groups,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
        acl=child_acl,
        active_locks=child_locks,
    )
