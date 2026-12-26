"""Store-backed resource target classification, path canonicalization, and metadata loading."""

from __future__ import annotations

from icaldav.engine.collections import (
    PRINCIPALS_COLLECTION_PATH as PRINCIPALS_COLLECTION_PATH,
)
from icaldav.engine.collections import (
    RESERVED_TOP_LEVEL_SEGMENTS as RESERVED_TOP_LEVEL_SEGMENTS,
)
from icaldav.engine.collections import (
    canonicalize_local_path as canonicalize_local_path,
)
from icaldav.engine.collections import (
    is_direct_child_collection as is_direct_child_collection,
)
from icaldav.engine.collections import (
    is_enumerable_root_collection as is_enumerable_root_collection,
)
from icaldav.engine.collections import (
    list_root_child_collections as list_root_child_collections,
)
from icaldav.engine.collections import (
    normalize_decoded_local_path,
)
from icaldav.engine.collections import (
    resolve_local_href as resolve_local_href,
)
from icaldav.engine.models import ResourceKind, ResourceTarget
from icaldav.store.principal import PrincipalInfo, PrincipalStore
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.engine.acl import AccessControlEntry, deserialize_acl
from icaldav.webdav.protocol import DAV, DavProp
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import (
    CollectionPath,
    LockRecord,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
)


def parse_acl(raw: str | None) -> tuple[AccessControlEntry, ...] | None:
    """Deserialize optional ACL JSON into an immutable tuple, preserving empty ACLs."""
    return tuple(deserialize_acl(raw)) if raw is not None else None


async def load_calendar_resource_target(
    store: CalendarStore,
    res: CalendarResource | ResourceMeta,
    *,
    caller: PrincipalInfo | None,
    owner_href: str | None,
    include_props: bool,
    include_acl: bool,
    include_locks: bool,
    principal_groups: frozenset[str] = frozenset(),
    parent_collection_kind: CollectionKind = CollectionKind.CALENDAR,
) -> ResourceTarget:
    """Load requested store metadata for a leaf resource into a `ResourceTarget`."""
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
        content_type=res.content_type,
        content_length=res.content_length,
        created_at=res.created_at,
        last_modified=res.last_modified,
        custom_properties=custom_props,
        acl=acl,
        owner_href=owner_href,
        active_locks=active_locks,
        principal_groups=principal_groups,
        parent_collection_kind=parent_collection_kind,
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
    store: CalendarStore,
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
    """Load metadata for an existing collection."""
    is_ordinary = coll_kind == CollectionKind.COLLECTION
    custom_props = await store.get_properties(coll_path)
    return ResourceTarget(
        href=display_href,
        kind=ResourceKind.COLLECTION if is_ordinary else ResourceKind.CALENDAR,
        principal=caller,
        sync_token=None if is_ordinary else await store.get_sync_token(coll_path),
        displayname=custom_props.get(PropertyTag(DAV, DavProp.DISPLAYNAME))
        or coll_path.path.strip("/").rsplit("/", 1)[-1],
        custom_properties=custom_props,
        max_resource_size=None if is_ordinary else max_resource_size,
        acl=acl,
        owner_href=owner_href,
        active_locks=active_locks,
        principal_groups=principal_groups,
    )


async def _load_collection_or_leaf_target(
    store: CalendarStore,
    display_href: str,
    canonical_href: str,
    *,
    caller: PrincipalInfo | None,
    principal_groups: frozenset[str],
    owner_href: str | None,
    max_resource_size: int | None,
    acl: tuple[AccessControlEntry, ...] | None,
    active_locks: tuple[LockRecord, ...],
) -> ResourceTarget | None:
    """Load a collection (any depth) or a non-trailing-slash leaf resource target."""
    coll_key = canonical_href.rstrip("/") or "/"
    coll_path = CollectionPath(path=coll_key)
    coll_kind = await store.get_collection_kind(coll_path)
    if coll_kind is not None:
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
    if display_href.endswith("/"):
        return None
    segments = [s for s in coll_key.strip("/").split("/") if s]
    if len(segments) < 2:
        return None
    res_path = ResourcePath(path=coll_key)
    res = (
        await store.get_resource_meta(res_path)
        if isinstance(store, WebDavStore)
        else await store.get_resource(res_path)
    )
    if res is None:
        return None
    parent_kind = await store.get_collection_kind(res_path.collection_path)
    return ResourceTarget(
        href=display_href,
        kind=ResourceKind.RESOURCE,
        principal=caller,
        etag=res.etag,
        content_type=res.content_type,
        content_length=res.content_length,
        created_at=res.created_at,
        last_modified=res.last_modified,
        custom_properties=await store.get_properties(res_path),
        acl=acl,
        owner_href=owner_href,
        active_locks=active_locks,
        principal_groups=principal_groups,
        parent_collection_kind=parent_kind,
    )


async def load_resource_target(
    store: CalendarStore,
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
    return await _load_collection_or_leaf_target(
        store,
        display_href,
        canonical_href,
        caller=caller,
        principal_groups=principal_groups,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
        acl=acl,
        active_locks=active_locks,
    )


async def build_target_context(
    store: CalendarStore,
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
    canonical_href = normalize_decoded_local_path(href)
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
    store: CalendarStore,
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
