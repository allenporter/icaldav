"""Composable async WebDAV policy hooks and typed extension registries."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from aiohttp import web

from icaldav.webdav.engine.acl import WEBDAV_SUPPORTED_PRIVILEGES, SupportedPrivilege
from icaldav.webdav.engine.expand import (
    DEFAULT_PRINCIPAL_REPORT_CONFIG,
    PrincipalReportConfig,
)
from icaldav.webdav.engine.property_specs import (
    PropertySpec,
    validate_webdav_proppatch,
)
from icaldav.webdav.engine.propfind_targets import (
    CollectionKindClassifier,
    SupportedReportsResolver,
)
from icaldav.webdav.protocol import (
    DAV,
    DavError,
    DavProp,
    DavTag,
    Depth,
    HttpHeader,
    qname,
)
from icaldav.webdav.server.http import DavHttpError, DomainErrorMapper
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
)
from icaldav.webdav.xml.propfind import PropertyBuilder

if TYPE_CHECKING:
    from icaldav.webdav.server.context import WebDavContext

type ReportHandlerFunc = Callable[
    ["WebDavContext", web.Request, bytes],
    Awaitable[web.Response],
]
type ProppatchResult = tuple[
    list[PropertyTag],
    dict[PropertyTag, int],
    dict[PropertyTag, tuple[str, str]],
]

_DAV_COLLECTION_CLARK = qname(DAV, DavTag.COLLECTION)
_DAV_RESOURCETYPE_TAG = PropertyTag(DAV, DavProp.RESOURCETYPE)


@dataclass(frozen=True)
class ExtendedMkcolPlan:
    """Validated collection creation plan for RFC 5689 extended `MKCOL`."""

    collection_kind: str | None = None
    ok_props: list[PropertyTag] = field(default_factory=list)
    failed_props: dict[PropertyTag, int] = field(default_factory=dict)
    error_conditions: dict[PropertyTag, tuple[str, str]] = field(default_factory=dict)
    normalized_props: dict[PropertyTag, str] = field(default_factory=dict)


class WebDavPolicy:
    """Base contract for async WebDAV admission, validation, and header policies.

    Raise `DavHttpError` from any `check_*` or `wrap_put_stream` hook to reject
    a request with the desired HTTP status and optional `<D:error>` XML body.
    """

    @property
    def allow_propfind_infinity(self) -> bool:
        """Whether `PROPFIND Depth: infinity` is clamped to depth 1 instead of returning 403."""
        return False

    async def check_put(
        self,
        request: web.Request,
        path: ResourcePath,
        *,
        content_type: str,
        content_length: int | None,
        existing: ResourceMeta | None,
    ) -> None:
        """Validate whether a `PUT` to `path` is permitted before streaming its body."""

    def wrap_put_stream(
        self,
        request: web.Request,
        path: ResourcePath,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        content_length: int | None,
        existing: ResourceMeta | None,
    ) -> AsyncIterator[bytes]:
        """Optionally wrap or validate the `PUT` upload stream before `store.write_resource` commits.

        Defaults to pass-through streaming so large generic WebDAV uploads are
        never buffered into memory. Subclasses (such as `CalDavPolicy`) may
        return an async generator that validates payload content before yielding
        bytes to the store.
        """
        del request, path, content_type, content_length, existing
        return stream

    async def new_member_name(
        self,
        request: web.Request,
        collection: CollectionPath,
    ) -> str:
        """Return a fresh single-segment member filename for `POST` add-member."""
        del request, collection
        return str(uuid.uuid4())

    async def check_mkcol(
        self,
        request: web.Request,
        path: CollectionPath,
        *,
        parent_exists: bool,
    ) -> None:
        """Validate whether `MKCOL` may create a collection at `path`."""

    async def validate_extended_mkcol(
        self,
        request: web.Request,
        path: CollectionPath,
        *,
        resourcetypes: tuple[str, ...] | None,
        set_props: Mapping[PropertyTag, str],
        property_specs: Mapping[PropertyTag, PropertySpec],
    ) -> ExtendedMkcolPlan:
        """Validate RFC 5689 extended `MKCOL` resourcetype and property assignments."""
        if resourcetypes is not None and set(resourcetypes) != {_DAV_COLLECTION_CLARK}:
            return ExtendedMkcolPlan(
                ok_props=list(set_props.keys()),
                failed_props={_DAV_RESOURCETYPE_TAG: 403},
                error_conditions={
                    _DAV_RESOURCETYPE_TAG: (DAV, DavError.VALID_RESOURCETYPE)
                },
            )
        ok_props, failed_props, error_conditions = await self.validate_proppatch(
            request,
            path,
            set_props,
            [],
            property_specs,
            is_collection=True,
        )
        if resourcetypes is not None:
            ok_props = [_DAV_RESOURCETYPE_TAG, *ok_props]
        if failed_props:
            return ExtendedMkcolPlan(
                ok_props=ok_props,
                failed_props=failed_props,
                error_conditions=error_conditions,
            )
        normalized, _ = self.normalize_proppatch_props(set_props, [])
        return ExtendedMkcolPlan(ok_props=ok_props, normalized_props=normalized)

    async def create_collection(
        self,
        store: WebDavStore,
        path: CollectionPath,
        *,
        collection_kind: str | None = None,
    ) -> CollectionMeta:
        """Create a collection in `store` for `MKCOL` (overridden by extensions for typed collections)."""
        del collection_kind
        return await store.create_collection(path)

    async def check_delete(
        self,
        request: web.Request,
        path: CollectionPath | ResourcePath,
        *,
        is_collection: bool,
    ) -> None:
        """Validate whether `DELETE` may remove `path`."""

    async def check_copy(
        self,
        request: web.Request,
        src_path: CollectionPath | ResourcePath,
        dst_path: CollectionPath | ResourcePath,
        *,
        is_collection: bool,
        depth: Depth,
        overwrite: bool,
        src_meta: ResourceMeta | CollectionMeta,
        dst_meta: ResourceMeta | CollectionMeta | None,
    ) -> None:
        """Validate whether `COPY` from `src_path` to `dst_path` is permitted."""

    async def check_move(
        self,
        request: web.Request,
        src_path: CollectionPath | ResourcePath,
        dst_path: CollectionPath | ResourcePath,
        *,
        is_collection: bool,
        overwrite: bool,
        src_meta: ResourceMeta | CollectionMeta,
        dst_meta: ResourceMeta | CollectionMeta | None,
    ) -> None:
        """Validate whether `MOVE` from `src_path` to `dst_path` is permitted."""

    async def check_lock_unmapped(
        self,
        request: web.Request,
        path: ResourcePath,
    ) -> None:
        """Validate whether RFC 4918 §7.3 `LOCK` may create an empty resource at `path`."""

    async def validate_proppatch(
        self,
        request: web.Request,
        path: CollectionPath | ResourcePath,
        set_props: Mapping[PropertyTag, str],
        remove_props: list[PropertyTag],
        property_specs: Mapping[PropertyTag, PropertySpec],
        *,
        is_collection: bool,
    ) -> ProppatchResult:
        """Validate `PROPPATCH` changes, returning `(ok_props, failed_props, error_conditions)`."""
        del request, path
        ok_props, failed_props = validate_webdav_proppatch(
            set_props, remove_props, property_specs, is_collection=is_collection
        )
        return ok_props, failed_props, {}

    def normalize_proppatch_props(
        self,
        set_props: Mapping[PropertyTag, str],
        remove_props: list[PropertyTag],
    ) -> tuple[dict[PropertyTag, str], list[PropertyTag]]:
        """Normalize validated `PROPPATCH` mutations before persisting to `PropertyStore`."""
        return dict(set_props), list(remove_props)

    async def transform_get_response(
        self,
        request: web.Request,
        path: ResourcePath,
        meta: ResourceMeta,
        headers: dict[str, str],
    ) -> bytes | None:
        """Optionally transform `GET`/`HEAD` response bytes (returning `None` for zero-copy streaming)."""
        del request, path, meta, headers
        return None

    def max_resource_size_error(
        self,
        request: web.Request,
        path: ResourcePath,
        max_size: int,
    ) -> DavHttpError:
        """Return the HTTP error raised when a `PUT` upload exceeds `max_size`."""
        del request, path
        return DavHttpError(
            413,
            f"Content Too Large: exceeds maximum size of {max_size} bytes",
        )

    def get_response_headers(
        self,
        request: web.Request,
        meta: ResourceMeta,
    ) -> dict[str, str]:
        """Return extra response headers applied to `GET`/`HEAD` responses."""
        del request, meta
        return {HttpHeader.CACHE_CONTROL: "private, no-cache"}


class DefaultWebDavPolicy(WebDavPolicy):
    """Permissive default `WebDavPolicy` allowing standard RFC 4918 operations."""


@dataclass(frozen=True)
class WebDavExtensions:
    """Typed registries allowing protocol layers (such as CalDAV) to extend `WebDavRouter`."""

    property_specs: Mapping[PropertyTag, PropertySpec] = field(default_factory=dict)
    property_builder: PropertyBuilder | None = None
    extra_resource_types: Mapping[str, str] = field(default_factory=dict)
    report_handlers: Mapping[str, ReportHandlerFunc] = field(default_factory=dict)
    dav_capabilities: tuple[str, ...] = ()
    extra_allow_methods: tuple[str, ...] = ()
    collection_classifier: CollectionKindClassifier | None = None
    supported_privileges: tuple[SupportedPrivilege, ...] = WEBDAV_SUPPORTED_PRIVILEGES
    supported_reports_resolver: SupportedReportsResolver | None = None
    principal_report_config: PrincipalReportConfig = DEFAULT_PRINCIPAL_REPORT_CONFIG
    error_mappers: Mapping[type[Exception], DomainErrorMapper] = field(
        default_factory=dict
    )
