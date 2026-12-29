"""CalDAV admission policy, stream validation, and WebDAV extension wiring."""

from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator, AsyncIterator, Mapping

from aiohttp import web

from icaldav.engine.limits import CalendarLimits, validate_calendar_limits
from icaldav.engine.property_specs import DEFAULT_SUPPORTED_COMPONENTS
from icaldav.engine.proppatch import (
    normalize_calendar_timezone_props,
    validate_calendar_collection_props,
)
from icaldav.engine.validation import (
    apply_caldav_timezones,
    extract_calendar_uid,
    parse_calendar_content_type_value,
    validate_calendar_object,
)
from icaldav.protocol import (
    CALDAV,
    CALDAV_TIMEZONES_HEADER,
    CALENDAR_CONTENT_TYPE,
    CalDavError,
    CalDavProp,
    CalDavTag,
)
from icaldav.server.collections import has_calendar_ancestor, has_child_collections
from icaldav.server.http import (
    calendar_location_not_ok_error,
    parse_caldav_timezones_header,
)
from icaldav.store.types import CalDavCollectionMeta, CalendarStore, CollectionKind
from icaldav.webdav.engine.property_specs import (
    PropertySpec,
    validate_webdav_proppatch,
)
from icaldav.webdav.protocol import DAV, DavProp, DavTag, Depth, HttpHeader, qname
from icaldav.webdav.server.http import DavHttpError
from icaldav.webdav.server.policy import (
    ExtendedMkcolPlan,
    ProppatchResult,
    WebDavPolicy,
)
from icaldav.webdav.server.streams import maybe_aclose
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    parent_collection,
)
from icaldav.xml.codec import parse_supported_calendar_component_set
from icaldav.xml.proppatch import encode_supported_calendar_component_set

_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)
_DAV_RESOURCETYPE_TAG = PropertyTag(DAV, DavProp.RESOURCETYPE)
_CALENDAR_RESOURCETYPES: frozenset[str] = frozenset(
    {qname(DAV, DavTag.COLLECTION), qname(CALDAV, CalDavTag.CALENDAR)}
)


def parse_calendar_content_type(request: web.Request) -> str | None:
    """Return the validated charset for a single `text/calendar` Content-Type, or `None`."""
    headers = request.headers.getall(HttpHeader.CONTENT_TYPE, [])
    if len(headers) != 1:
        return None
    return parse_calendar_content_type_value(headers[0])


class CalDavPolicy(WebDavPolicy):
    """CalDAV admission and pre-commit stream validation policy for `WebDavRouter`."""

    def __init__(
        self,
        store: CalendarStore,
        *,
        max_resource_size: int | None,
        limits: CalendarLimits | None = None,
        reject_unknown_timezones: bool = False,
    ) -> None:
        self._store = store
        self._max_resource_size = max_resource_size
        self._limits = limits if limits is not None else CalendarLimits()
        self._reject_unknown_timezones = reject_unknown_timezones

    async def _get_supported_components(
        self, coll_path: CollectionPath
    ) -> tuple[str, ...]:
        props = await self._store.get_properties(coll_path)
        raw = props.get(_SUPPORTED_COMPONENT_SET_TAG)
        if raw is None:
            return DEFAULT_SUPPORTED_COMPONENTS
        return parse_supported_calendar_component_set(raw)

    async def _check_uid_conflict(
        self,
        target_path: ResourcePath,
        uid: str,
        *,
        existing_target_present: bool,
        exclude_path: ResourcePath | None = None,
    ) -> None:
        if existing_target_present:
            existing_res = await self._store.get_resource(target_path)
            if existing_res is not None:
                existing_uid = existing_res.uid or extract_calendar_uid(
                    existing_res.ics_data
                )
                if existing_uid is not None and existing_uid != uid:
                    raise DavHttpError.from_dav_error(
                        CALDAV, CalDavError.NO_UID_CONFLICT, href=target_path.canonical
                    )
        conflict_path = await self._store.find_resource_by_uid(
            target_path.collection_path,
            uid,
            exclude_path=exclude_path or target_path,
        )
        if conflict_path is not None:
            raise DavHttpError.from_dav_error(
                CALDAV, CalDavError.NO_UID_CONFLICT, href=conflict_path.canonical
            )

    async def _resolve_put_charset(
        self, request: web.Request, path: ResourcePath
    ) -> str | None:
        """Return validated `text/calendar` charset for calendar collections, or `None` for ordinary collections."""
        parent_kind = await self._store.get_collection_kind(path.collection_path)
        if parent_kind == CollectionKind.COLLECTION:
            return None
        if parent_kind != CollectionKind.CALENDAR:
            raise DavHttpError(403, "Forbidden: Target is not a calendar collection")
        charset = parse_calendar_content_type(request)
        if charset is None:
            raise DavHttpError.from_dav_error(
                CALDAV, CalDavError.SUPPORTED_CALENDAR_DATA
            )
        return charset

    async def check_put(
        self,
        request: web.Request,
        path: ResourcePath,
        *,
        content_type: str,
        content_length: int | None,
        existing: ResourceMeta | None,
    ) -> None:
        """Allow arbitrary bytes in ordinary collections; enforce strict `text/calendar` in calendars."""
        del content_type, content_length, existing
        await self._resolve_put_charset(request, path)

    async def _validate_calendar_bytes(
        self, path: ResourcePath, raw: bytes, charset: str
    ) -> str:
        """Decode, validate iCalendar syntax/rules, and check collection component set; return UID."""
        try:
            ics_data = raw.decode(charset)
        except UnicodeDecodeError as err:
            raise DavHttpError.from_dav_error(
                CALDAV, CalDavError.VALID_CALENDAR_DATA
            ) from err
        validation = validate_calendar_object(
            ics_data, reject_unknown_timezones=self._reject_unknown_timezones
        )
        if (
            validation.error_condition is not None
            or validation.uid is None
            or validation.component_type is None
        ):
            raise DavHttpError.from_dav_error(
                CALDAV,
                validation.error_condition or CalDavError.VALID_CALENDAR_DATA,
            )
        allowed = await self._get_supported_components(path.collection_path)
        if validation.component_type not in allowed:
            raise DavHttpError.from_dav_error(
                CALDAV, CalDavError.SUPPORTED_CALENDAR_COMPONENT
            )
        if self._limits.has_any():
            limit_err = validate_calendar_limits(ics_data, self._limits)
            if limit_err is not None:
                raise DavHttpError.from_dav_error(CALDAV, limit_err)
        return validation.uid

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
        """Pass ordinary-collection uploads straight through; validate calendar objects before commit."""
        del content_type, content_length

        async def _validate() -> AsyncGenerator[bytes]:
            charset = await self._resolve_put_charset(request, path)
            if charset is None:
                async for chunk in stream:
                    if chunk:
                        yield chunk
                return
            body = b"".join([chunk async for chunk in stream if chunk])
            uid = await self._validate_calendar_bytes(path, body, charset)
            await self._check_uid_conflict(
                path, uid, existing_target_present=(existing is not None)
            )
            yield body

        return _validate()

    async def new_member_name(
        self,
        request: web.Request,
        collection: CollectionPath,
    ) -> str:
        """Generate `.ics` names for calendar collections and bare UUIDs for ordinary ones."""
        del request
        kind = await self._store.get_collection_kind(collection)
        token = str(uuid.uuid4())
        return f"{token}.ics" if kind == CollectionKind.CALENDAR else token

    async def check_mkcol(
        self,
        request: web.Request,
        path: CollectionPath,
        *,
        parent_exists: bool,
    ) -> None:
        """Forbid creating collections inside any calendar collection."""
        del request
        if not parent_exists:
            return
        parent = parent_collection(path)
        if parent.canonical != "/" and await has_calendar_ancestor(self._store, parent):
            raise DavHttpError(
                403, "Forbidden: Parent collection cannot accept collection members"
            )

    async def validate_extended_mkcol(
        self,
        request: web.Request,
        path: CollectionPath,
        *,
        resourcetypes: tuple[str, ...] | None,
        set_props: Mapping[PropertyTag, str],
        property_specs: Mapping[PropertyTag, PropertySpec],
    ) -> ExtendedMkcolPlan:
        """Validate RFC 5689 extended `MKCOL`, supporting `CALDAV:calendar` collections."""
        if resourcetypes is None or set(resourcetypes) != _CALENDAR_RESOURCETYPES:
            return await super().validate_extended_mkcol(
                request,
                path,
                resourcetypes=resourcetypes,
                set_props=set_props,
                property_specs=property_specs,
            )
        ok_props, failed_props, error_conditions = validate_calendar_collection_props(
            set_props, [], is_mkcalendar=True, property_specs=property_specs
        )
        ok_props = [_DAV_RESOURCETYPE_TAG, *ok_props]
        if failed_props:
            return ExtendedMkcolPlan(
                collection_kind=CollectionKind.CALENDAR,
                ok_props=ok_props,
                failed_props=failed_props,
                error_conditions=error_conditions,
            )
        normalized = dict(set_props)
        if _SUPPORTED_COMPONENT_SET_TAG in normalized:
            comps = parse_supported_calendar_component_set(
                normalized[_SUPPORTED_COMPONENT_SET_TAG]
            )
            normalized[_SUPPORTED_COMPONENT_SET_TAG] = (
                encode_supported_calendar_component_set(comps)
            )
        normalized, _ = normalize_calendar_timezone_props(normalized, [])
        return ExtendedMkcolPlan(
            collection_kind=CollectionKind.CALENDAR,
            ok_props=ok_props,
            normalized_props=normalized,
        )

    async def create_collection(
        self,
        store: WebDavStore,
        path: CollectionPath,
        *,
        collection_kind: str | None = None,
    ) -> CollectionMeta:
        """Create an ordinary or `CALDAV:calendar` collection in `self._store`."""
        if collection_kind == CollectionKind.CALENDAR:
            return await self._store.create_collection(
                path, kind=CollectionKind.CALENDAR
            )
        return await store.create_collection(path)

    def _location_error(
        self, src_kind: CollectionKind | None, message: str
    ) -> DavHttpError:
        if src_kind == CollectionKind.CALENDAR:
            return calendar_location_not_ok_error()
        return DavHttpError(403, message)

    async def _check_collection_copymove_hierarchy(
        self,
        src_path: CollectionPath,
        dst_path: CollectionPath,
        dst_meta: ResourceMeta | CollectionMeta | None,
    ) -> None:
        if await has_child_collections(self._store, src_path):
            raise DavHttpError(
                403, "Forbidden: Cannot copy or move collection with child collections"
            )
        if isinstance(dst_meta, CollectionMeta) and await has_child_collections(
            self._store, dst_path
        ):
            raise DavHttpError(
                403,
                "Forbidden: Cannot overwrite collection with child collections",
            )
        if isinstance(dst_meta, ResourceMeta):
            raise DavHttpError(
                403, "Forbidden: Cannot overwrite resource with collection"
            )

    async def _check_collection_copymove(
        self,
        src_path: CollectionPath,
        dst_path: CollectionPath,
        src_meta: CollectionMeta,
        dst_meta: ResourceMeta | CollectionMeta | None,
    ) -> None:
        src_kind = (
            src_meta.kind
            if isinstance(src_meta, CalDavCollectionMeta)
            else await self._store.get_collection_kind(src_path)
        )
        dst_str, src_str = dst_path.canonical, src_path.canonical
        if dst_str == "/" or dst_str.startswith("/principals"):
            raise self._location_error(
                src_kind, "Forbidden: Destination location is reserved"
            )
        if dst_str.startswith(f"{src_str}/") or src_str.startswith(f"{dst_str}/"):
            raise self._location_error(
                src_kind,
                "Forbidden: Cannot copy or move collection into overlapping path",
            )
        dst_parent = parent_collection(dst_path)
        if dst_parent.canonical != "/":
            parent_kind = await self._store.get_collection_kind(dst_parent)
            if parent_kind is None:
                if src_kind == CollectionKind.CALENDAR:
                    raise calendar_location_not_ok_error()
                return
            if await has_calendar_ancestor(self._store, dst_parent):
                raise self._location_error(
                    src_kind,
                    "Forbidden: Parent collection cannot accept collection members",
                )
        await self._check_collection_copymove_hierarchy(src_path, dst_path, dst_meta)

    async def _read_calendar_source_bytes(self, src_path: ResourcePath) -> bytes | None:
        if isinstance(self._store, WebDavStore):
            stream = self._store.open_read(src_path)
            buf = bytearray()
            try:
                try:
                    async for chunk in stream:
                        if not chunk:
                            continue
                        buf.extend(chunk)
                        if (
                            self._max_resource_size is not None
                            and len(buf) > self._max_resource_size
                        ):
                            raise DavHttpError.from_dav_error(
                                CALDAV, CalDavError.MAX_RESOURCE_SIZE
                            )
                except FileNotFoundError:
                    return None
            finally:
                await maybe_aclose(stream)
            return bytes(buf)
        src_res = await self._store.get_resource(src_path)
        if src_res is None:
            return None
        raw = src_res.ics_data.encode("utf-8")
        if self._max_resource_size is not None and len(raw) > self._max_resource_size:
            raise DavHttpError.from_dav_error(CALDAV, CalDavError.MAX_RESOURCE_SIZE)
        return raw

    async def _check_resource_copymove(
        self,
        src_path: ResourcePath,
        dst_path: ResourcePath,
        src_meta: ResourceMeta,
        dst_meta: ResourceMeta | CollectionMeta | None,
        *,
        is_move: bool,
    ) -> None:
        if isinstance(dst_meta, CollectionMeta):
            raise DavHttpError(
                403, "Forbidden: Cannot overwrite collection with resource"
            )
        dst_kind = await self._store.get_collection_kind(dst_path.collection_path)
        if dst_kind == CollectionKind.COLLECTION:
            return
        if dst_kind != CollectionKind.CALENDAR:
            raise DavHttpError(
                403, "Forbidden: Destination is not a calendar collection"
            )
        charset = parse_calendar_content_type_value(src_meta.content_type)
        if charset is None:
            raise DavHttpError.from_dav_error(
                CALDAV, CalDavError.SUPPORTED_CALENDAR_DATA
            )
        if (
            self._max_resource_size is not None
            and src_meta.content_length > self._max_resource_size
        ):
            raise DavHttpError.from_dav_error(CALDAV, CalDavError.MAX_RESOURCE_SIZE)
        raw = await self._read_calendar_source_bytes(src_path)
        if raw is None:
            return
        uid = await self._validate_calendar_bytes(dst_path, raw, charset)
        exclude = (
            src_path
            if (is_move and src_path.collection_path == dst_path.collection_path)
            else dst_path
        )
        await self._check_uid_conflict(
            dst_path,
            uid,
            existing_target_present=(dst_meta is not None),
            exclude_path=exclude,
        )

    async def _check_copymove(
        self,
        src_path: CollectionPath | ResourcePath,
        dst_path: CollectionPath | ResourcePath,
        *,
        is_collection: bool,
        src_meta: ResourceMeta | CollectionMeta,
        dst_meta: ResourceMeta | CollectionMeta | None,
        is_move: bool,
    ) -> None:
        if is_collection:
            assert isinstance(src_path, CollectionPath)
            assert isinstance(dst_path, CollectionPath)
            assert isinstance(src_meta, CollectionMeta)
            await self._check_collection_copymove(
                src_path, dst_path, src_meta, dst_meta
            )
        else:
            assert isinstance(src_path, ResourcePath)
            assert isinstance(dst_path, ResourcePath)
            assert isinstance(src_meta, ResourceMeta)
            await self._check_resource_copymove(
                src_path, dst_path, src_meta, dst_meta, is_move=is_move
            )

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
        """Enforce CalDAV collection-location, component-set, size, and UID rules on `COPY`."""
        del request, depth, overwrite
        await self._check_copymove(
            src_path,
            dst_path,
            is_collection=is_collection,
            src_meta=src_meta,
            dst_meta=dst_meta,
            is_move=False,
        )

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
        """Enforce CalDAV collection-location, component-set, size, and UID rules on `MOVE`."""
        del request, overwrite
        await self._check_copymove(
            src_path,
            dst_path,
            is_collection=is_collection,
            src_meta=src_meta,
            dst_meta=dst_meta,
            is_move=True,
        )

    async def check_lock_unmapped(
        self,
        request: web.Request,
        path: ResourcePath,
    ) -> None:
        """Forbid RFC 4918 §7.3 unmapped `LOCK` requests in CalDAV servers."""
        del request, path
        raise DavHttpError(
            403, "Forbidden: Cannot lock unmapped URL in calendar collection"
        )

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
        """Validate CalDAV collection properties or reject collection-only props on leaves."""
        del request
        if is_collection and isinstance(path, CollectionPath):
            coll_kind = await self._store.get_collection_kind(path)
            if coll_kind == CollectionKind.CALENDAR:
                return validate_calendar_collection_props(
                    set_props, remove_props, property_specs=property_specs
                )
        # Non-calendar collections and leaf resources both forbid calendar collection-only props.
        ok_props, failed_props = validate_webdav_proppatch(
            set_props, remove_props, property_specs, is_collection=False
        )
        return ok_props, failed_props, {}

    def normalize_proppatch_props(
        self,
        set_props: Mapping[PropertyTag, str],
        remove_props: list[PropertyTag],
    ) -> tuple[dict[PropertyTag, str], list[PropertyTag]]:
        """Synchronize `CALDAV:calendar-timezone-id` into canonical `CALDAV:calendar-timezone` storage."""
        return normalize_calendar_timezone_props(set_props, remove_props)

    def get_response_headers(
        self,
        request: web.Request,
        meta: ResourceMeta,
    ) -> dict[str, str]:
        """Validate `CalDAV-Timezones` before conditional checks and emit `Vary` on calendar resources."""
        headers = super().get_response_headers(request, meta)
        if meta.content_type.split(";", 1)[0].strip().lower() == CALENDAR_CONTENT_TYPE:
            parse_caldav_timezones_header(request)
            existing_vary = headers.get(HttpHeader.VARY)
            headers[HttpHeader.VARY] = (
                f"{existing_vary}, {CALDAV_TIMEZONES_HEADER}"
                if existing_vary
                else CALDAV_TIMEZONES_HEADER
            )
        return headers

    async def transform_get_response(
        self,
        request: web.Request,
        path: ResourcePath,
        meta: ResourceMeta,
        headers: dict[str, str],
    ) -> bytes | None:
        """Apply RFC 7809 §3.1.3 `CalDAV-Timezones` header on calendar object `GET`/`HEAD`."""
        del meta, headers
        include_tz = parse_caldav_timezones_header(request)
        parent_kind = await self._store.get_collection_kind(path.collection_path)
        if parent_kind != CollectionKind.CALENDAR:
            return None
        res = await self._store.get_resource(path)
        if res is None:
            return None
        # Absent header follows INCLUDE_BY_DEFAULT: synthesize missing standard VTIMEZONEs for legacy clients.
        effective_include = True if include_tz is None else include_tz
        transformed = apply_caldav_timezones(
            res.ics_data, include_timezones=effective_include
        )
        if transformed == res.ics_data:
            return None
        return transformed.encode("utf-8")

    def max_resource_size_error(
        self,
        request: web.Request,
        path: ResourcePath,
        max_size: int,
    ) -> DavHttpError:
        """Return RFC 4791 §5.3.2.1 `403 <C:max-resource-size/>`."""
        del request, path, max_size
        return DavHttpError.from_dav_error(CALDAV, CalDavError.MAX_RESOURCE_SIZE)
