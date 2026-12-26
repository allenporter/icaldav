"""CalDAV admission policy, stream validation, and WebDAV extension wiring."""

from __future__ import annotations

import re
from collections.abc import AsyncGenerator, AsyncIterator, Mapping

from aiohttp import web

from icaldav.engine.property_specs import DEFAULT_SUPPORTED_COMPONENTS
from icaldav.engine.proppatch import (
    COLLECTION_ONLY_CALDAV_PROPERTIES,
    validate_calendar_collection_props,
    validate_proppatch_properties,
)
from icaldav.engine.validation import extract_calendar_uid, validate_calendar_object
from icaldav.protocol import CALDAV, CALENDAR_CONTENT_TYPE, CalDavError, CalDavProp
from icaldav.server.collections import has_calendar_ancestor, has_child_collections
from icaldav.store.types import CalDavCollectionMeta, CalendarStore, CollectionKind
from icaldav.webdav.engine.property_specs import PropertySpec
from icaldav.webdav.protocol import Depth, HttpHeader
from icaldav.webdav.server.http import DavHttpError
from icaldav.webdav.server.policy import ProppatchResult, WebDavPolicy
from icaldav.webdav.server.streams import maybe_aclose
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
)
from icaldav.xml.proppatch import parse_supported_calendar_component_set

_HTTP_TOKEN = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_PARAM_VALUE = rf'(?:{_HTTP_TOKEN}|"(?:[^"\\]|\\.)*")'
_MEDIA_TYPE_RE = re.compile(
    rf"^({_HTTP_TOKEN}/{_HTTP_TOKEN})((?:\s*;\s*{_HTTP_TOKEN}={_PARAM_VALUE})*)\Z"
)
_PARAM_RE = re.compile(rf"\s*;\s*({_HTTP_TOKEN})=({_PARAM_VALUE})")
_ALLOWED_CHARSETS = frozenset({"utf-8", "us-ascii", "ascii"})
_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)


def _extract_content_type_charsets(params_text: str) -> list[str] | None:
    charsets: list[str] = []
    for param_match in _PARAM_RE.finditer(params_text):
        name = param_match.group(1).lower()
        if name.startswith("charset*"):
            return None
        if name != "charset":
            continue
        raw_val = param_match.group(2)
        if raw_val.startswith('"'):
            raw_val = re.sub(r"\\(.)", r"\1", raw_val[1:-1])
        charsets.append(raw_val.lower())
    return charsets


def parse_calendar_content_type_value(raw: str) -> str | None:
    """Return the validated charset for a single `text/calendar` media type string, or `None`."""
    match = _MEDIA_TYPE_RE.match(raw.strip())
    if match is None or match.group(1).lower() != CALENDAR_CONTENT_TYPE:
        return None
    charsets = _extract_content_type_charsets(match.group(2))
    if charsets is None:
        return None
    if not charsets:
        return "utf-8"
    if len(charsets) != 1 or charsets[0] not in _ALLOWED_CHARSETS:
        return None
    return charsets[0]


def parse_calendar_content_type(request: web.Request) -> str | None:
    """Return the validated charset for a single `text/calendar` Content-Type, or `None`."""
    headers = request.headers.getall(HttpHeader.CONTENT_TYPE, [])
    if len(headers) != 1:
        return None
    return parse_calendar_content_type_value(headers[0])


def _calendar_location_not_ok_error() -> DavHttpError:
    return DavHttpError.from_dav_error(
        CALDAV, CalDavError.CALENDAR_COLLECTION_LOCATION_OK, status=403
    )


class CalDavPolicy(WebDavPolicy):
    """CalDAV admission and pre-commit stream validation policy for `WebDavRouter`."""

    def __init__(
        self,
        store: CalendarStore,
        *,
        max_resource_size: int | None,
    ) -> None:
        self._store = store
        self._max_resource_size = max_resource_size

    @property
    def allow_propfind_infinity(self) -> bool:
        """Clamp `PROPFIND Depth: infinity` to depth 1 per CalDAV convention."""
        return True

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
        parent_kind = await self._store.get_collection_kind(path.collection_path)
        if parent_kind == CollectionKind.COLLECTION:
            return
        if parent_kind != CollectionKind.CALENDAR:
            raise DavHttpError(403, "Forbidden: Target is not a calendar collection")
        if parse_calendar_content_type(request) is None:
            raise DavHttpError.from_dav_error(
                CALDAV, CalDavError.SUPPORTED_CALENDAR_DATA
            )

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
        validation = validate_calendar_object(ics_data)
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
        charset = parse_calendar_content_type(request)

        async def _validate() -> AsyncGenerator[bytes]:
            parent_kind = await self._store.get_collection_kind(path.collection_path)
            if parent_kind == CollectionKind.COLLECTION:
                async for chunk in stream:
                    if chunk:
                        yield chunk
                return
            if parent_kind != CollectionKind.CALENDAR:
                raise DavHttpError(
                    403, "Forbidden: Target is not a calendar collection"
                )
            if charset is None:
                raise DavHttpError.from_dav_error(
                    CALDAV, CalDavError.SUPPORTED_CALENDAR_DATA
                )
            body = b"".join([chunk async for chunk in stream if chunk])
            uid = await self._validate_calendar_bytes(path, body, charset)
            await self._check_uid_conflict(
                path, uid, existing_target_present=(existing is not None)
            )
            yield body

        return _validate()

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
        parent = CollectionPath(path=path.canonical.rsplit("/", 1)[0] or "/")
        if parent.canonical != "/" and await has_calendar_ancestor(self._store, parent):
            raise DavHttpError(
                403, "Forbidden: Parent collection cannot accept collection members"
            )

    def _location_error(
        self, src_kind: CollectionKind | None, message: str
    ) -> DavHttpError:
        if src_kind == CollectionKind.CALENDAR:
            return _calendar_location_not_ok_error()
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
        dst_parent = CollectionPath(path=dst_str.rsplit("/", 1)[0] or "/")
        if dst_parent.canonical != "/":
            parent_kind = await self._store.get_collection_kind(dst_parent)
            if parent_kind is None:
                if src_kind == CollectionKind.CALENDAR:
                    raise _calendar_location_not_ok_error()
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
                src_path, dst_path, src_meta, dst_meta, is_move=False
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
                src_path, dst_path, src_meta, dst_meta, is_move=True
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
        del request, property_specs
        if is_collection and isinstance(path, CollectionPath):
            coll_kind = await self._store.get_collection_kind(path)
            if coll_kind != CollectionKind.COLLECTION:
                return validate_calendar_collection_props(
                    dict(set_props), list(remove_props)
                )
        ok_props, failed_props = validate_proppatch_properties(
            dict(set_props),
            list(remove_props),
            extra_protected=COLLECTION_ONLY_CALDAV_PROPERTIES,
        )
        return ok_props, failed_props, {}

    def max_resource_size_error(
        self,
        request: web.Request,
        path: ResourcePath,
        max_size: int,
    ) -> DavHttpError:
        """Return RFC 4791 §5.3.2.1 `403 <C:max-resource-size/>`."""
        del request, path, max_size
        return DavHttpError.from_dav_error(CALDAV, CalDavError.MAX_RESOURCE_SIZE)
