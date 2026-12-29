"""Clean-room RFC 4918 HTTP method policy modes."""

from __future__ import annotations

from enum import StrEnum


class CollectionPutMode(StrEnum):
    """RFC 4918 §9.7.2: server behavior for `PUT` targeting an existing collection.

    RFC 4918 §9.7.2 leaves `PUT` on existing collections undefined and notes it
    `MAY` be treated as an error (`405 Method Not Allowed`).
    - `REJECT_405`: Rejects `PUT` on an existing collection with `405`.
    - `MAY_ALLOW`: Permits `405` or any non-5xx server-defined response.
    """

    REJECT_405 = "REJECT_405"
    MAY_ALLOW = "MAY_ALLOW"


class OrdinaryNestedCollectionMode(StrEnum):
    """RFC 4918 §9.3.1: MKCOL inside an existing ordinary DAV:collection.

    - `ALLOW_201`: Requires `201 Created` with ordinary `DAV:collection` resourcetype.
    - `MAY_DISALLOW_403`: Permits either `201 Created` or `403 Forbidden`.
    """

    ALLOW_201 = "ALLOW_201"
    MAY_DISALLOW_403 = "MAY_DISALLOW_403"


class MkcolBodyMode(StrEnum):
    """RFC 4918 §9.3: handling non-empty request bodies on MKCOL.

    RFC 4918 §9.3 permits extension bodies (e.g. RFC 5689) while requiring
    `415 Unsupported Media Type` for unsupported entity types.
    - `REJECT_ALL_415`: Rejects any non-empty MKCOL request body with `415`.
    - `MAY_SUPPORT_BODY`: Permits either `201 Created` (supported extension) or `415`.
    """

    REJECT_ALL_415 = "REJECT_ALL_415"
    MAY_SUPPORT_BODY = "MAY_SUPPORT_BODY"


class ExtendedMkcolSuccessBodyMode(StrEnum):
    """RFC 5689 §3 (MAY): response body on a successful extended `MKCOL` (`201 Created`).

    RFC 5689 §3 permits returning an empty body (client assumes all properties
    were set) or an XML `<DAV:mkcol-response>` document with `200 OK` propstats.
    - `EMPTY_BODY`: `201 Created` MUST return an empty response body.
    - `MAY_RETURN_MKCOL_RESPONSE`: `201 Created` may return either an empty body
      or a valid `<DAV:mkcol-response>` with `200 OK` propstats.
    """

    EMPTY_BODY = "EMPTY_BODY"
    MAY_RETURN_MKCOL_RESPONSE = "MAY_RETURN_MKCOL_RESPONSE"


class ExtendedMkcolOmittedResourcetypeMode(StrEnum):
    """RFC 5689 §3: extended `MKCOL` with `<DAV:set>` omitting `DAV:resourcetype`.

    RFC 5689 §3 requires `DAV:resourcetype` to create a collection of a
    particular type, leaving omission for ordinary collections server-defined.
    - `ORDINARY_COLLECTION`: Omitting `DAV:resourcetype` MUST create an ordinary
      `DAV:collection` (`201 Created`).
    - `MAY_REQUIRE_RESOURCETYPE`: Server may create an ordinary `DAV:collection`
      (`201 Created`) or reject (`400`/`403`) without creating the collection.
    """

    ORDINARY_COLLECTION = "ORDINARY_COLLECTION"
    MAY_REQUIRE_RESOURCETYPE = "MAY_REQUIRE_RESOURCETYPE"
