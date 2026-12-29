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


class PreferReturnMinimalEmptyResponseMode(StrEnum):
    """RFC 8144 §2.1 (MUST pick one of two): zero-propstat substitution under `return=minimal`.

    When omitting 404 `DAV:propstat` elements would leave a `DAV:response` with
    zero `DAV:propstat` elements, the server MUST substitute either:
    - `EMPTY_PROPSTAT_200`: `<DAV:propstat><DAV:prop/><DAV:status>HTTP/1.1 200 OK</DAV:status></DAV:propstat>`
    - `STATUS_200`: `<DAV:status>HTTP/1.1 200 OK</DAV:status>`
    - `EITHER`: permits either valid RFC 8144 §2.1 substitution.
    """

    EMPTY_PROPSTAT_200 = "EMPTY_PROPSTAT_200"
    STATUS_200 = "STATUS_200"
    EITHER = "EITHER"


class PreferReturnMinimalProppatchMode(StrEnum):
    """RFC 8144 §2.2 (SHOULD): status code when honoring `Prefer: return=minimal` on successful `PROPPATCH`.

    - `RETURN_204`: Honored successful `PROPPATCH` MUST return `204 No Content` with empty body.
    - `RETURN_200`: Honored successful `PROPPATCH` MUST return `200 OK` (zero-length body).
    - `EITHER`: Permits either `204` or `200` when honored.
    """

    RETURN_204 = "RETURN_204"
    RETURN_200 = "RETURN_200"
    EITHER = "EITHER"


class PreferHonorMode(StrEnum):
    """RFC 7240 §2 / RFC 8144 (SHOULD): whether the server honors `Prefer` preferences.

    - `HONOR`: Server MUST honor supported RFC 8144 preferences.
    - `MAY_IGNORE`: Server may ignore preferences (never claiming them in
      `Preference-Applied`), while conditional RFC 8144 MUSTs still apply if honored.
    """

    HONOR = "HONOR"
    MAY_IGNORE = "MAY_IGNORE"


class PreferenceAppliedHeaderMode(StrEnum):
    """RFC 7240 §3 (MAY/SHOULD): emitting `Preference-Applied` when a preference is honored.

    - `EMIT_WHEN_HONORED`: Server MUST emit `Preference-Applied` listing each honored preference.
    - `MAY_OMIT`: Server may omit `Preference-Applied`, or emit a valid header matching honored preferences.
    """

    EMIT_WHEN_HONORED = "EMIT_WHEN_HONORED"
    MAY_OMIT = "MAY_OMIT"
