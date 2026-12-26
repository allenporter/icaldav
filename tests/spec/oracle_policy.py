"""Clean-room Policy Mode enumerations and configuration for CalDAV/WebDAV specs.

Models genuine RFC-allowed server variations as explicit `StrEnum` modes
(mirroring `allenporter/ical/tests/spec/oracle_policy.py`), allowing the
reference oracle to verify multiple compliant server behaviors while
`ICALDAV_SERVER_POLICY` pins `icaldav`'s explicit server policy.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, fields, replace
from enum import StrEnum
from typing import Any


class IdenticalPutEtagMode(StrEnum):
    """RFC 4918 §8.6 (SHOULD NOT): whether an in-place identical-byte PUT keeps ETag stable."""

    STABLE = "STABLE"
    MAY_ROTATE = "MAY_ROTATE"


class PutEtagMode(StrEnum):
    """RFC 4791 §5.3.4 (SHOULD): whether octet-equal PUT must return a strong ETag.

    Under `OMIT_ALLOWED`, both an omitted ETag (`None`) and a weak ETag (`W/"..."`)
    are permitted on an octet-equal PUT.
    """

    RETURN_STRONG = "RETURN_STRONG"
    OMIT_ALLOWED = "OMIT_ALLOWED"


class FailedMutationSyncTokenMode(StrEnum):
    """RFC 6578: whether rejected writes (412/403/409) must leave DAV:sync-token unchanged."""

    UNCHANGED = "UNCHANGED"
    MAY_ADVANCE = "MAY_ADVANCE"


class SyncLevelMissingMode(StrEnum):
    """RFC 6578 §3.2/§3.3 vs Appendix A: handling sync-collection without <DAV:sync-level>.

    - `STRICT_REQUIRED`: missing `<DAV:sync-level>` always returns 400 Bad Request.
    - `APPENDIX_A_FALLBACK`: derives missing `<DAV:sync-level>` from `Depth: 1` (-> "1")
      or `Depth: infinity` (-> "infinite"); still returns 400 when `Depth` is "0"/absent
      or when `<DAV:sync-level>` IS present with `Depth != 0`.
    """

    STRICT_REQUIRED = "STRICT_REQUIRED"
    APPENDIX_A_FALLBACK = "APPENDIX_A_FALLBACK"


class SyncLevelInfiniteSupportMode(StrEnum):
    """RFC 6578 §3.3: whether the server supports `<DAV:sync-level>infinite</DAV:sync-level>`.

    RFC 6578 §3.3 notes that servers may not support infinite-depth collection sync.
    - `SUPPORTED`: `<DAV:sync-level>infinite</DAV:sync-level>` with `Depth: 0` returns 207.
    - `MAY_REJECT_UNSUPPORTED`: server may return 207 or reject with 400/403/409.
    """

    SUPPORTED = "SUPPORTED"
    MAY_REJECT_UNSUPPORTED = "MAY_REJECT_UNSUPPORTED"


class MultigetOutOfScopeMode(StrEnum):
    """RFC 4791 §7.9: handling out-of-scope hrefs in CALDAV:calendar-multiget.

    - `RETURN_404`: 207 Multi-Status with per-href `404 Not Found` (avoids cross-collection existence disclosure).
    - `RETURN_403`: 207 Multi-Status with per-href `403 Forbidden`.
    - `MAY_REJECT_TOP_LEVEL`: permits top-level `400`/`403` rejection (since out-of-scope hrefs violate a client MUST) or 207 with per-href `403`/`404`.
    """

    RETURN_404 = "RETURN_404"
    RETURN_403 = "RETURN_403"
    MAY_REJECT_TOP_LEVEL = "MAY_REJECT_TOP_LEVEL"


class NonStandardFilterSupportMode(StrEnum):
    """RFC 4791 §7.7: handling non-standard (X-*) names in CALDAV:filter.

    Standard iCalendar components, properties, and parameters MUST be evaluated
    (RFC 4791 §7.8). For non-standard names, servers MAY either:
    - `REJECT_UNSUPPORTED`: fail with 403/409 + `<D:error><C:supported-filter/>`.
    - `EVALUATE`: evaluate the non-standard filter target strictly.
    """

    REJECT_UNSUPPORTED = "REJECT_UNSUPPORTED"
    EVALUATE = "EVALUATE"


class MemberProppatchEtagMode(StrEnum):
    """RFC 4918 §8.6: whether dead-property-only PROPPATCH on a member changes its ETag.

    RFC 4918 §8.6 states a server SHOULD NOT change the ETag for a resource with
    an unchanged body and location.
    - `PRESERVE`: member ETag MUST remain unchanged after dead-property-only PROPPATCH.
    - `MAY_CHANGE`: member ETag may stay unchanged or rotate to a valid strong ETag
      (if it changes, RFC 6578 §3.5.1 unconditionally requires sync-collection to report it).
    """

    PRESERVE = "PRESERVE"
    MAY_CHANGE = "MAY_CHANGE"


class CopyDeadPropertiesMode(StrEnum):
    """RFC 4918 §9.8.2 & §9.8.4: dead property duplication on COPY (not MOVE).

    RFC 4918 §9.8.2 states dead properties SHOULD be duplicated on COPY (whereas
    MOVE §9.9.1 unconditionally requires dead properties to be moved and §9.9.3
    requires deleting an overwritten destination first).
    - `DUPLICATE`: on unmapped COPY (201), `dest_dead_props == src_dead_props`;
      on Overwrite:T COPY (204), every source dead property must be present on
      destination (pre-existing destination dead props may survive per §9.8.4).
    - `MAY_OMIT`: source dead properties may be omitted on COPY (on unmapped 201,
      `dest_dead_props` must be a subset of `src_dead_props`).
    """

    DUPLICATE = "DUPLICATE"
    MAY_OMIT = "MAY_OMIT"


class CollectionTransferErrorMode(StrEnum):
    """RFC 4918 §9.8.3 / §9.9.2 vs §10.2: rollback vs partial completion on descendant error.

    RFC 4918 §9.8.3 and §9.9.2 state servers SHOULD finish as much of the copy or
    move as possible after a descendant error, while §10.2 explicitly grants no
    atomicity guarantee. In both modes, subtree consistency and reporting failing
    descendant URLs in `207 Multi-Status` remain required.
    - `ATOMIC_ROLLBACK`: Leaves source and destination collections unchanged on any
      descendant failure (the permitted atomic alternative).
    - `MAY_PARTIAL_COMPLETE`: Allows either atomic rollback or partial transfer of
      unrelated non-failing members while skipping every failing member/subtree.
    """

    ATOMIC_ROLLBACK = "ATOMIC_ROLLBACK"
    MAY_PARTIAL_COMPLETE = "MAY_PARTIAL_COMPLETE"


class CopyDepthZeroOverwriteMode(StrEnum):
    """RFC 4918 §9.8.3 vs §9.8.4: destination membership on COPY Depth:0 Overwrite:T.

    RFC 4918 §9.8.3 states Depth:0 copies only the collection and its properties
    (not internal members), while §9.8.4 states overwriting a collection MUST leave
    destination membership equal to source membership. Neither mode permits merging
    source members into destination. Applies to membership only (dead properties
    remain governed by `CopyDeadPropertiesMode`).
    - `CLEAR_DEST_MEMBERS`: Clears existing destination members (destination ends empty).
    - `MAY_KEEP_DEST_MEMBERS`: Permits either clearing existing destination members
      or preserving the pre-existing destination members untouched.
    """

    CLEAR_DEST_MEMBERS = "CLEAR_DEST_MEMBERS"
    MAY_KEEP_DEST_MEMBERS = "MAY_KEEP_DEST_MEMBERS"


class CollectionTransferMultiStatusMode(StrEnum):
    """RFC 4918 §9.8.3 / §9.9.2 (SHOULD NOT): omitting 424/201/204 in COPY/MOVE 207 bodies.

    - `OMIT_424_AND_201_204`: `207 Multi-Status` responses MUST omit `424`, `201`, and `204`.
    - `MAY_INCLUDE_424_OR_201_204`: Permits including `424`, `201`, or `204` entries.
    """

    OMIT_424_AND_201_204 = "OMIT_424_AND_201_204"
    MAY_INCLUDE_424_OR_201_204 = "MAY_INCLUDE_424_OR_201_204"


class CollectionTransferLockedDescendantMode(StrEnum):
    """RFC 4918 §9.8.3/§9.9.2 vs §9.8.5/§9.9.4: locked descendant response code on COPY/MOVE.

    RFC 4918 §9.8.3/§9.9.2 require `207 Multi-Status` for non-Request-URI errors,
    while §9.8.5, §9.9.4, and §9.9.3+§9.6.1 permit direct `423 Locked`.
    - `MULTISTATUS_207`: Reports locked descendants via `207 Multi-Status`.
    - `MAY_DIRECT_423`: Permits either `207 Multi-Status` or direct `423 Locked`.
    """

    MULTISTATUS_207 = "MULTISTATUS_207"
    MAY_DIRECT_423 = "MAY_DIRECT_423"


class AclAllpropMode(StrEnum):
    """RFC 3744 §5 (SHOULD NOT): whether PROPFIND DAV:allprop omits ACL live properties.

    RFC 3744 §5 states that PROPFIND allprop SHOULD NOT return the names and
    values of the access control properties defined in Section 5.
    - `EXCLUDE`: PROPFIND DAV:allprop MUST omit Section 5 ACL properties.
    - `MAY_INCLUDE`: PROPFIND DAV:allprop may include Section 5 ACL properties.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


class AclDenySupportMode(StrEnum):
    """RFC 3744 §5.6.1/§5.6.3/§8.1.1: server support for `<DAV:deny>` ACEs and ordering.

    - `FULL_GRANT_DENY`: unrestricted mixed `<DAV:grant>` and `<DAV:deny>` ACEs.
    - `DENY_BEFORE_GRANT`: all non-inherited deny ACEs must precede grant ACEs (`DAV:deny-before-grant`).
    - `GRANT_ONLY`: deny ACEs are rejected with `403/409` + `<DAV:error><DAV:grant-only/></DAV:error>`.
    """

    FULL_GRANT_DENY = "FULL_GRANT_DENY"
    DENY_BEFORE_GRANT = "DENY_BEFORE_GRANT"
    GRANT_ONLY = "GRANT_ONLY"


class AclInvertSupportMode(StrEnum):
    """RFC 3744 §5.6.2/§8.1.1: server support for `<DAV:invert>` ACE principal matching.

    - `SUPPORT_INVERT`: `<DAV:invert>` ACEs are accepted and persisted.
    - `NO_INVERT`: `<DAV:invert>` ACEs are rejected with `403/409` + `<DAV:error><DAV:no-invert/></DAV:error>`.
    """

    SUPPORT_INVERT = "SUPPORT_INVERT"
    NO_INVERT = "NO_INVERT"


class AclDeniedExistenceMode(StrEnum):
    """RFC 3744 §3: status code when denied access may hide resource existence.

    - `RETURN_403`: Always return `403 Forbidden` with `<DAV:error><DAV:need-privileges/>`
      (except where unconditionally overridden, e.g. RFC 4791 §7.10 `free-busy-query` 404).
    - `MAY_RETURN_404`: May return `404 Not Found` instead of `403` when hiding existence.
    """

    RETURN_403 = "RETURN_403"
    MAY_RETURN_404 = "MAY_RETURN_404"


class UnauthenticatedDeniedMode(StrEnum):
    """RFC 3744 §1/§3: status code when an unauthenticated request is denied by ACL.

    - `FORBIDDEN_403`: Return `403 Forbidden` with `<DAV:error><DAV:need-privileges/>` (or 404 per `AclDeniedExistenceMode`).
    - `CHALLENGE_401`: Return `401 Unauthorized` to challenge for HTTP authentication credentials.
    """

    FORBIDDEN_403 = "FORBIDDEN_403"
    CHALLENGE_401 = "CHALLENGE_401"


class LockSharedSupportMode(StrEnum):
    """RFC 4918 §6.3: which write lock scopes a Class 2 resource supports.

    - `SUPPORT_SHARED`: Supports both exclusive and shared write locks (advertised in
      `DAV:supportedlock` and grants concurrent shared locks with distinct tokens).
    - `EXCLUSIVE_ONLY`: Supports only exclusive write locks (omits shared write lock
      from `DAV:supportedlock` and rejects shared lock requests).
    - `SHARED_ONLY`: Supports only shared write locks (omits exclusive write lock
      from `DAV:supportedlock`).
    """

    SUPPORT_SHARED = "SUPPORT_SHARED"
    EXCLUSIVE_ONLY = "EXCLUSIVE_ONLY"
    SHARED_ONLY = "SHARED_ONLY"


class LockUnmappedUrlMode(StrEnum):
    """RFC 4918 §7.3/§9.10.4 vs RFC 4791 §4.2(a)/§5.3.2: LOCK on an unmapped URL.

    - `CREATE_EMPTY_201`: Creates a locked empty non-collection resource (`201 Created`)
      that persists after `UNLOCK` (RFC 4918 recommended model for WebDAV collections).
    - `LOCK_NULL_RESOURCE`: Legacy RFC 2518 Lock-Null Resource (`MAY` per §7.3) that
      disappears when unlocked.
    - `REJECT_UNMAPPED`: Rejects `LOCK` on unmapped URLs (e.g., inside CalDAV calendar
      collections where RFC 4791 §4.2(a)/§5.3.2 forbids non-iCalendar empty resources).
    """

    CREATE_EMPTY_201 = "CREATE_EMPTY_201"
    LOCK_NULL_RESOURCE = "LOCK_NULL_RESOURCE"
    REJECT_UNMAPPED = "REJECT_UNMAPPED"


class LockDiscoveryOwnerMode(StrEnum):
    """RFC 4918 §15.8 (MAY): whether `PROPFIND DAV:lockdiscovery` exposes `<DAV:owner>`.

    Note: `LOCK` creation responses (§9.10.1, §14.17) unconditionally MUST preserve
    the client-supplied `<DAV:owner>` element. This mode applies only to `PROPFIND`
    `DAV:lockdiscovery` (and if `<DAV:owner>` is returned under `MAY_OMIT_OWNER`, it
    must still be Infoset-equal to the non-empty client value).
    """

    INCLUDE_OWNER = "INCLUDE_OWNER"
    MAY_OMIT_OWNER = "MAY_OMIT_OWNER"


class LockDiscoveryTokenMode(StrEnum):
    """RFC 4918 §6.5/§6.8 (MAY): whether `PROPFIND DAV:lockdiscovery` exposes `<DAV:locktoken>`.

    Note: `LOCK` creation responses (§9.10.1) unconditionally MUST return both the
    `Lock-Token` header and `<DAV:locktoken>` in the body. This mode applies only to
    `PROPFIND DAV:lockdiscovery`.
    """

    EXPOSE_LOCKTOKEN = "EXPOSE_LOCKTOKEN"
    MAY_OMIT_LOCKTOKEN = "MAY_OMIT_LOCKTOKEN"


class LockRootMode(StrEnum):
    """RFC 4918 §14.12 (SHOULD): whether `<DAV:activelock>` includes `<DAV:lockroot>`.

    - `INCLUDE_LOCKROOT`: Requires `<DAV:lockroot><DAV:href>...</DAV:href></DAV:lockroot>`.
    - `MAY_OMIT_LOCKROOT`: Permits omitting `<DAV:lockroot>` (validates it if present).
    """

    INCLUDE_LOCKROOT = "INCLUDE_LOCKROOT"
    MAY_OMIT_LOCKROOT = "MAY_OMIT_LOCKROOT"


class LockErrorConditionMode(StrEnum):
    """RFC 4918 §11.3/§16 (SHOULD): whether lock error responses include `<DAV:error>` XML.

    - `REQUIRE_XML_ERROR`: Expects `<DAV:error>` with the RFC 4918 precondition tag.
    - `MAY_OMIT_XML_ERROR`: Permits omitting `<DAV:error>`, but validates it if present.
    """

    REQUIRE_XML_ERROR = "REQUIRE_XML_ERROR"
    MAY_OMIT_XML_ERROR = "MAY_OMIT_XML_ERROR"


class UnlockNonCreatorMode(StrEnum):
    """RFC 4918 §6.4 / RFC 3744 §3.5: whether a non-creator with `DAV:unlock` may UNLOCK.

    - `CREATOR_OR_UNLOCK_PRIVILEGE`: Permits the lock creator or any principal granted
      `DAV:unlock` privilege to `UNLOCK` the resource.
    - `CREATOR_ONLY`: Permits only the lock creator to `UNLOCK`.
    """

    CREATOR_OR_UNLOCK_PRIVILEGE = "CREATOR_OR_UNLOCK_PRIVILEGE"
    CREATOR_ONLY = "CREATOR_ONLY"


class IfHeaderEtagComparisonMode(StrEnum):
    """RFC 4918 §10.4.4: entity-tag comparison function used in WebDAV `If` headers.

    RFC 4918 §10.4.4 states servers MUST use either the weak or the strong comparison
    function.
    - `STRONG`: Strong comparison (`W/"..."` weak ETags never match).
    - `WEAK`: Weak comparison (`W/"x"` matches `"x"` and `W/"x"`).
    """

    STRONG = "STRONG"
    WEAK = "WEAK"


class CollectionLockConflictMode(StrEnum):
    """RFC 4918 §9.10.3 vs §7.4: response format for Depth:infinity LOCK hitting a locked descendant.

    In all modes, the LOCK MUST fail atomically without creating any partial lock.
    - `MULTISTATUS_207_WITH_424`: `207 Multi-Status` containing the conflicting descendant
      (`423`/`403`) and Request-URI (`424 Failed Dependency`, `SHOULD` per §9.10.3).
    - `MULTISTATUS_207_MAY_OMIT_424`: `207 Multi-Status` containing the conflicting descendant;
      Request-URI `424` is optional (validated if present).
    - `DIRECT_423`: Direct `423 Locked` (matching §7.4) with optional `<DAV:no-conflicting-lock>`.
    """

    MULTISTATUS_207_WITH_424 = "MULTISTATUS_207_WITH_424"
    MULTISTATUS_207_MAY_OMIT_424 = "MULTISTATUS_207_MAY_OMIT_424"
    DIRECT_423 = "DIRECT_423"


class DeleteLockedDescendantMode(StrEnum):
    """RFC 4918 §9.6.1: response format for DELETE on a collection with a locked descendant.

    In all modes, neither the collection nor the locked descendant may be deleted.
    - `DIRECT_423`: Direct `423 Locked` with `<DAV:lock-token-submitted>`.
    - `MULTISTATUS_207`: `207 Multi-Status` reporting the locked descendant with `423`.
    """

    DIRECT_423 = "DIRECT_423"
    MULTISTATUS_207 = "MULTISTATUS_207"


class NestedSharedLockMode(StrEnum):
    """RFC 4918 §6.2/§7.5: nested collection/member shared-lock satisfaction on member edits.

    When one principal holds a `Depth: infinity` shared lock on `/cal/` and another
    holds a `Depth: 0` shared lock on `/cal/ev.ics`, RFC 4918 does not explicitly
    state whether the member's own shared token alone satisfies an in-place content edit:
    - `REQUIRE_COVERING_SCOPE`: Requires a caller-owned shared lock covering the
      enclosing lock's root and depth.
    - `MAY_USE_DIRECT_SHARED_LOCK`: Accepts either a covering caller-owned shared
      lock or the caller's direct shared lock on the modified target resource.
    """

    REQUIRE_COVERING_SCOPE = "REQUIRE_COVERING_SCOPE"
    MAY_USE_DIRECT_SHARED_LOCK = "MAY_USE_DIRECT_SHARED_LOCK"


class MoveOverwriteDestLockMode(StrEnum):
    """RFC 4918 §7.6 vs §9.9.3/§6.1 #8: destination direct lock on MOVE Overwrite:T.

    - `PRESERVE_DEST_LOCK`: Preserves the destination lock and places the moved resource
      in its scope (per §7.6).
    - `MAY_DELETE_DEST_LOCK`: Permits either preserving the destination lock (§7.6) or
      deleting it as part of the implicit destination DELETE (§9.9.3/§6.1 #8).
    """

    PRESERVE_DEST_LOCK = "PRESERVE_DEST_LOCK"
    MAY_DELETE_DEST_LOCK = "MAY_DELETE_DEST_LOCK"


class NestedCollectionMode(StrEnum):
    """RFC 4918 §9.3.1 / RFC 4791 §8.5.2 (MAY): MKCOL inside an existing calendar collection.

    - `DISALLOWED_403`: Rejects nested collection creation with `403 Forbidden`.
    - `MAY_ALLOW_201`: Permits either `201 Created` or `403 Forbidden`.
    """

    DISALLOWED_403 = "DISALLOWED_403"
    MAY_ALLOW_201 = "MAY_ALLOW_201"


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


class WellKnownAuthMode(StrEnum):
    """RFC 6764 §5 (MAY): whether `/.well-known/caldav` may require authentication.

    RFC 6764 §5 allows servers to return `401 Unauthorized` to unauthenticated
    requests on `/.well-known/caldav` and issue the redirect only after auth.
    - `MAY_REQUIRE_AUTH`: Unauthenticated requests may return `401` (with
      `WWW-Authenticate`) or a redirect; authenticated requests MUST redirect.
    - `ALLOW_UNAUTHENTICATED`: Unauthenticated requests MUST return a redirect.
    """

    MAY_REQUIRE_AUTH = "MAY_REQUIRE_AUTH"
    ALLOW_UNAUTHENTICATED = "ALLOW_UNAUTHENTICATED"


class CalendarHomeSetAllpropMode(StrEnum):
    """RFC 4791 §6.2.1 (SHOULD NOT): whether bare `PROPFIND DAV:allprop` omits `CALDAV:calendar-home-set`.

    - `EXCLUDE`: Bare `PROPFIND DAV:allprop` MUST omit `CALDAV:calendar-home-set`.
    - `MAY_INCLUDE`: Bare `PROPFIND DAV:allprop` may include `CALDAV:calendar-home-set`.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


class FreeBusyCoalesceMode(StrEnum):
    """RFC 4791 §7.10 (SHOULD / SHOULD NOT): coalescing same-FBTYPE busy periods.

    - `COALESCE`: Overlapping, adjacent, or duplicate busy periods of the same
      `FBTYPE` MUST be coalesced into minimal disjoint intervals.
    - `MAY_NOT_COALESCE`: Permits uncoalesced or duplicate same-`FBTYPE` periods
      as long as the merged union of busy intervals per `FBTYPE` matches.
    """

    COALESCE = "COALESCE"
    MAY_NOT_COALESCE = "MAY_NOT_COALESCE"


class FreeBusyOpenTimeRangeMode(StrEnum):
    """RFC 4791 §7.10 / §9.9: handling open-ended `<CALDAV:time-range>` in free-busy-query.

    RFC 4791 §9.9 allows single-attribute open-ended ranges (`-infinity`/`+infinity`),
    while `VFREEBUSY` is bounded and §7.10 postcondition permits rejecting unbounded
    ranges (`403`/`409`/`507` with `DAV:number-of-matches-within-limits`).
    - `MAY_REJECT_OPEN_ENDED`: Permits `400`, `403`/`409`/`507` (with
      `DAV:number-of-matches-within-limits`), or `200` with a valid `VFREEBUSY`.
    - `REJECT_UNBOUNDED_POSTCONDITION`: Requires `403`, `409`, or `507` with
      `DAV:number-of-matches-within-limits`.
    """

    MAY_REJECT_OPEN_ENDED = "MAY_REJECT_OPEN_ENDED"
    REJECT_UNBOUNDED_POSTCONDITION = "REJECT_UNBOUNDED_POSTCONDITION"


class PropnameRestrictedPropMode(StrEnum):
    """RFC 4918 §9.1 (MAY): handling restricted properties in `DAV:propname`.

    RFC 4918 §9.1 states that in `allprop` and `propname` requests, if a principal
    does not have the right to know whether a property exists, it MAY be silently
    excluded from the response.
    - `OMIT_RESTRICTED`: Restricted properties MUST be omitted from all propstats.
    - `MAY_RETURN_403`: Restricted properties MUST NOT appear in `200`, and may be
      omitted or returned in a `403` propstat with an empty element.
    """

    OMIT_RESTRICTED = "OMIT_RESTRICTED"
    MAY_RETURN_403 = "MAY_RETURN_403"


class CopyCreationdateMode(StrEnum):
    """RFC 4918 §15.1: whether unmapped COPY (201) re-initializes `DAV:creationdate`.

    RFC 4918 §15.1 states `DAV:creationdate` is normally re-initialized when a
    resource is created with a COPY (scoped to unmapped 201 because §9.8.4 permits
    either delete-then-create or in-place overwrite on `Overwrite: T`).
    - `REINITIALIZE`: Destination `DAV:creationdate` MUST be strictly newer than source.
    - `MAY_PRESERVE_SOURCE`: Permits either re-initializing or copying source `DAV:creationdate`.
    """

    REINITIALIZE = "REINITIALIZE"
    MAY_PRESERVE_SOURCE = "MAY_PRESERVE_SOURCE"


class MoveCreationdateMode(StrEnum):
    """RFC 4918 §15.1 (SHOULD): whether MOVE keeps `DAV:creationdate`.

    - `PRESERVE`: Destination `DAV:creationdate` MUST match source's prior value.
    - `MAY_CHANGE`: Permits either preserving or changing `DAV:creationdate` on MOVE.
    """

    PRESERVE = "PRESERVE"
    MAY_CHANGE = "MAY_CHANGE"


class CalPropAllpropMode(StrEnum):
    """RFC 4791 §5.2.1–§5.2.5 & §7.5.1 (SHOULD NOT): CalDAV live properties in bare `DAV:allprop`.

    RFC 4791 §5.2.1–§5.2.5 and §7.5.1 state that `CALDAV:calendar-description`,
    `CALDAV:calendar-timezone`, `CALDAV:supported-calendar-component-set`,
    `CALDAV:supported-calendar-data`, `CALDAV:max-resource-size`, and
    `CALDAV:supported-collation-set` (on calendar collections and calendar object
    resources) SHOULD NOT be returned by a bare `PROPFIND DAV:allprop` request.
    - `EXCLUDE`: Bare `PROPFIND DAV:allprop` MUST omit these CalDAV properties.
    - `MAY_INCLUDE`: Bare `PROPFIND DAV:allprop` may include these CalDAV properties.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


class CalendarDescriptionProtectionMode(StrEnum):
    """RFC 4791 §5.2.1 (MAY): whether `CALDAV:calendar-description` may be protected.

    RFC 4791 §5.2.1 states that if defined, `CALDAV:calendar-description` MAY be protected.
    - `WRITABLE`: `PROPPATCH` set/remove of `CALDAV:calendar-description` MUST succeed (`200`).
    - `MAY_BE_PROTECTED`: `PROPPATCH` may succeed (`200`) or reject modification with
      `403` and `<DAV:cannot-modify-protected-property/>`.
    """

    WRITABLE = "WRITABLE"
    MAY_BE_PROTECTED = "MAY_BE_PROTECTED"


class OrdinaryCollectionReportMode(StrEnum):
    """RFC 4791 §7.2 (MAY) & RFC 6578 §3.2: whether calendaring/sync reports run on ordinary collections.

    - `REJECT_UNSUPPORTED`: Ordinary collections (including root `/`, `/principals/`,
      and mapped principal resources) reject `CALDAV:calendar-query`,
      `CALDAV:calendar-multiget`, and `DAV:sync-collection` with `403` and
      `<DAV:error><DAV:supported-report/></DAV:error>`.
    - `MAY_SUPPORT_ORDINARY`: Permits either `207 Multi-Status` (considering only
      calendar object resources in targeted calendar collections per §7.2) or `403`
      with `<DAV:error><DAV:supported-report/></DAV:error>`.
    """

    REJECT_UNSUPPORTED = "REJECT_UNSUPPORTED"
    MAY_SUPPORT_ORDINARY = "MAY_SUPPORT_ORDINARY"


class PrincipalPropsAllpropMode(StrEnum):
    """RFC 3744 §4 (SHOULD NOT): whether bare `PROPFIND DAV:allprop` omits `DAV:principal-URL`.

    RFC 3744 §4 states that the name and value of Section 4 principal properties
    (including `DAV:principal-URL`) SHOULD NOT be returned by a `PROPFIND allprop`
    request.
    - `EXCLUDE`: Bare `PROPFIND DAV:allprop` MUST omit `DAV:principal-URL`.
    - `MAY_INCLUDE`: Bare `PROPFIND DAV:allprop` may include `DAV:principal-URL`.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


class PrincipalGroupPropsAllpropMode(StrEnum):
    """RFC 3744 §4 (SHOULD NOT): whether bare `PROPFIND DAV:allprop` omits §4.1/§4.3/§4.4 properties.

    Covers `DAV:alternate-URI-set`, `DAV:group-member-set`, and `DAV:group-membership`.
    Split from `PrincipalPropsAllpropMode` while `DAV:principal-URL` remains included in
    `allprop` on `main`.
    - `EXCLUDE`: Bare `PROPFIND DAV:allprop` MUST omit all three properties.
    - `MAY_INCLUDE`: Bare `PROPFIND DAV:allprop` may include them.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


class NonGroupMemberSetMode(StrEnum):
    """RFC 3744 §4.3: `DAV:group-member-set` response on a non-group principal.

    RFC 3744 §4.3 defines `DAV:group-member-set` as a property of a group principal
    and (unlike §4.1, §4.2, and §4.4) does not declare it REQUIRED on all principals.
    - `EMPTY_ON_NON_GROUP`: Non-group principals return `200` with an empty
      `<DAV:group-member-set/>` (does not distinguish an empty group from a non-group).
    - `MAY_OMIT_ON_NON_GROUP`: Non-group principals may return `200` with an empty
      `<DAV:group-member-set/>` or `404` propstat.
    """

    EMPTY_ON_NON_GROUP = "EMPTY_ON_NON_GROUP"
    MAY_OMIT_ON_NON_GROUP = "MAY_OMIT_ON_NON_GROUP"


class AclPrincipalPropSetPrivilegeMode(StrEnum):
    """RFC 3744 §3.6 & Appendix B vs §12.2: `DAV:read-acl` gating on `DAV:acl-principal-prop-set`.

    Appendix B specifies `<DAV:read>` for `REPORT` (while §3.6 mentions `PROPFIND`
    for `DAV:read-acl`), whereas `DAV:acl-principal-prop-set` discloses principal URLs
    present in `DAV:acl`.
    - `REQUIRE_READ_ACL`: Request-URI requires both `DAV:read` and `DAV:read-acl`.
    - `MAY_ALLOW_READ_ONLY`: Permits either requiring `DAV:read-acl` (`403`) or
      allowing `DAV:read` without `DAV:read-acl` (`207`).
    """

    REQUIRE_READ_ACL = "REQUIRE_READ_ACL"
    MAY_ALLOW_READ_ONLY = "MAY_ALLOW_READ_ONLY"


class AclPrincipalPropSetPropertyPrincipalMode(StrEnum):
    """RFC 3744 §9.2: whether `DAV:acl-principal-prop-set` includes `DAV:property` ACEs.

    RFC 3744 §9.2 prose states the report returns principals identified by http(s)
    URLs or by a `DAV:property` principal, whereas its Marshalling MUST mentions
    http(s) URLs listed in `DAV:principal`.
    - `INCLUDE_PROPERTY_PRINCIPALS`: Includes resolved `DAV:property` ACE principals.
    - `MAY_EXCLUDE_PROPERTY_PRINCIPALS`: Permits either including or omitting
      `DAV:property` ACE principals while still requiring `DAV:href` ACE principals.
    """

    INCLUDE_PROPERTY_PRINCIPALS = "INCLUDE_PROPERTY_PRINCIPALS"
    MAY_EXCLUDE_PROPERTY_PRINCIPALS = "MAY_EXCLUDE_PROPERTY_PRINCIPALS"


class PrincipalSearchMatchingMode(StrEnum):
    """RFC 3744 §9.4: server `DAV:principal-property-search` string matching semantics.

    RFC 3744 §9.4 leaves exact vs substring vs prefix matching and case-sensitivity
    to the server implementation, noting caseless substring matching as the preferred
    default when unconstrained by an underlying user management repository.
    - `CASELESS_SUBSTRING`: Case-insensitive Unicode substring matching is required.
    - `MAY_USE_CUSTOM_MATCHING`: Exact case-sensitive full matches still succeed, while
      substring or different-case queries may match or return empty.
    """

    CASELESS_SUBSTRING = "CASELESS_SUBSTRING"
    MAY_USE_CUSTOM_MATCHING = "MAY_USE_CUSTOM_MATCHING"


@dataclass(frozen=True)
class PolicyConfig:
    """Explicit policy configuration for CalDAV/WebDAV spec verification."""

    identical_put_etag_mode: IdenticalPutEtagMode = IdenticalPutEtagMode.STABLE
    put_etag_mode: PutEtagMode = PutEtagMode.RETURN_STRONG
    failed_mutation_sync_token_mode: FailedMutationSyncTokenMode = (
        FailedMutationSyncTokenMode.UNCHANGED
    )
    sync_level_missing_mode: SyncLevelMissingMode = SyncLevelMissingMode.STRICT_REQUIRED
    sync_level_infinite_support_mode: SyncLevelInfiniteSupportMode = (
        SyncLevelInfiniteSupportMode.SUPPORTED
    )
    multiget_out_of_scope_mode: MultigetOutOfScopeMode = (
        MultigetOutOfScopeMode.RETURN_404
    )
    non_standard_filter_support_mode: NonStandardFilterSupportMode = (
        NonStandardFilterSupportMode.REJECT_UNSUPPORTED
    )
    member_proppatch_etag_mode: MemberProppatchEtagMode = (
        MemberProppatchEtagMode.PRESERVE
    )
    copy_dead_properties_mode: CopyDeadPropertiesMode = CopyDeadPropertiesMode.DUPLICATE
    collection_transfer_error_mode: CollectionTransferErrorMode = (
        CollectionTransferErrorMode.ATOMIC_ROLLBACK
    )
    copy_depth_zero_overwrite_mode: CopyDepthZeroOverwriteMode = (
        CopyDepthZeroOverwriteMode.CLEAR_DEST_MEMBERS
    )
    collection_transfer_multistatus_mode: CollectionTransferMultiStatusMode = (
        CollectionTransferMultiStatusMode.OMIT_424_AND_201_204
    )
    collection_transfer_locked_descendant_mode: CollectionTransferLockedDescendantMode = CollectionTransferLockedDescendantMode.MULTISTATUS_207
    acl_allprop_mode: AclAllpropMode = AclAllpropMode.EXCLUDE
    acl_deny_support_mode: AclDenySupportMode = AclDenySupportMode.FULL_GRANT_DENY
    acl_invert_support_mode: AclInvertSupportMode = AclInvertSupportMode.SUPPORT_INVERT
    acl_denied_existence_mode: AclDeniedExistenceMode = (
        AclDeniedExistenceMode.RETURN_403
    )
    unauthenticated_denied_mode: UnauthenticatedDeniedMode = (
        UnauthenticatedDeniedMode.FORBIDDEN_403
    )
    lock_shared_support_mode: LockSharedSupportMode = (
        LockSharedSupportMode.SUPPORT_SHARED
    )
    lock_unmapped_url_mode: LockUnmappedUrlMode = LockUnmappedUrlMode.REJECT_UNMAPPED
    lock_discovery_owner_mode: LockDiscoveryOwnerMode = (
        LockDiscoveryOwnerMode.INCLUDE_OWNER
    )
    lock_discovery_token_mode: LockDiscoveryTokenMode = (
        LockDiscoveryTokenMode.EXPOSE_LOCKTOKEN
    )
    lock_root_mode: LockRootMode = LockRootMode.INCLUDE_LOCKROOT
    lock_error_condition_mode: LockErrorConditionMode = (
        LockErrorConditionMode.REQUIRE_XML_ERROR
    )
    unlock_non_creator_mode: UnlockNonCreatorMode = (
        UnlockNonCreatorMode.CREATOR_OR_UNLOCK_PRIVILEGE
    )
    if_header_etag_comparison_mode: IfHeaderEtagComparisonMode = (
        IfHeaderEtagComparisonMode.STRONG
    )
    collection_lock_conflict_mode: CollectionLockConflictMode = (
        CollectionLockConflictMode.MULTISTATUS_207_WITH_424
    )
    delete_locked_descendant_mode: DeleteLockedDescendantMode = (
        DeleteLockedDescendantMode.DIRECT_423
    )
    nested_shared_lock_mode: NestedSharedLockMode = (
        NestedSharedLockMode.REQUIRE_COVERING_SCOPE
    )
    move_overwrite_dest_lock_mode: MoveOverwriteDestLockMode = (
        MoveOverwriteDestLockMode.PRESERVE_DEST_LOCK
    )
    nested_collection_mode: NestedCollectionMode = NestedCollectionMode.DISALLOWED_403
    ordinary_nested_collection_mode: OrdinaryNestedCollectionMode = (
        OrdinaryNestedCollectionMode.ALLOW_201
    )
    mkcol_body_mode: MkcolBodyMode = MkcolBodyMode.REJECT_ALL_415
    well_known_auth_mode: WellKnownAuthMode = WellKnownAuthMode.MAY_REQUIRE_AUTH
    calendar_home_set_allprop_mode: CalendarHomeSetAllpropMode = (
        CalendarHomeSetAllpropMode.EXCLUDE
    )
    free_busy_coalesce_mode: FreeBusyCoalesceMode = FreeBusyCoalesceMode.COALESCE
    free_busy_open_time_range_mode: FreeBusyOpenTimeRangeMode = (
        FreeBusyOpenTimeRangeMode.MAY_REJECT_OPEN_ENDED
    )
    propname_restricted_prop_mode: PropnameRestrictedPropMode = (
        PropnameRestrictedPropMode.OMIT_RESTRICTED
    )
    copy_creationdate_mode: CopyCreationdateMode = CopyCreationdateMode.REINITIALIZE
    move_creationdate_mode: MoveCreationdateMode = MoveCreationdateMode.PRESERVE
    calprop_allprop_mode: CalPropAllpropMode = CalPropAllpropMode.EXCLUDE
    calendar_description_protection_mode: CalendarDescriptionProtectionMode = (
        CalendarDescriptionProtectionMode.WRITABLE
    )
    ordinary_collection_report_mode: OrdinaryCollectionReportMode = (
        OrdinaryCollectionReportMode.REJECT_UNSUPPORTED
    )
    principal_props_allprop_mode: PrincipalPropsAllpropMode = (
        PrincipalPropsAllpropMode.MAY_INCLUDE
    )
    principal_group_props_allprop_mode: PrincipalGroupPropsAllpropMode = (
        PrincipalGroupPropsAllpropMode.EXCLUDE
    )
    non_group_member_set_mode: NonGroupMemberSetMode = (
        NonGroupMemberSetMode.EMPTY_ON_NON_GROUP
    )
    acl_principal_prop_set_privilege_mode: AclPrincipalPropSetPrivilegeMode = (
        AclPrincipalPropSetPrivilegeMode.REQUIRE_READ_ACL
    )
    acl_principal_prop_set_property_principal_mode: AclPrincipalPropSetPropertyPrincipalMode = AclPrincipalPropSetPropertyPrincipalMode.INCLUDE_PROPERTY_PRINCIPALS
    principal_search_matching_mode: PrincipalSearchMatchingMode = (
        PrincipalSearchMatchingMode.CASELESS_SUBSTRING
    )
    caldav_precondition_statuses: frozenset[int] = frozenset({403, 409})


_MODE_ENUM_BY_FIELD: dict[str, type[StrEnum]] = {
    f.name: type(f.default)
    for f in fields(PolicyConfig)
    if isinstance(f.default, StrEnum)
}


ICALDAV_SERVER_POLICY = PolicyConfig()

# Named profiles for third-party servers that make different RFC-compliant choices.
# Only empirically verified deviations from `ICALDAV_SERVER_POLICY` belong here.
SERVER_POLICY_PROFILES: dict[str, PolicyConfig] = {
    "icaldav": ICALDAV_SERVER_POLICY,
    "radicale": PolicyConfig(
        # Verified against Radicale 3.9.4 via `script/check-live-server --suite spec`.
        sync_level_missing_mode=SyncLevelMissingMode.APPENDIX_A_FALLBACK,
        non_standard_filter_support_mode=NonStandardFilterSupportMode.EVALUATE,
    ),
}


def policy_from_modes(
    modes: dict[str, str] | None = None,
    *,
    base: PolicyConfig = ICALDAV_SERVER_POLICY,
) -> PolicyConfig:
    """Build a `PolicyConfig` from a mode mapping layered on `base`."""
    if not modes:
        return base
    kwargs: dict[str, Any] = {}
    for mode_id, opt_id in modes.items():
        enum_cls = _MODE_ENUM_BY_FIELD.get(mode_id)
        if enum_cls is None:
            raise ValueError(f"Unknown policy mode {mode_id!r}")
        try:
            kwargs[mode_id] = enum_cls(opt_id)
        except ValueError as err:
            valid = [e.value for e in enum_cls]
            raise ValueError(
                f"Invalid option {opt_id!r} for policy mode {mode_id!r}; "
                f"expected one of {valid}"
            ) from err
    return replace(base, **kwargs)


def parse_policy_mode_overrides(items: Sequence[str]) -> dict[str, str]:
    """Parse `MODE=OPTION` strings into a validated, duplicate-free mapping."""
    modes: dict[str, str] = {}
    for raw in items:
        if "," in raw:
            raise ValueError(
                f"Invalid policy mode override {raw!r}; pass one 'MODE=OPTION' per item"
            )
        if "=" not in raw:
            raise ValueError(
                f"Invalid policy mode override {raw!r}; expected 'MODE=OPTION'"
            )
        key, value = raw.split("=", 1)
        mode_id = key.strip()
        opt_id = value.strip()
        if not mode_id or not opt_id:
            raise ValueError(
                f"Invalid policy mode override {raw!r}; expected non-empty 'MODE=OPTION'"
            )
        if mode_id in modes:
            raise ValueError(f"Duplicate policy mode override {mode_id!r}")
        modes[mode_id] = opt_id
    return modes


def parse_policy_modes_csv(raw: str) -> dict[str, str]:
    """Parse a comma-separated `MODE=OPTION,...` env var without skipping empty items."""
    return parse_policy_mode_overrides(raw.split(","))


def resolve_policy_profile(
    profile: str | None = None,
    modes: dict[str, str] | None = None,
) -> PolicyConfig:
    """Resolve a named server policy profile with optional mode overrides."""
    if profile is None:
        base = ICALDAV_SERVER_POLICY
    elif profile in SERVER_POLICY_PROFILES:
        base = SERVER_POLICY_PROFILES[profile]
    else:
        valid = sorted(SERVER_POLICY_PROFILES)
        raise ValueError(
            f"Unknown server policy profile {profile!r}; expected one of {valid}"
        )
    return policy_from_modes(modes, base=base)


def single_axis_policies(
    base: PolicyConfig = ICALDAV_SERVER_POLICY,
) -> list[PolicyConfig]:
    """Return `base` plus one config per non-base option across every `StrEnum` axis."""
    policies: list[PolicyConfig] = [base]
    for mode_id, enum_cls in _MODE_ENUM_BY_FIELD.items():
        base_val = getattr(base, mode_id)
        policies.extend(
            replace(base, **{mode_id: option})
            for option in enum_cls
            if option != base_val
        )
    return policies
