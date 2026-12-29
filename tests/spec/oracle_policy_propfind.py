"""Clean-room RFC 4918 PROPFIND and Depth policy modes."""

from __future__ import annotations

from enum import StrEnum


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


class PropfindInfinityMode(StrEnum):
    """RFC 4918 §9.1/§9.1.1 (SHOULD/MAY): `PROPFIND` `Depth: infinity` on collections.

    RFC 4918 §9.1 states servers SHOULD support `Depth: infinity` (returning every
    member URL to any depth) and MAY disable it due to performance/security concerns.
    §9.1.1 states a server MAY reject `Depth: infinity` on collections with `403`,
    in which case it SHOULD include `<DAV:propfind-finite-depth/>`. Silent clamping
    to `Depth: 1` is not permitted.
    - `REJECT_403_FINITE_DEPTH`: Must return `403` with `<DAV:propfind-finite-depth/>`.
    - `ALLOW_INFINITY`: Must return `207` with all descendant member URLs.
    - `MAY_REJECT_403`: Permits either full recursive `207` or `403` (optional precondition tag).
    """

    REJECT_403_FINITE_DEPTH = "REJECT_403_FINITE_DEPTH"
    ALLOW_INFINITY = "ALLOW_INFINITY"
    MAY_REJECT_403 = "MAY_REJECT_403"


class PropfindOmittedDepthMode(StrEnum):
    """RFC 4918 §9.1 (SHOULD): handling `PROPFIND` on collections without a `Depth` header.

    RFC 4918 §9.1 states servers SHOULD treat a `PROPFIND` request without a `Depth`
    header as if `Depth: infinity` were included (coupled with `PropfindInfinityMode`).
    - `TREAT_AS_INFINITY`: Must match the server's `PropfindInfinityMode` outcome.
    - `MAY_DEFAULT_FINITE`: Permits finite default depth (`0` or `1` in `207`), full
      recursive `207`, or behavior matching `PropfindInfinityMode`.
    """

    TREAT_AS_INFINITY = "TREAT_AS_INFINITY"
    MAY_DEFAULT_FINITE = "MAY_DEFAULT_FINITE"


class QuotaInfiniteLimitMode(StrEnum):
    """RFC 4331 §2/§3 (MAY/RECOMMENDS): quota properties under infinite limits.

    RFC 4331 §3 states that if a resource has no quota enforced or unlimited
    storage, the server MAY choose not to return `DAV:quota-available-bytes`
    (404 Not Found in Multi-Status), although the specification RECOMMENDS
    returning some appropriate value. RFC 4331 §2 similarly exempts infinite
    limits from `DAV:propname` inclusion.
    - `OMIT_404`: Under infinite limits, quota properties return `404` and are
      omitted from `DAV:propname`.
    - `MAY_REPORT_VALUE`: Under infinite limits, quota properties may either
      return `404` or return valid base-10 non-negative integer values (`200`).
    """

    OMIT_404 = "OMIT_404"
    MAY_REPORT_VALUE = "MAY_REPORT_VALUE"


class QuotaAllpropMode(StrEnum):
    """RFC 4331 §2 (SHOULD NOT): quota properties in bare `DAV:allprop` requests.

    RFC 4331 §2 states that a `<DAV:allprop>` PROPFIND request SHOULD NOT
    return `DAV:quota-available-bytes` or `DAV:quota-used-bytes`.
    - `EXCLUDE`: Bare `DAV:allprop` MUST omit both quota properties.
    - `MAY_INCLUDE`: Bare `DAV:allprop` may omit or include quota properties.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


class AclAllpropMode(StrEnum):
    """RFC 3744 §5 (SHOULD NOT): whether PROPFIND DAV:allprop omits ACL live properties.

    RFC 3744 §5 states that PROPFIND allprop SHOULD NOT return the names and
    values of the access control properties defined in Section 5.
    - `EXCLUDE`: PROPFIND DAV:allprop MUST omit Section 5 ACL properties.
    - `MAY_INCLUDE`: PROPFIND DAV:allprop may include Section 5 ACL properties.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


class AddMemberAllpropMode(StrEnum):
    """RFC 5995 §3.2.1 (SHOULD NOT): `DAV:add-member` in bare `DAV:allprop` requests.

    RFC 5995 §3.2.1 states that a `PROPFIND/allprop` request SHOULD NOT return
    `DAV:add-member`.
    - `EXCLUDE`: Bare `DAV:allprop` MUST omit `DAV:add-member`.
    - `MAY_INCLUDE`: Bare `DAV:allprop` may omit or include `DAV:add-member`.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


class SupportedLivePropertySetAllpropMode(StrEnum):
    """RFC 3253 §3.11 / RFC 4918 §9.1 (SHOULD NOT): `DAV:supported-live-property-set` in bare `DAV:allprop`.

    DeltaV live properties such as `DAV:supported-live-property-set` SHOULD NOT
    be returned in bare `PROPFIND/allprop` requests.
    - `EXCLUDE`: Bare `DAV:allprop` MUST omit `DAV:supported-live-property-set`.
    - `MAY_INCLUDE`: Bare `DAV:allprop` may omit or include `DAV:supported-live-property-set`.
    """

    EXCLUDE = "EXCLUDE"
    MAY_INCLUDE = "MAY_INCLUDE"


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
