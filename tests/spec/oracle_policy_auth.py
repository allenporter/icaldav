"""Clean-room RFC 7616 HTTP Digest Authentication policy modes."""

from __future__ import annotations

from enum import StrEnum


class DigestUriMismatchStatusMode(StrEnum):
    """RFC 7616 §3.4.6 (MUST reject / SHOULD 400): status when `uri` disagrees with Request-Line.

    RFC 7616 §3.4.6 states the server MUST assure that the resource designated by
    the `uri` parameter matches the Request-Line, and SHOULD return `400 Bad Request`
    if they do not.
    - `RETURN_400`: Mismatched `uri` MUST return `400 Bad Request`.
    - `MAY_RETURN_401`: Mismatched `uri` may return `400` or `401` (with a valid
      non-stale Digest challenge).
    """

    RETURN_400 = "RETURN_400"
    MAY_RETURN_401 = "MAY_RETURN_401"


class DigestUserhashMode(StrEnum):
    """RFC 7616 §3.3 / §3.4.4 (OPTIONAL / SHOULD): `userhash=true` username hashing support.

    RFC 7616 §3.4.4 states servers SHOULD set `userhash=true` in `WWW-Authenticate`
    and accept hashed usernames `H(unq(username) ":" unq(realm))`.
    - `ADVERTISE_AND_ACCEPT`: Challenges MUST advertise `userhash=true` and accept
      valid hashed-username `Authorization` requests.
    - `MAY_OMIT_USERHASH`: Server may omit `userhash` (or send `userhash=false`) and
      reject `userhash=true` requests; if it advertises `userhash=true`, hashed
      requests MUST be accepted.
    """

    ADVERTISE_AND_ACCEPT = "ADVERTISE_AND_ACCEPT"
    MAY_OMIT_USERHASH = "MAY_OMIT_USERHASH"


class DigestAuthInfoMode(StrEnum):
    """RFC 7616 §3.5 (MAY): `Authentication-Info` response header on authenticated responses.

    RFC 7616 §3.5 permits servers to emit `Authentication-Info` with `rspauth`,
    `qop`, `cnonce`, `nc`, and optional `nextnonce`. Whenever emitted, all §3.5
    quoting, `nc`, and `rspauth` digest rules unconditionally apply.
    - `EMIT_AUTH_INFO`: Authenticated responses MUST include `Authentication-Info`
      with `qop`, `rspauth`, `cnonce`, and `nc` matching the request.
    - `MAY_OMIT`: Authenticated responses may omit `Authentication-Info`, or include
      a valid `Authentication-Info` header.
    """

    EMIT_AUTH_INFO = "EMIT_AUTH_INFO"
    MAY_OMIT = "MAY_OMIT"


class DigestCharsetChallengeMode(StrEnum):
    """RFC 7616 §3.3 / §4 (OPTIONAL / SHOULD): `charset=UTF-8` in `WWW-Authenticate: Digest`.

    RFC 7616 §4 states servers SHOULD include `charset=UTF-8` (case-insensitive) to
    indicate UTF-8 + NFC encoding. Whenever `charset` is present, its value MUST be
    `UTF-8` regardless of policy mode.
    - `REQUIRE_UTF8`: Challenges MUST include `charset=UTF-8` (case-insensitive).
    - `MAY_OMIT`: Challenges may omit `charset`, or include `charset=UTF-8`.
    """

    REQUIRE_UTF8 = "REQUIRE_UTF8"
    MAY_OMIT = "MAY_OMIT"
