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
