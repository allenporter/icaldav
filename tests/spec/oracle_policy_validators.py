"""Clean-room RFC 4918 §8.6 cache-validator stability policy modes."""

from __future__ import annotations

from enum import StrEnum


class IdenticalPutEtagMode(StrEnum):
    """RFC 4918 §8.6 (SHOULD NOT): whether an in-place identical-byte PUT keeps ETag stable."""

    STABLE = "STABLE"
    MAY_ROTATE = "MAY_ROTATE"


class IdenticalPutLastModifiedMode(StrEnum):
    """RFC 4918 §8.6 (SHOULD NOT): whether an in-place identical-byte PUT keeps Last-Modified stable."""

    STABLE = "STABLE"
    MAY_ADVANCE = "MAY_ADVANCE"


class PutEtagMode(StrEnum):
    """RFC 4791 §5.3.4 (SHOULD): whether octet-equal PUT must return a strong ETag.

    Under `OMIT_ALLOWED`, both an omitted ETag (`None`) and a weak ETag (`W/"..."`)
    are permitted on an octet-equal PUT.
    """

    RETURN_STRONG = "RETURN_STRONG"
    OMIT_ALLOWED = "OMIT_ALLOWED"
