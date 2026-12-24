"""Modular clean-room invariant predicate packages for `tests/spec/`."""

from __future__ import annotations

from .acl import ACL_PREDICATES
from .calprop import CALPROP_PREDICATES
from .common import InvariantPredicate, is_strong_etag, is_valid_uri, is_weak_etag
from .copymove import COPYMOVE_PREDICATES
from .discovery import DISCOVERY_PREDICATES
from .freebusy import FREEBUSY_PREDICATES
from .lock import LOCK_PREDICATES
from .lock_enforcement import LOCK_ENFORCEMENT_PREDICATES
from .mkcol import MKCOL_PREDICATES
from .precond import PRECOND_PREDICATES
from .propfind import PROPFIND_PREDICATES
from .proppatch import PROPPATCH_PREDICATES
from .query import QUERY_PREDICATES
from .sync import SYNC_PREDICATES

__all__ = [
    "ACL_PREDICATES",
    "CALPROP_PREDICATES",
    "COPYMOVE_PREDICATES",
    "DISCOVERY_PREDICATES",
    "FREEBUSY_PREDICATES",
    "InvariantPredicate",
    "LOCK_ENFORCEMENT_PREDICATES",
    "LOCK_PREDICATES",
    "MKCOL_PREDICATES",
    "PRECOND_PREDICATES",
    "PROPFIND_PREDICATES",
    "PROPPATCH_PREDICATES",
    "QUERY_PREDICATES",
    "SYNC_PREDICATES",
    "is_strong_etag",
    "is_valid_uri",
    "is_weak_etag",
]
