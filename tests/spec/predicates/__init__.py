"""Modular clean-room invariant predicate packages for `tests/spec/`."""

from __future__ import annotations

from .common import InvariantPredicate, is_strong_etag, is_valid_uri, is_weak_etag

__all__ = [
    "InvariantPredicate",
    "is_strong_etag",
    "is_valid_uri",
    "is_weak_etag",
]
