"""Embeddable CalDAV/WebDAV server router, app factory, and auth helpers."""

from icaldav.server.auth import (
    HttpAuthConfig,
    dict_basic_verifier,
    dict_bearer_verifier,
)
from icaldav.server.router import CalDavRouter, create_app

__all__ = [
    "CalDavRouter",
    "HttpAuthConfig",
    "create_app",
    "dict_basic_verifier",
    "dict_bearer_verifier",
]
