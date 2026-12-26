"""Embeddable CalDAV/WebDAV server router, app factory, and auth configuration."""

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import CalDavRouter, create_app

__all__ = [
    "CalDavRouter",
    "HttpAuthConfig",
    "create_app",
]
