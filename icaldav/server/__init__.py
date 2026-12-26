"""Embeddable CalDAV/WebDAV server router, app factory, and auth configuration."""

from icaldav.server import asgi, auth, policy
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import CalDavRouter, create_app

__all__ = [
    "CalDavRouter",
    "HttpAuthConfig",
    "asgi",
    "auth",
    "create_app",
    "policy",
]
