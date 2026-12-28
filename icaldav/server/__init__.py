"""Embeddable CalDAV/WebDAV server router, app factory, and auth configuration."""

from icaldav.engine.limits import CalendarLimits
from icaldav.server import asgi, auth, policy
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import CalDavRouter, create_app
from icaldav.webdav.server.observers import MutationObserver

__all__ = [
    "CalDavRouter",
    "CalendarLimits",
    "HttpAuthConfig",
    "MutationObserver",
    "asgi",
    "auth",
    "create_app",
    "policy",
]
