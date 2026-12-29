"""Embeddable CalDAV/WebDAV server router, app factory, and auth configuration."""

from icaldav.engine.limits import CalendarLimits
from icaldav.server import auth, policy
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import (
    CalDavRouter,
    create_app,
    create_asgi_app,
    register_well_known_redirect,
)
from icaldav.webdav.server.asgi import AsgiApp
from icaldav.webdav.server.observers import MutationObserver

__all__ = [
    "AsgiApp",
    "CalDavRouter",
    "CalendarLimits",
    "HttpAuthConfig",
    "MutationObserver",
    "auth",
    "create_app",
    "create_asgi_app",
    "policy",
    "register_well_known_redirect",
]
