"""Self-contained WebDAV server router, auth config, policy contracts, and extension registries."""

from icaldav.webdav.server import asgi
from icaldav.webdav.server.asgi import AsgiApp
from icaldav.webdav.server.auth import (
    DigestAlgorithm,
    DigestAuthProvider,
    DigestHa1Lookup,
    HttpAuthConfig,
    dict_basic_verifier,
    dict_bearer_verifier,
    dict_digest_verifier,
)
from icaldav.webdav.server.http import DavHttpError
from icaldav.webdav.server.observers import MutationObserver
from icaldav.webdav.server.policy import (
    DefaultWebDavPolicy,
    WebDavExtensions,
    WebDavPolicy,
)
from icaldav.webdav.server.router import WebDavRouter, create_app, create_asgi_app

__all__ = [
    "AsgiApp",
    "DavHttpError",
    "DefaultWebDavPolicy",
    "DigestAlgorithm",
    "DigestAuthProvider",
    "DigestHa1Lookup",
    "HttpAuthConfig",
    "MutationObserver",
    "WebDavExtensions",
    "WebDavPolicy",
    "WebDavRouter",
    "asgi",
    "create_app",
    "create_asgi_app",
    "dict_basic_verifier",
    "dict_bearer_verifier",
    "dict_digest_verifier",
]
