"""Credential storage manager for icaldav CLI and client authentication.

Stores credentials locally in $XDG_CONFIG_HOME/icaldav/auth.json (defaulting to
~/.config/icaldav/auth.json) with strict owner-only
(0o600) permissions according to the XDG Base Directory specification.

RFC References:
  - RFC 7617: HTTP Basic Authentication.
  - RFC 6750: OAuth 2.0 Bearer Token Usage.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from icaldav.client.auth.models import AuthProfile

_LOGGER = logging.getLogger(__name__)

DEFAULT_AUTH_PATH = Path.home() / ".config" / "icaldav" / "auth.json"
_PROFILE_FIELDS = frozenset(f.name for f in fields(AuthProfile))


def _profile_from_dict(data: Any) -> AuthProfile:
    """Construct an AuthProfile from a JSON dict, ignoring unknown keys."""
    if not isinstance(data, dict):
        raise TypeError(f"Expected dict for AuthProfile, got {type(data).__name__}")
    return AuthProfile(**{k: v for k, v in data.items() if k in _PROFILE_FIELDS})


def _default_auth_path() -> Path:
    """Resolve the default auth.json path following XDG Base Directory rules."""
    xdg_config_home = os.environ.get("XDG_CONFIG_HOME")
    if xdg_config_home:
        xdg_path = Path(xdg_config_home)
        if xdg_path.is_absolute():
            return xdg_path / "icaldav" / "auth.json"
    return DEFAULT_AUTH_PATH


def _host_key(url: str) -> str:
    """Derive a normalized host lookup key from a server URL."""
    parsed = urlparse(url)
    return parsed.netloc or url.strip("/").lower()


def _is_default_host_match(url: str, profile: AuthProfile) -> bool:
    """Return True when a 'default' entry belongs to the requested target."""
    if _host_key(profile.server_url) != "default":
        return False
    stored = urlparse(profile.server_url)
    target = urlparse(url)
    if stored.netloc or target.netloc:
        return (
            stored.scheme.lower() == target.scheme.lower()
            and stored.netloc == target.netloc
        )
    return profile.server_url == "default" and url == "default"


class AuthStore:
    """Manages persistent credential storage following XDG Base Directory rules."""

    def __init__(self, config_path: Path | None = None) -> None:
        """Initialize AuthStore with a target configuration file path.

        Args:
            config_path: Custom configuration file path or None to use
                         $XDG_CONFIG_HOME/icaldav/auth.json (falling back to
                         DEFAULT_AUTH_PATH).
        """
        self.config_path = (
            config_path if config_path is not None else _default_auth_path()
        )

    def _ensure_dir(self) -> None:
        """Create parent directory if missing."""
        self.config_path.parent.mkdir(parents=True, exist_ok=True)

    def load_profiles(self) -> dict[str, AuthProfile]:
        """Load all credential profiles from auth.json."""
        if not self.config_path.exists():
            return {}
        try:
            raw_data = json.loads(self.config_path.read_text(encoding="utf-8"))
            if not isinstance(raw_data, dict):
                raise TypeError(
                    f"Expected dict in auth config, got {type(raw_data).__name__}"
                )
            return {host: _profile_from_dict(data) for host, data in raw_data.items()}
        except (json.JSONDecodeError, KeyError, TypeError) as err:
            _LOGGER.warning("Failed to parse auth config %s: %s", self.config_path, err)
            return {}

    def save_profile(self, profile: AuthProfile) -> AuthProfile:
        """Save an AuthProfile to auth.json with owner-only (0o600) permissions."""
        self._ensure_dir()
        profiles = self.load_profiles()

        host_key = _host_key(profile.server_url) or "default"
        profiles[host_key] = profile
        profiles["default"] = profile

        serialized = {k: asdict(v) for k, v in profiles.items()}
        fd = os.open(
            str(self.config_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
        )
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(serialized, f, indent=2)
        return profile

    def get_profile(self, url: str | None = None) -> AuthProfile | None:
        """Retrieve stored AuthProfile matching a URL, or the default when url is None."""
        profiles = self.load_profiles()
        if not profiles:
            return None

        if url is None:
            return profiles.get("default")

        if not url.strip():
            return None

        host_key = _host_key(url)
        if not host_key:
            return None

        profile = profiles.get(host_key)
        if profile is None:
            return None
        if host_key == "default" and not _is_default_host_match(url, profile):
            return None
        return profile

    def clear_credentials(self) -> bool:
        """Delete stored auth.json configuration file."""
        if self.config_path.exists():
            self.config_path.unlink()
            return True
        return False
