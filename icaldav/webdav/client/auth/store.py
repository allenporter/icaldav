"""Credential storage manager for icaldav CLI and client authentication.

Stores credentials locally in $XDG_CONFIG_HOME/icaldav/auth.json (defaulting to
~/.config/icaldav/auth.json) with strict owner-only
(0o600) permissions according to the XDG Base Directory specification.

RFC References:
  - RFC 7617: HTTP Basic Authentication.
  - RFC 6750: OAuth 2.0 Bearer Token Usage.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sys
import tempfile
from dataclasses import asdict, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from icaldav.webdav.client.auth.models import AuthProfile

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


def _normalize_netloc(netloc: str, scheme: str = "") -> str:
    """Lowercase the host portion of a URL netloc, preserving userinfo case and stripping default ports."""
    userinfo, sep, hostport = netloc.rpartition("@")
    lower_hp = hostport.lower()
    scheme_lower = scheme.lower()
    if scheme_lower == "https" and lower_hp.endswith(":443"):
        lower_hp = lower_hp[:-4]
    elif scheme_lower == "http" and lower_hp.endswith(":80"):
        lower_hp = lower_hp[:-3]
    return f"{userinfo}{sep}{lower_hp}"


def _host_key(url: str) -> str:
    """Derive a legacy normalized host lookup key from a server URL."""
    parsed = urlparse(url)
    return _normalize_netloc(parsed.netloc, parsed.scheme) or url.strip("/").lower()


def _origin_key(url: str) -> str:
    """Derive a scheme-aware origin key (`scheme://netloc`) or normalized host key."""
    parsed = urlparse(url)
    netloc = _normalize_netloc(parsed.netloc, parsed.scheme)
    if parsed.scheme and netloc:
        return f"{parsed.scheme.lower()}://{netloc}"
    return netloc or url.strip("/").lower()


def _same_origin(first_url: str, second_url: str) -> bool:
    """Return True when two URLs share normalized scheme and netloc."""
    first = urlparse(first_url)
    second = urlparse(second_url)
    if first.netloc or second.netloc:
        return first.scheme.lower() == second.scheme.lower() and _normalize_netloc(
            first.netloc, first.scheme
        ) == _normalize_netloc(second.netloc, second.scheme)
    return False


def _is_default_host_match(url: str, profile: AuthProfile) -> bool:
    """Return True when a 'default' entry belongs to the requested target."""
    if _origin_key(profile.server_url) != "default":
        return False
    return _same_origin(profile.server_url, url) or (
        profile.server_url == "default" and url == "default"
    )


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    """Write JSON atomically to path with owner-only (0o600) permissions."""
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    tmp_path = Path(tmp_name)
    replaced = False
    try:
        try:
            if sys.platform != "win32":
                os.fchmod(fd, 0o600)
            with open(fd, "w", encoding="utf-8", closefd=False) as f:
                json.dump(data, f, indent=2)
                f.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, path)
        replaced = True
    finally:
        if not replaced:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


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
        """Create parent directory with owner-only permissions (0o700) if missing."""
        self.config_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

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

    def save_profile(
        self, profile: AuthProfile, *, set_default: bool = False
    ) -> AuthProfile:
        """Save an AuthProfile atomically to auth.json with 0o600 permissions.

        Replaces `self.config_path` via a same-directory temp file and
        `os.replace` so existing files with looser permissions are tightened
        to `0o600` and symlink paths are replaced rather than followed on
        write. `load_profiles` still follows symlinks when reading prior
        entries.

        Updates the `"default"` profile only when no default exists, when
        `set_default=True`, or when the existing default shares the same
        origin (scheme and netloc). Scheme-less entries resolving to `"default"`
        (e.g. `""` or `"default"`) share the `"default"` slot, while full URLs
        are keyed by normalized origin (`scheme://netloc`).
        """
        self._ensure_dir()
        profiles = self.load_profiles()

        existing_default = profiles.get("default")
        origin_key = _origin_key(profile.server_url) or "default"
        profiles[origin_key] = profile
        if (
            set_default
            or existing_default is None
            or _same_origin(existing_default.server_url, profile.server_url)
        ):
            profiles["default"] = profile

        serialized = {k: asdict(v) for k, v in profiles.items()}
        _write_json_atomic(self.config_path, serialized)
        return profile

    def _match_key(self, profiles: dict[str, AuthProfile], url: str) -> str | None:
        origin_key = _origin_key(url)
        if not origin_key:
            return None
        key: str | None = origin_key if origin_key in profiles else None
        if key is None:
            legacy_key = _host_key(url)
            if legacy_key and legacy_key != origin_key and legacy_key in profiles:
                key = legacy_key
        if key is None:
            return None
        profile = profiles[key]
        if origin_key == "default" and not _is_default_host_match(url, profile):
            return None
        parsed = urlparse(url)
        if (parsed.scheme or parsed.netloc) and not _same_origin(
            profile.server_url, url
        ):
            return None
        return key

    def get_profile(self, url: str | None = None) -> AuthProfile | None:
        """Retrieve stored AuthProfile matching a URL, or the default when url is None."""
        profiles = self.load_profiles()
        if not profiles:
            return None
        if url is None:
            return profiles.get("default")
        if not url.strip():
            return None
        key = self._match_key(profiles, url)
        return profiles[key] if key is not None else None

    def remove_profile(self, url: str) -> bool:
        """Remove stored profile(s) matching `url`, leaving other profiles intact.

        Returns True if a matching profile was removed, False otherwise. Unlinks
        `auth.json` when removing the last remaining profile.
        """
        if not url.strip():
            return False
        profiles = self.load_profiles()
        if not profiles:
            return False
        removed = False
        while (matched_key := self._match_key(profiles, url)) is not None:
            del profiles[matched_key]
            removed = True
        default_profile = profiles.get("default")
        if default_profile is not None and (
            _same_origin(default_profile.server_url, url)
            or _is_default_host_match(url, default_profile)
        ):
            del profiles["default"]
            removed = True
        if not removed:
            return False
        if not profiles:
            self.config_path.unlink(missing_ok=True)
            return True
        serialized = {k: asdict(v) for k, v in profiles.items()}
        _write_json_atomic(self.config_path, serialized)
        return True

    def clear_credentials(self) -> bool:
        """Delete stored auth.json configuration file."""
        if self.config_path.exists():
            self.config_path.unlink()
            return True
        return False
