"""Unit tests for AuthStore credential manager."""

import builtins
import errno
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from icaldav.webdav.client.auth import DEFAULT_AUTH_PATH, AuthProfile, AuthStore


def test_auth_store_save_and_retrieve(tmp_path: Path) -> None:
    """Test saving AuthProfile objects and retrieving them by host match or None."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    # 1. Default path fallback check
    with patch.dict(os.environ):
        os.environ.pop("XDG_CONFIG_HOME", None)
        default_store = AuthStore()
        assert default_store.config_path == DEFAULT_AUTH_PATH

    # 2. Initially empty
    profile = auth_store.get_profile("https://caldav.fastmail.com/work")
    assert profile is None

    # 3. Save basic profile
    p1 = AuthProfile(
        server_url="https://caldav.fastmail.com",
        username="alice@example.com",
        password="secretpassword",
    )
    assert p1.auth_type == "basic"

    saved_p1 = auth_store.save_profile(p1)
    assert saved_p1.username == "alice@example.com"

    # 4. Retrieve matching host
    profile = auth_store.get_profile("https://caldav.fastmail.com/calendars/user")
    assert profile is not None
    assert profile.username == "alice@example.com"
    assert profile.password == "secretpassword"
    assert profile.token is None
    assert profile.auth_type == "basic"

    # 5. Default profile retrieval when url is omitted
    profile = auth_store.get_profile()
    assert profile is not None
    assert profile.username == "alice@example.com"

    # 5b. Unrelated host must never fall back to the default profile
    assert auth_store.get_profile("https://evil.example.com/calendars") is None

    # 6. File permissions check (owner read/write 0o600)
    mode = oct(config_file.stat().st_mode & 0o777)
    assert mode == "0o600"

    # 7. Save Bearer token profile using save_profile
    p2 = AuthProfile(
        server_url="https://apidata.googleusercontent.com/caldav/v2/",
        token="ya29.testtoken123",
    )
    assert p2.auth_type == "bearer"

    auth_store.save_profile(p2)
    profile = auth_store.get_profile("https://apidata.googleusercontent.com/caldav/v2/")
    assert profile is not None
    assert profile.username is None
    assert profile.token == "ya29.testtoken123"
    assert profile.auth_type == "bearer"

    # 8. Clear credentials
    assert auth_store.clear_credentials() is True
    assert config_file.exists() is False

    # 9. Clear credentials when file already deleted returns False
    assert auth_store.clear_credentials() is False


def test_auth_store_corrupted_json(tmp_path: Path) -> None:
    """Test loading profiles from corrupted or non-dict auth.json returns empty dict gracefully."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    config_file.write_text("{ invalid json payload }", encoding="utf-8")
    assert auth_store.load_profiles() == {}

    config_file.write_text("[]", encoding="utf-8")
    assert auth_store.load_profiles() == {}

    config_file.write_text('{"example.com": "not-a-dict"}', encoding="utf-8")
    assert auth_store.load_profiles() == {}


def test_auth_store_unknown_and_missing_keys(tmp_path: Path) -> None:
    """Test loading auth.json tolerates unknown extra keys and omitted optional keys."""
    config_file = tmp_path / "auth.json"
    config_file.write_text(
        json.dumps(
            {
                "caldav.example.com": {
                    "server_url": "https://caldav.example.com",
                    "username": "alice",
                    "future_field": "ignored",
                }
            }
        ),
        encoding="utf-8",
    )
    auth_store = AuthStore(config_file)

    profile = auth_store.get_profile("https://caldav.example.com/calendars/")
    assert profile is not None
    assert profile.server_url == "https://caldav.example.com"
    assert profile.username == "alice"
    assert profile.password is None
    assert profile.token is None


def test_auth_store_empty_url(tmp_path: Path) -> None:
    """Test saving profile with empty server_url falls back to default key."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    p = AuthProfile(server_url="", username="bob")
    auth_store.save_profile(p)
    retrieved = auth_store.get_profile()
    assert retrieved is not None
    assert retrieved.username == "bob"


def test_auth_profile_oauth_type() -> None:
    """Test AuthProfile returns 'oauth' auth_type when refresh_token is set."""
    profile = AuthProfile(
        server_url="https://apidata.googleusercontent.com/caldav/v2/",
        token="ya29.access_token_here",
        client_id="test-client-id",
        client_secret="test-client-secret",
        refresh_token="1//refresh_token_here",
        token_uri="https://oauth2.googleapis.com/token",
        token_expires_at=9999999999.0,
    )
    assert profile.auth_type == "oauth"
    assert profile.is_token_expired is False


def test_auth_profile_oauth_expired() -> None:
    """Test is_token_expired returns True for expired OAuth tokens."""
    profile = AuthProfile(
        server_url="https://example.com",
        token="expired_token",
        refresh_token="refresh",
        token_expires_at=0.0,  # epoch = long expired
    )
    assert profile.is_token_expired is True


def test_auth_store_oauth_profile_persistence(tmp_path: Path) -> None:
    """Test saving and loading AuthProfile with OAuth fields."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    profile = AuthProfile(
        server_url="https://apidata.googleusercontent.com/caldav/v2/",
        token="ya29.test_access_token",
        client_id="123456.apps.googleusercontent.com",
        client_secret="GOCSPX-secret",
        refresh_token="1//refresh_token",
        token_uri="https://oauth2.googleapis.com/token",
        token_expires_at=1700000000.0,
    )
    auth_store.save_profile(profile)

    loaded = auth_store.get_profile(
        "https://apidata.googleusercontent.com/caldav/v2/user@gmail.com/events"
    )
    assert loaded is not None
    assert loaded.auth_type == "oauth"
    assert loaded.client_id == "123456.apps.googleusercontent.com"
    assert loaded.client_secret == "GOCSPX-secret"
    assert loaded.refresh_token == "1//refresh_token"
    assert loaded.token_uri == "https://oauth2.googleapis.com/token"
    assert loaded.token_expires_at == 1700000000.0
    assert loaded.token == "ya29.test_access_token"


@pytest.mark.parametrize(
    "url",
    [
        "https://other.example.com/calendars",
        "http://other.example.com",
        "https://default/calendars",
        "https://default:443/calendars",
        "https://user@default/calendars",
        "https://user:pass@default/calendars",
        "//default/calendars",
        "",
        "   ",
        "///",
    ],
)
def test_auth_store_no_cross_host_default_fallback(tmp_path: Path, url: str) -> None:
    """Test get_profile never leaks a stored default profile to unrelated or empty URLs."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)
    auth_store.save_profile(
        AuthProfile(
            server_url="https://caldav.fastmail.com",
            username="alice@example.com",
            password="secret",
        )
    )

    assert auth_store.get_profile(url) is None


@pytest.mark.parametrize(
    "url",
    [
        "https://default/calendars",
        "http://default/calendars",
        "//default/calendars",
        "///default///",
        "/default/",
        "DEFAULT",
        "https://other.example.com/calendars",
    ],
)
def test_auth_store_default_sentinel_does_not_leak_to_host(
    tmp_path: Path, url: str
) -> None:
    """Test a bare 'default' sentinel profile matches only bare 'default' or None."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)
    auth_store.save_profile(
        AuthProfile(server_url="default", username="cli-user", password="secret")
    )

    assert auth_store.get_profile(url) is None
    matched = auth_store.get_profile("default")
    assert matched is not None
    assert matched.username == "cli-user"
    default_profile = auth_store.get_profile()
    assert default_profile is not None
    assert default_profile.username == "cli-user"


@pytest.mark.parametrize(
    "url",
    [
        "http://default/calendars",
        "//default/calendars",
        "caldav://default/calendars",
        "default",
    ],
)
def test_auth_store_explicit_default_host_matches_only_scheme_and_netloc(
    tmp_path: Path, url: str
) -> None:
    """Test https://default matches only that scheme and netloc, not downgrades or sentinel."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)
    auth_store.save_profile(
        AuthProfile(server_url="https://default", username="host-user", password="pw")
    )

    matched = auth_store.get_profile("https://default/calendars")
    assert matched is not None
    assert matched.username == "host-user"
    assert auth_store.get_profile(url) is None


@pytest.mark.parametrize(
    "entry",
    [
        {"server_url": "https://other.example.com", "username": "legacy"},
        {"username": "legacy"},
    ],
)
def test_auth_store_legacy_default_only_entry_does_not_leak(
    tmp_path: Path, entry: dict[str, str]
) -> None:
    """Test legacy auth.json containing only a 'default' entry never leaks to URLs."""
    config_file = tmp_path / "auth.json"
    config_file.write_text(json.dumps({"default": entry}), encoding="utf-8")
    auth_store = AuthStore(config_file)

    assert auth_store.get_profile("https://evil.example.com/calendars") is None
    assert auth_store.get_profile("https://default/calendars") is None
    assert auth_store.get_profile("default") is None
    default_profile = auth_store.get_profile()
    assert default_profile is not None
    assert default_profile.username == "legacy"


def test_auth_store_respects_xdg_config_home(tmp_path: Path) -> None:
    """Test AuthStore resolves config_path dynamically from absolute XDG_CONFIG_HOME."""
    xdg_dir = tmp_path / "custom-config"
    with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg_dir)}):
        store = AuthStore()
        expected_path = xdg_dir / "icaldav" / "auth.json"
        assert store.config_path == expected_path
        store.save_profile(
            AuthProfile(server_url="https://caldav.example.com", username="alice")
        )
        assert expected_path.exists()

    second_xdg_dir = tmp_path / "other-config"
    with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(second_xdg_dir)}):
        assert AuthStore().config_path == second_xdg_dir / "icaldav" / "auth.json"

    explicit_path = tmp_path / "explicit.json"
    assert AuthStore(explicit_path).config_path == explicit_path


@pytest.mark.parametrize(
    "xdg_value", [None, "", "   ", "relative/config", "~/.config", " /abs/path"]
)
def test_auth_store_ignores_unset_or_invalid_xdg_config_home(
    xdg_value: str | None,
) -> None:
    """Test AuthStore falls back to DEFAULT_AUTH_PATH when XDG_CONFIG_HOME is invalid."""
    with patch.dict(os.environ):
        if xdg_value is None:
            os.environ.pop("XDG_CONFIG_HOME", None)
        else:
            os.environ["XDG_CONFIG_HOME"] = xdg_value
        assert AuthStore().config_path == DEFAULT_AUTH_PATH


def test_auth_store_preserves_default_profile_across_hosts(tmp_path: Path) -> None:
    """Test saving a secondary host preserves 'default' unless set_default=True."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    p1 = AuthProfile(
        server_url="https://primary.example.com", username="alice", password="pw1"
    )
    p2 = AuthProfile(
        server_url="https://secondary.example.com", username="bob", password="pw2"
    )
    p3 = AuthProfile(
        server_url="https://tertiary.example.com", username="carol", password="pw3"
    )

    auth_store.save_profile(p1)
    auth_store.save_profile(p2)
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert set(raw) == {
        "https://primary.example.com",
        "https://secondary.example.com",
        "default",
    }
    assert raw["default"]["password"] == "pw1"
    assert raw["https://secondary.example.com"]["password"] == "pw2"
    default_profile = auth_store.get_profile()
    assert default_profile is not None
    assert default_profile.username == "alice"

    auth_store.save_profile(p3, set_default=True)
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert set(raw) == {
        "https://primary.example.com",
        "https://secondary.example.com",
        "https://tertiary.example.com",
        "default",
    }
    assert raw["https://primary.example.com"]["password"] == "pw1"
    assert raw["https://secondary.example.com"]["password"] == "pw2"
    assert raw["https://tertiary.example.com"]["password"] == "pw3"
    assert raw["default"]["password"] == "pw3"
    default_profile = auth_store.get_profile()
    assert default_profile is not None
    assert default_profile.username == "carol"


def test_auth_store_refreshes_default_on_same_origin_update(tmp_path: Path) -> None:
    """Test updating the default origin refreshes 'default' without scheme downgrade."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    auth_store.save_profile(
        AuthProfile(
            server_url="https://primary.example.com", username="alice", password="old"
        )
    )
    auth_store.save_profile(
        AuthProfile(
            server_url="https://primary.example.com/calendars",
            username="alice",
            password="new",
        )
    )
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert raw["default"]["password"] == "new"
    assert raw["https://primary.example.com"]["password"] == "new"

    # Different scheme must not downgrade or clobber the stored HTTPS entry.
    auth_store.save_profile(
        AuthProfile(
            server_url="http://primary.example.com", username="alice", password="plain"
        )
    )
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert raw["default"]["server_url"] == "https://primary.example.com/calendars"
    assert raw["default"]["password"] == "new"
    assert raw["https://primary.example.com"]["password"] == "new"
    assert raw["http://primary.example.com"]["password"] == "plain"


def test_auth_store_does_not_overwrite_legacy_default_entry(tmp_path: Path) -> None:
    """Test saving a host profile does not clobber a pre-existing legacy 'default'."""
    config_file = tmp_path / "auth.json"
    config_file.write_text(
        json.dumps({"default": {"username": "legacy"}}), encoding="utf-8"
    )
    auth_store = AuthStore(config_file)

    auth_store.save_profile(
        AuthProfile(server_url="https://caldav.example.com", username="alice")
    )
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert raw["default"]["username"] == "legacy"
    assert raw["default"]["server_url"] == ""
    assert raw["https://caldav.example.com"]["username"] == "alice"


@pytest.mark.parametrize("default_url", ["", "default"])
def test_auth_store_default_key_collision(tmp_path: Path, default_url: str) -> None:
    """Test scheme-less default_url shares the 'default' slot."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    auth_store.save_profile(
        AuthProfile(server_url="https://primary.example.com", username="primary")
    )
    auth_store.save_profile(AuthProfile(server_url=default_url, username="colliding"))
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert raw["default"]["username"] == "colliding"
    assert raw["https://primary.example.com"]["username"] == "primary"

    auth_store.save_profile(
        AuthProfile(server_url="https://other.example.com", username="other"),
        set_default=True,
    )
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert raw["default"]["username"] == "other"


@pytest.mark.parametrize("default_url", ["https://default", "https://DEFAULT"])
def test_auth_store_https_default_host_isolated_from_default_slot(
    tmp_path: Path, default_url: str
) -> None:
    """Origin-keyed https://default does not collide with the 'default' slot."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    auth_store.save_profile(AuthProfile(server_url=default_url, username="colliding"))
    auth_store.save_profile(
        AuthProfile(server_url="https://other.example.com", username="other"),
        set_default=True,
    )
    found = auth_store.get_profile("https://default/calendars")
    assert found is not None
    assert found.username == "colliding"


@pytest.mark.parametrize(
    ("saved_url", "expected_key", "lookup_url", "update_url"),
    [
        (
            "https://CalDAV.Example.COM:8443/cal",
            "https://caldav.example.com:8443",
            "HTTPS://caldav.example.com:8443/other",
            "HTTPS://caldav.example.com:8443/updated",
        ),
        (
            "https://[2001:DB8::1]:8443/cal",
            "https://[2001:db8::1]:8443",
            "HTTPS://[2001:db8::1]:8443/other",
            "HTTPS://[2001:db8::1]:8443/updated",
        ),
    ],
)
def test_auth_store_lowercases_host_key_and_same_origin(
    tmp_path: Path,
    saved_url: str,
    expected_key: str,
    lookup_url: str,
    update_url: str,
) -> None:
    """Test AuthStore lowercases host keys and matches origins case-insensitively."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    auth_store.save_profile(
        AuthProfile(server_url=saved_url, username="alice", password="old")
    )
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert set(raw) == {expected_key, "default"}

    matched = auth_store.get_profile(lookup_url)
    assert matched is not None
    assert matched.username == "alice"

    auth_store.save_profile(
        AuthProfile(server_url=update_url, username="alice", password="new")
    )
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert raw["default"]["password"] == "new"
    assert raw[expected_key]["password"] == "new"


def test_auth_store_preserves_userinfo_case_in_host_key(tmp_path: Path) -> None:
    """Test host normalization lowercases only the host, preserving userinfo case."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    auth_store.save_profile(
        AuthProfile(server_url="https://Alice@CalDAV.Example.COM", username="alice")
    )
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert "https://Alice@caldav.example.com" in raw
    assert auth_store.get_profile("https://Alice@caldav.example.com/cal") is not None
    assert auth_store.get_profile("https://alice@caldav.example.com/cal") is None


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode semantics")
def test_auth_store_tightens_existing_file_permissions_atomically(
    tmp_path: Path,
) -> None:
    """Test save_profile replaces a loose 0o644 file with a new 0o600 inode."""
    config_file = tmp_path / "auth.json"
    config_file.write_text(
        json.dumps(
            {
                "existing.example.com": {
                    "server_url": "https://existing.example.com",
                    "username": "existing",
                }
            }
        ),
        encoding="utf-8",
    )
    os.chmod(config_file, 0o644)
    old_stat = config_file.stat()
    assert old_stat.st_mode & 0o777 == 0o644

    AuthStore(config_file).save_profile(
        AuthProfile(server_url="https://new.example.com", username="new")
    )

    new_stat = config_file.stat()
    assert new_stat.st_mode & 0o777 == 0o600
    assert new_stat.st_ino != old_stat.st_ino
    saved = json.loads(config_file.read_text(encoding="utf-8"))
    assert saved["existing.example.com"]["username"] == "existing"
    assert saved["https://new.example.com"]["username"] == "new"
    assert list(tmp_path.iterdir()) == [config_file]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX umask/mode semantics")
@pytest.mark.parametrize("umask_value", [0o777, 0o000])
def test_auth_store_enforces_0o600_under_umask(
    tmp_path: Path, umask_value: int
) -> None:
    """Test save_profile writes exact 0o600 mode regardless of process umask."""
    config_file = tmp_path / "auth.json"
    old_umask = os.umask(umask_value)
    try:
        AuthStore(config_file).save_profile(
            AuthProfile(server_url="https://caldav.example.com", username="alice")
        )
    finally:
        os.umask(old_umask)
    assert config_file.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode/fchmod semantics")
@pytest.mark.parametrize("failure_point", ["fchmod", "open", "dump", "replace"])
def test_auth_store_atomic_write_failure_preserves_existing_file(
    tmp_path: Path, failure_point: str
) -> None:
    """Test failed atomic writes preserve original file, close fd, and clean temp."""
    config_file = tmp_path / "auth.json"
    original_bytes = json.dumps(
        {
            "keep.example.com": {
                "server_url": "https://keep.example.com",
                "username": "keep",
            }
        }
    ).encode("utf-8")
    config_file.write_bytes(original_bytes)
    os.chmod(config_file, 0o644)
    old_stat = config_file.stat()

    captured_fds: list[int] = []
    real_mkstemp = tempfile.mkstemp

    def tracking_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
        fd, name = real_mkstemp(*args, **kwargs)
        captured_fds.append(fd)
        return fd, name

    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError(f"boom at {failure_point}")

    if failure_point == "fchmod":
        failure_patch = patch.object(os, "fchmod", boom)
    elif failure_point == "open":
        real_open = builtins.open

        def failing_open(file: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(file, int):
                raise RuntimeError("boom at open")
            return real_open(file, *args, **kwargs)

        failure_patch = patch.object(builtins, "open", failing_open)
    elif failure_point == "dump":
        failure_patch = patch.object(json, "dump", boom)
    else:
        failure_patch = patch.object(os, "replace", boom)

    with (
        patch.object(tempfile, "mkstemp", tracking_mkstemp),
        failure_patch,
        pytest.raises(RuntimeError, match=f"boom at {failure_point}"),
    ):
        AuthStore(config_file).save_profile(
            AuthProfile(server_url="https://new.example.com", username="new")
        )

    assert len(captured_fds) == 1
    with pytest.raises(OSError) as err_info:
        os.fstat(captured_fds[0])
    assert err_info.value.errno == errno.EBADF

    assert config_file.read_bytes() == original_bytes
    new_stat = config_file.stat()
    assert new_stat.st_mode & 0o777 == 0o644
    assert new_stat.st_ino == old_stat.st_ino
    assert list(tmp_path.iterdir()) == [config_file]


def test_auth_store_atomic_write_failure_when_missing_leaves_no_artifacts(
    tmp_path: Path,
) -> None:
    """Test failed first write closes fd and leaves no auth.json or temp files."""
    config_file = tmp_path / "auth.json"
    captured_fds: list[int] = []
    real_mkstemp = tempfile.mkstemp

    def tracking_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
        fd, name = real_mkstemp(*args, **kwargs)
        captured_fds.append(fd)
        return fd, name

    def boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("boom")

    with (
        patch.object(tempfile, "mkstemp", tracking_mkstemp),
        patch.object(json, "dump", boom),
        pytest.raises(RuntimeError, match="boom"),
    ):
        AuthStore(config_file).save_profile(
            AuthProfile(server_url="https://new.example.com", username="new")
        )

    assert len(captured_fds) == 1
    with pytest.raises(OSError) as err_info:
        os.fstat(captured_fds[0])
    assert err_info.value.errno == errno.EBADF
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink/mode semantics")
def test_auth_store_replaces_symlink_without_modifying_target(tmp_path: Path) -> None:
    """Test save_profile replaces a symlink config_path without modifying its target."""
    target = tmp_path / "target.json"
    target_bytes = json.dumps(
        {
            "kept.example.com": {
                "server_url": "https://kept.example.com",
                "username": "kept",
            }
        }
    ).encode("utf-8")
    target.write_bytes(target_bytes)
    os.chmod(target, 0o644)

    config_file = tmp_path / "auth.json"
    config_file.symlink_to(target)

    AuthStore(config_file).save_profile(
        AuthProfile(server_url="https://new.example.com", username="new")
    )

    assert config_file.is_symlink() is False
    assert config_file.stat().st_mode & 0o777 == 0o600
    assert target.read_bytes() == target_bytes
    assert target.stat().st_mode & 0o777 == 0o644
    # Existing target entries loaded via read_text() were preserved in the new file.
    saved = json.loads(config_file.read_text(encoding="utf-8"))
    assert "kept.example.com" in saved
    assert "https://new.example.com" in saved
    assert sorted(p.name for p in tmp_path.iterdir()) == ["auth.json", "target.json"]


def test_auth_store_enforces_scheme_isolation_and_redacts_repr(tmp_path: Path) -> None:
    """HTTPS credentials are never returned for plaintext HTTP URLs and secrets stay out of repr()."""
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)
    profile = AuthProfile(
        server_url="https://caldav.example.com",
        username="alice",
        password="super-secret-password",
        token="secret-bearer-token",
        client_secret="secret-client-secret",
        refresh_token="secret-refresh-token",
    )
    rendered = repr(profile)
    for secret in (
        "super-secret-password",
        "secret-bearer-token",
        "secret-client-secret",
        "secret-refresh-token",
    ):
        assert secret not in rendered

    auth_store.save_profile(profile)
    assert auth_store.get_profile("https://caldav.example.com:443/cal") is not None
    assert auth_store.get_profile("http://caldav.example.com/cal") is None

    # Legacy host-only keys still match the same origin but reject HTTP downgrade.
    legacy_file = tmp_path / "legacy_auth.json"
    legacy_file.write_text(
        json.dumps(
            {
                "legacy.example.com": {
                    "server_url": "https://legacy.example.com",
                    "username": "alice",
                    "password": "pw",
                }
            }
        ),
        encoding="utf-8",
    )
    legacy_store = AuthStore(legacy_file)
    assert legacy_store.get_profile("https://legacy.example.com/cal") is not None
    assert legacy_store.get_profile("http://legacy.example.com/cal") is None


def test_auth_store_remove_profile_isolates_other_servers_and_unlinks_when_empty(
    tmp_path: Path,
) -> None:
    """remove_profile removes only matching origin (and matching default) and unlinks when empty."""
    config_file = tmp_path / "auth.json"
    store = AuthStore(config_file)
    store.save_profile(
        AuthProfile(server_url="https://a.example", username="alice", password="pw1")
    )
    store.save_profile(
        AuthProfile(server_url="https://b.example", username="bob", password="pw2")
    )

    assert store.remove_profile("https://missing.example") is False
    assert store.remove_profile("http://a.example") is False

    # Removing the default server clears its origin entry and the matching default slot.
    assert store.remove_profile("https://A.Example:443/cal/") is True
    assert store.get_profile("https://a.example") is None
    assert store.get_profile() is None
    assert store.get_profile("https://b.example") is not None
    assert config_file.exists()

    # Removing the final remaining profile unlinks auth.json.
    assert store.remove_profile("https://b.example") is True
    assert not config_file.exists()
    assert store.remove_profile("https://b.example") is False


def test_auth_store_remove_profile_clears_both_origin_and_legacy_keys(
    tmp_path: Path,
) -> None:
    """remove_profile removes both origin-keyed and legacy host-keyed entries for one origin."""
    config_file = tmp_path / "dual_auth.json"
    config_file.write_text(
        json.dumps(
            {
                "https://dual.example": {
                    "server_url": "https://dual.example",
                    "username": "alice",
                    "password": "new",
                },
                "dual.example": {
                    "server_url": "https://dual.example",
                    "username": "alice",
                    "password": "old",
                },
                "http://dual.example": {
                    "server_url": "http://dual.example",
                    "username": "bob",
                    "password": "http-pw",
                },
            }
        ),
        encoding="utf-8",
    )
    store = AuthStore(config_file)
    assert store.remove_profile("https://dual.example") is True
    assert store.get_profile("https://dual.example") is None
    # Opposite-scheme entry on the same host remains intact.
    remaining = store.get_profile("http://dual.example")
    assert remaining is not None
    assert remaining.username == "bob"
