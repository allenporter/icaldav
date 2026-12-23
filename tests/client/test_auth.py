"""Unit tests for AuthStore credential manager."""

import json
from pathlib import Path

import pytest

from icaldav.client.auth import DEFAULT_AUTH_PATH, AuthProfile, AuthStore


def test_auth_store_save_and_retrieve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test saving AuthProfile objects and retrieving them by host match or None."""
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    config_file = tmp_path / "auth.json"
    auth_store = AuthStore(config_file)

    # 1. Default path fallback check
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


def test_auth_store_respects_xdg_config_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test AuthStore resolves config_path dynamically from absolute XDG_CONFIG_HOME."""
    xdg_dir = tmp_path / "custom-config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_dir))

    store = AuthStore()
    expected_path = xdg_dir / "icaldav" / "auth.json"
    assert store.config_path == expected_path
    store.save_profile(
        AuthProfile(server_url="https://caldav.example.com", username="alice")
    )
    assert expected_path.exists()

    second_xdg_dir = tmp_path / "other-config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(second_xdg_dir))
    assert AuthStore().config_path == second_xdg_dir / "icaldav" / "auth.json"

    explicit_path = tmp_path / "explicit.json"
    assert AuthStore(explicit_path).config_path == explicit_path


@pytest.mark.parametrize(
    "xdg_value", [None, "", "   ", "relative/config", "~/.config", " /abs/path"]
)
def test_auth_store_ignores_unset_or_invalid_xdg_config_home(
    monkeypatch: pytest.MonkeyPatch, xdg_value: str | None
) -> None:
    """Test AuthStore falls back to DEFAULT_AUTH_PATH when XDG_CONFIG_HOME is invalid."""
    if xdg_value is None:
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    else:
        monkeypatch.setenv("XDG_CONFIG_HOME", xdg_value)

    assert AuthStore().config_path == DEFAULT_AUTH_PATH
