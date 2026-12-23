"""Unit and contract tests for PrincipalInfo models and PrincipalStore implementations."""

import pytest

from icaldav.store.principal import (
    InMemoryPrincipalStore,
    PrincipalInfo,
    PrincipalStore,
)


async def test_in_memory_principal_store_default() -> None:
    """Test default values of InMemoryPrincipalStore."""
    store = InMemoryPrincipalStore()
    principal = await store.get_principal()

    assert isinstance(principal, PrincipalInfo)
    assert principal.user_id == "user"
    assert principal.principal_path == "/principals/user/"
    assert principal.calendar_home_path == "/"
    assert principal.email == "mailto:user@localhost"
    assert principal.display_name is None


async def test_in_memory_principal_store_create_single_user() -> None:
    """Test create_single_user factory method of InMemoryPrincipalStore."""
    store = InMemoryPrincipalStore.create_single_user(
        user_id="testuser",
        principal_path="/principals/testuser/",
        calendar_home_path="/testuser/",
        email="mailto:testuser@example.com",
        display_name="Test User",
    )
    principal = await store.get_principal("testuser")

    assert principal.user_id == "testuser"
    assert principal.principal_path == "/principals/testuser/"
    assert principal.calendar_home_path == "/testuser/"
    assert principal.email == "mailto:testuser@example.com"
    assert principal.display_name == "Test User"


async def test_in_memory_principal_store_add_and_lookup() -> None:
    """Test adding multiple principals and looking up by user_id."""
    store = InMemoryPrincipalStore()
    p2 = PrincipalInfo(
        user_id="bernard",
        principal_path="/principals/bernard/",
        calendar_home_path="/calendars/bernard/",
        email="mailto:bernard@example.com",
        display_name="Bernard Marx",
    )
    await store.add_principal(p2)

    # Default lookup returns default user
    assert (await store.get_principal()).user_id == "user"

    # Bernard lookup returns bernard
    bernard_p = await store.get_principal("bernard")
    assert bernard_p.user_id == "bernard"
    assert bernard_p.email == "mailto:bernard@example.com"
    assert bernard_p.display_name == "Bernard Marx"


async def test_in_memory_principal_store_not_found_raises_key_error() -> None:
    """Test that querying a non-existent user_id raises KeyError."""
    store = InMemoryPrincipalStore()
    with pytest.raises(KeyError, match="Principal for user 'unknown' not found"):
        await store.get_principal("unknown")


async def test_principal_store_contract_get_principal(
    principal_store: PrincipalStore,
) -> None:
    """Contract test: get_principal resolves default user and specific users."""
    default_p = await principal_store.get_principal()
    assert default_p.user_id == "alice"
    assert default_p.principal_path == "/principals/alice/"

    bob = await principal_store.get_principal("bob")
    assert bob.user_id == "bob"
    assert bob.email == "mailto:bob@test.com"
    assert bob.display_name == "Bob Barker"

    with pytest.raises(KeyError):
        await principal_store.get_principal("nonexistent")


async def test_principal_store_contract_get_principal_by_path_trailing_slash(
    principal_store: PrincipalStore,
) -> None:
    """Contract test: get_principal_by_path matches with or without trailing slash."""
    alice = await principal_store.get_principal("alice")
    assert await principal_store.get_principal_by_path("/principals/alice/") == alice
    assert await principal_store.get_principal_by_path("/principals/alice") == alice
    assert await principal_store.get_principal_by_path("/principals/nobody/") is None


async def test_principal_store_contract_search_principals(
    principal_store: PrincipalStore,
) -> None:
    """Contract test: search_principals supports case-insensitive search by user_id, email, display_name."""
    # Match by user_id
    res_id = await principal_store.search_principals("ali")
    assert len(res_id) == 1
    assert res_id[0].user_id == "alice"

    # Match by email domain
    res_domain = await principal_store.search_principals("domain.org")
    assert len(res_domain) == 1
    assert res_domain[0].user_id == "carol"

    # Match by display name (case insensitive)
    res_name = await principal_store.search_principals("barker")
    assert len(res_name) == 1
    assert res_name[0].user_id == "bob"

    # Case insensitivity test
    res_upper = await principal_store.search_principals("ALICE")
    assert len(res_upper) == 1
    assert res_upper[0].user_id == "alice"

    # No match
    res_none = await principal_store.search_principals("xyz123notfound")
    assert len(res_none) == 0


async def test_principal_store_search_escapes_like_wildcards() -> None:
    """search_principals treats %, _, and backslash as literal characters."""
    p_plain = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/alice/",
        email="mailto:alice@example.com",
        display_name="Alice Normal",
    )
    p_special = PrincipalInfo(
        user_id="user_100%\\ops",
        principal_path="/principals/special/",
        calendar_home_path="/special/",
        email="mailto:special@example.com",
        display_name="Ops 50%_\\team",
    )
    store = InMemoryPrincipalStore(principals=[p_plain, p_special])
    try:
        assert [p.user_id for p in await store.search_principals("%")] == [
            "user_100%\\ops"
        ]
        assert [p.user_id for p in await store.search_principals("_")] == [
            "user_100%\\ops"
        ]
        assert [p.user_id for p in await store.search_principals("\\")] == [
            "user_100%\\ops"
        ]
        assert await store.search_principals("a_ice") == []
    finally:
        await store.close()
