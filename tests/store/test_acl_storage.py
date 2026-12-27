"""Unit tests for PrincipalStore path normalization.

`CalendarStore` ACL contract tests live in `tests/store/conformance.py`.
"""

from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite_principal import SQLitePrincipalStore
from icaldav.store.types import PrincipalInfo


async def test_principal_stores_get_principal_by_path_trailing_slash() -> None:
    """Both InMemoryPrincipalStore and SQLitePrincipalStore match principal paths with or without trailing slash."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
    )
    mem_ps = InMemoryPrincipalStore(principals=[alice])
    assert await mem_ps.get_principal_by_path("/principals/alice/") == alice
    assert await mem_ps.get_principal_by_path("/principals/alice") == alice
    assert await mem_ps.get_principal_by_path("/principals/nobody/") is None

    sql_ps = SQLitePrincipalStore(":memory:")
    try:
        await sql_ps.add_principal(alice)
        assert await sql_ps.get_principal_by_path("/principals/alice/") == alice
        assert await sql_ps.get_principal_by_path("/principals/alice") == alice
        assert await sql_ps.get_principal_by_path("/principals/nobody/") is None
    finally:
        await sql_ps.close()
