"""Unit tests for script/check-architecture guardrails."""

from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

_SCRIPT_PATH = Path(__file__).resolve().parent.parent / "script" / "check-architecture"


def _load_checker() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader(
        "check_architecture", str(_SCRIPT_PATH)
    )
    spec = importlib.util.spec_from_loader("check_architecture", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


_CHECKER = _load_checker()


def _write(root: Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


@pytest.mark.parametrize(
    ("rel", "code"),
    [
        ("icaldav/engine/foo.py", "from icaldav.xml.codec import parse_xml\n"),
        ("icaldav/engine/foo.py", "import aiohttp\n"),
        ("icaldav/store/foo.py", "import xml.etree.ElementTree as ET\n"),
        ("icaldav/store/foo.py", "from icaldav.engine.models import PropfindQuery\n"),
        ("icaldav/protocol.py", "import aiohttp\n"),
        ("icaldav/protocol.py", "from icaldav.store.types import PropertyTag\n"),
        ("icaldav/client/foo.py", "from icaldav.server.http import DavHttpError\n"),
        ("icaldav/__init__.py", "from icaldav.client.client import CalDavClient\n"),
    ],
)
def test_check_layer_dag_catches_forbidden_imports(
    tmp_path: Path, rel: str, code: str
) -> None:
    """Layer DAG rejects upward, cyclic, and forbidden external imports."""
    _write(tmp_path, rel, code)
    assert len(_CHECKER.check_layer_dag(tmp_path)) == 1


def test_check_layer_dag_allows_valid_downward_imports(tmp_path: Path) -> None:
    """Layer DAG permits valid downward and intra-layer imports."""
    _write(tmp_path, "icaldav/protocol.py", "from enum import StrEnum\n")
    _write(tmp_path, "icaldav/engine/a.py", "from icaldav.protocol import DAV\n")
    _write(tmp_path, "icaldav/xml/a.py", "from icaldav.engine.a import x\n")
    _write(tmp_path, "icaldav/server/a.py", "from icaldav.xml.a import y\n")
    assert _CHECKER.check_layer_dag(tmp_path) == []


def test_check_cross_layer_private_imports_rejects_cross_layer_private(
    tmp_path: Path,
) -> None:
    """Cross-layer imports of private symbols fail while intra-layer and aliases pass."""
    _write(tmp_path, "icaldav/server/a.py", "from icaldav.store.types import _secret\n")
    _write(tmp_path, "icaldav/store/a.py", "from icaldav.store.types import _ok\n")
    _write(
        tmp_path,
        "icaldav/server/b.py",
        "from icaldav.engine.models import Public as _local_alias\n",
    )
    violations = _CHECKER.check_cross_layer_private_imports(tmp_path)
    assert len(violations) == 1
    assert "_secret" in violations[0]


def test_check_handler_xml_imports_catches_xml(tmp_path: Path) -> None:
    """Server handlers importing xml or defusedxml are rejected."""
    _write(tmp_path, "icaldav/server/handlers/a.py", "import xml.etree.ElementTree\n")
    _write(
        tmp_path, "icaldav/server/handlers/b.py", "from defusedxml import ElementTree\n"
    )
    assert len(_CHECKER.check_handler_xml_imports(tmp_path)) == 2


def test_check_server_response_unions_catches_union_return(tmp_path: Path) -> None:
    """Server helpers returning a Response union are rejected."""
    _write(
        tmp_path,
        "icaldav/server/a.py",
        "def bad() -> str | web.Response:\n    ...\n"
        "def good() -> web.Response:\n    ...\n",
    )
    violations = _CHECKER.check_server_response_unions(tmp_path)
    assert len(violations) == 1
    assert "'bad'" in violations[0]


def test_check_safe_xml_parsing_blocks_raw_fromstring_outside_codec(
    tmp_path: Path,
) -> None:
    """Direct xml.etree parsing is allowed only in icaldav/xml/codec.py."""
    _write(
        tmp_path,
        "icaldav/xml/codec.py",
        "import xml.etree.ElementTree as ET\nET.fromstring('<a/>')\n",
    )
    _write(
        tmp_path,
        "icaldav/xml/other.py",
        "import xml.etree.ElementTree as ET\nET.fromstring('<a/>')\n",
    )
    violations = _CHECKER.check_safe_xml_parsing(tmp_path)
    assert len(violations) == 1
    assert "icaldav/xml/other.py" in violations[0]


def test_check_no_lint_suppressions_ignores_strings_and_catches_comments(
    tmp_path: Path,
) -> None:
    """Real `# noqa` / `# type: ignore` comments fail, string literals do not."""
    _write(
        tmp_path,
        "icaldav/engine/a.py",
        'DOC = "do not use # type: ignore or # noqa"\n'
        "x = 1  # type: ignore\n"
        "y = 2  # noqa: F401\n",
    )
    assert len(_CHECKER.check_no_lint_suppressions(tmp_path)) == 2


def test_check_module_size_ratchet_enforces_cap_and_rejects_stale_entries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Modules over MAX_MODULE_LINES fail and shrunk allowlisted files must be removed."""
    _write(
        tmp_path,
        "icaldav/engine/too_big.py",
        "\n".join(["x = 1"] * (_CHECKER.MAX_MODULE_LINES + 1)) + "\n",
    )
    _write(tmp_path, "icaldav/store/types.py", "x = 1\n")
    monkeypatch.setitem(_CHECKER.KNOWN_LARGE_MODULES, "icaldav/xml/stale.py", 700)
    violations = _CHECKER.check_module_size_ratchet(tmp_path)
    assert any("too_big.py" in v for v in violations)
    assert any("icaldav/store/types.py" in v and "remove it" in v for v in violations)
    assert any(
        "icaldav/xml/stale.py" in v and "no longer exists" in v for v in violations
    )
