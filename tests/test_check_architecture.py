"""Unit tests for script/check-architecture guardrails."""

from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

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
        ("icaldav/protocol.py", "from icaldav.webdav.xml.codec import parse_xml\n"),
        (
            "icaldav/store/foo.py",
            "from icaldav.webdav.engine.lock import new_lock_token\n",
        ),
        ("icaldav/client/foo.py", "from icaldav.server.http import DavHttpError\n"),
        (
            "icaldav/client/foo.py",
            "from icaldav.webdav.server.router import WebDavRouter\n",
        ),
        ("icaldav/__init__.py", "from icaldav.client.client import CalDavClient\n"),
        ("icaldav/webdav/protocol.py", "import yarl\n"),
        ("icaldav/webdav/protocol.py", "import ical\n"),
        (
            "icaldav/webdav/store/a.py",
            "from icaldav.webdav.engine.lock import new_lock_token\n",
        ),
        ("icaldav/webdav/store/a.py", "from icaldav.webdav import xml\n"),
        ("icaldav/webdav/engine/a.py", "from ..xml.codec import parse_xml\n"),
        ("icaldav/webdav/engine/a.py", "from ...store.types import PropertyTag\n"),
        ("icaldav/webdav/engine/a.py", "from ical.calendar import Calendar\n"),
        ("icaldav/webdav/xml/a.py", "from icaldav.protocol import CALDAV\n"),
        ("icaldav/webdav/xml/a.py", "import aiohttp\n"),
        ("icaldav/webdav/xml/a.py", "from icaldav import engine\n"),
        ("icaldav/webdav/xml/a.py", "import icaldav\n"),
        ("icaldav/webdav/server/a.py", "import ical\n"),
        (
            "icaldav/webdav/server/a.py",
            "from icaldav.server.http import DavHttpError\n",
        ),
        ("icaldav/webdav/client/a.py", "from icaldav.webdav.server.a import x\n"),
        (
            "icaldav/webdav/engine/dyn.py",
            'import importlib\nimportlib.import_module("ical.calendar")\n',
        ),
        ("icaldav/webdav/engine/dyn2.py", '__import__("icaldav.engine.reports")\n'),
        (
            "icaldav/webdav/engine/dyn3.py",
            'from importlib import import_module\nimport_module("ical.calendar")\n',
        ),
        (
            "icaldav/webdav/engine/dyn4.py",
            'import importlib\nimportlib.import_module(name="ical.calendar")\n',
        ),
        (
            "icaldav/webdav/engine/dyn5.py",
            'import builtins\nbuiltins.__import__("ical.calendar")\n',
        ),
        (
            "icaldav/webdav/engine/dyn6.py",
            'import importlib\nimportlib.import_module(".xml.codec", "icaldav.webdav")\n',
        ),
        (
            "icaldav/webdav/engine/dyn7.py",
            'import importlib\nimportlib.import_module(".xml.codec", package="icaldav.webdav")\n',
        ),
        ("icaldav/webdav/engine/esc.py", "from ....outside import x\n"),
    ],
)
def test_check_layer_dag_catches_forbidden_imports(
    tmp_path: Path, rel: str, code: str
) -> None:
    """Layer DAG rejects upward, cyclic, relative-escape, and forbidden external imports."""
    _write(tmp_path, rel, code)
    assert len(_CHECKER.check_layer_dag(tmp_path)) == 1


def test_check_layer_dag_allows_valid_downward_imports(tmp_path: Path) -> None:
    """Layer DAG permits valid downward and intra-layer imports across top-level and webdav."""
    _write(tmp_path, "icaldav/webdav/protocol.py", "from enum import StrEnum\n")
    _write(
        tmp_path,
        "icaldav/webdav/store/a.py",
        "from icaldav.webdav.protocol import DAV\n",
    )
    _write(
        tmp_path,
        "icaldav/webdav/engine/a.py",
        "from icaldav.webdav.store.a import x\nfrom .. import protocol\n",
    )
    _write(
        tmp_path,
        "icaldav/webdav/xml/a.py",
        "from icaldav.webdav.engine.a import y\n",
    )
    _write(
        tmp_path,
        "icaldav/webdav/server/a.py",
        "from icaldav.webdav.xml.a import z\n",
    )
    _write(
        tmp_path,
        "icaldav/protocol.py",
        "from icaldav.webdav.protocol import DAV\n",
    )
    _write(tmp_path, "icaldav/engine/a.py", "from icaldav.protocol import DAV\n")
    _write(tmp_path, "icaldav/xml/a.py", "from icaldav.engine.a import x\n")
    _write(tmp_path, "icaldav/server/a.py", "from icaldav.xml.a import y\n")
    assert _CHECKER.check_layer_dag(tmp_path) == []


def test_check_cross_layer_private_imports_rejects_cross_layer_private(
    tmp_path: Path,
) -> None:
    """Cross-layer imports of private symbols fail across both top-level and webdav sublayers."""
    _write(tmp_path, "icaldav/server/a.py", "from icaldav.store.types import _secret\n")
    _write(
        tmp_path,
        "icaldav/webdav/engine/a.py",
        "from icaldav.webdav.store.types import _wd_secret\n"
        "from icaldav.webdav.store._priv import Public\n"
        "import icaldav.webdav.store._priv2\n",
    )
    _write(tmp_path, "icaldav/store/a.py", "from icaldav.store.types import _ok\n")
    _write(
        tmp_path,
        "icaldav/server/b.py",
        "from icaldav.engine.models import Public as _local_alias\n",
    )
    violations = _CHECKER.check_cross_layer_private_imports(tmp_path)
    assert len(violations) == 4
    assert any("_secret" in v for v in violations)
    assert any("_wd_secret" in v for v in violations)
    assert any("_priv" in v for v in violations)
    assert any("_priv2" in v for v in violations)


def test_check_handler_xml_imports_catches_xml(tmp_path: Path) -> None:
    """Server handlers importing xml or defusedxml are rejected in both server packages."""
    _write(tmp_path, "icaldav/server/handlers/a.py", "import xml.etree.ElementTree\n")
    _write(
        tmp_path,
        "icaldav/webdav/server/handlers/b.py",
        "from defusedxml import ElementTree\n",
    )
    assert len(_CHECKER.check_handler_xml_imports(tmp_path)) == 2


def test_check_server_response_unions_catches_union_return(tmp_path: Path) -> None:
    """Server helpers returning a Response union are rejected in both server packages."""
    _write(
        tmp_path,
        "icaldav/server/a.py",
        "def bad() -> str | web.Response:\n    ...\n"
        "def good() -> web.Response:\n    ...\n",
    )
    _write(
        tmp_path,
        "icaldav/webdav/server/b.py",
        "def bad_wd() -> int | web.Response:\n    ...\n",
    )
    violations = _CHECKER.check_server_response_unions(tmp_path)
    assert len(violations) == 2
    assert any("'bad'" in v for v in violations)
    assert any("'bad_wd'" in v for v in violations)


def test_check_safe_xml_parsing_blocks_raw_fromstring_outside_codec(
    tmp_path: Path,
) -> None:
    """Direct xml.etree parsing is allowed only in icaldav/webdav/xml/codec.py."""
    _write(
        tmp_path,
        "icaldav/webdav/xml/codec.py",
        "import xml.etree.ElementTree as ET\nET.fromstring('<a/>')\n",
    )
    _write(
        tmp_path,
        "icaldav/xml/codec.py",
        "import xml.etree.ElementTree\nxml.etree.ElementTree.fromstring('<a/>')\n",
    )
    _write(
        tmp_path,
        "icaldav/xml/other.py",
        "import xml.etree.ElementTree as ET\nET.fromstring('<a/>')\n",
    )
    _write(
        tmp_path,
        "icaldav/xml/from_import.py",
        "from xml.etree import ElementTree as ET\nET.fromstring('<a/>')\n",
    )
    violations = _CHECKER.check_safe_xml_parsing(tmp_path)
    assert len(violations) == 3
    assert any("icaldav/xml/codec.py" in v for v in violations)
    assert any("icaldav/xml/other.py" in v for v in violations)
    assert any("icaldav/xml/from_import.py" in v for v in violations)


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
) -> None:
    """Modules over MAX_MODULE_LINES fail and shrunk allowlisted files must be removed."""
    _write(
        tmp_path,
        "icaldav/engine/too_big.py",
        "\n".join(["x = 1"] * (_CHECKER.MAX_MODULE_LINES + 1)) + "\n",
    )
    _write(tmp_path, "icaldav/store/shrunk.py", "x = 1\n")
    with patch.dict(
        _CHECKER.KNOWN_LARGE_MODULES,
        {"icaldav/store/shrunk.py": 700, "icaldav/xml/stale.py": 700},
    ):
        violations = _CHECKER.check_module_size_ratchet(tmp_path)
    assert any("too_big.py" in v for v in violations)
    assert any("icaldav/store/shrunk.py" in v and "remove it" in v for v in violations)
    assert any(
        "icaldav/xml/stale.py" in v and "no longer exists" in v for v in violations
    )


def test_check_no_monkeypatch_rejects_fixture_and_imports(tmp_path: Path) -> None:
    """Tests using pytest monkeypatch fixture or MonkeyPatch type/imports are rejected."""
    _write(
        tmp_path,
        "tests/test_bad.py",
        "import pytest\n"
        "from _pytest.monkeypatch import MonkeyPatch\n"
        "def test_foo(monkeypatch: pytest.MonkeyPatch) -> None:\n"
        "    monkeypatch.setenv('A', '1')\n",
    )
    _write(
        tmp_path,
        "tests/test_good.py",
        "from unittest.mock import patch\n"
        "def test_ok() -> None:\n"
        "    with patch('os.getcwd', return_value='/'):\n"
        "        pass\n",
    )
    violations = _CHECKER.check_no_monkeypatch(tmp_path)
    assert len(violations) == 3
    assert all("tests/test_bad.py" in v for v in violations)
