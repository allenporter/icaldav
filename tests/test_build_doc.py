import warnings
from pathlib import Path

import pytest

from script.build_doc import (
    GUIDE_SPECS,
    GuideIndexModule,
    GuideSpec,
    MarkdownGuideModule,
    _clean_sidebar_toc,
    _rewrite_embedded_root_doc_links,
    build_site,
    get_child_modules,
    load_all_modules,
    rewrite_guide_links,
    rewrite_root_links,
)

GUIDE_NAMES = {
    "architecture",
    "sync",
    "server",
}


def test_guide_specs_exist() -> None:
    """Every registered guide spec points to an existing Markdown file."""
    for spec in GUIDE_SPECS:
        assert spec.path.exists(), f"Missing guide file for {spec.slug}: {spec.path}"
        assert spec.modulename == f"icaldav.guides.{spec.slug}"


@pytest.mark.parametrize(
    ("text", "is_index", "expected"),
    [
        pytest.param(
            "[Sync](sync.md)",
            True,
            "[Sync](guides/sync.html)",
            id="index-sibling-guide",
        ),
        pytest.param(
            "[Sync](./sync.md)",
            True,
            "[Sync](guides/sync.html)",
            id="index-dot-slash-guide",
        ),
        pytest.param(
            "[Server](server.md#auth)",
            True,
            "[Server](guides/server.html#auth)",
            id="index-guide-with-anchor",
        ),
        pytest.param(
            "[Guides](index.md)",
            True,
            "[Guides](guides.html)",
            id="index-self-link",
        ),
        pytest.param(
            "[Guides](index.md#top)",
            True,
            "[Guides](guides.html#top)",
            id="index-self-link-with-anchor",
        ),
        pytest.param(
            "[Sync](sync.md)",
            False,
            "[Sync](sync.html)",
            id="guide-sibling-guide",
        ),
        pytest.param(
            "[Sync](./sync.md)",
            False,
            "[Sync](sync.html)",
            id="guide-dot-slash-guide",
        ),
        pytest.param(
            "[Server](server.md#auth)",
            False,
            "[Server](server.html#auth)",
            id="guide-sibling-with-anchor",
        ),
        pytest.param(
            "[All Guides](index.md)",
            False,
            "[All Guides](../guides.html)",
            id="guide-to-index",
        ),
        pytest.param(
            "[All Guides](./index.md#overview)",
            False,
            "[All Guides](../guides.html#overview)",
            id="guide-to-index-dot-slash-anchor",
        ),
        pytest.param(
            "[`icaldav.client`](sync.md)",
            False,
            "[`icaldav.client`](sync.html)",
            id="guide-code-label",
        ),
        pytest.param(
            "[Sync](guides/sync.md#tokens)",
            False,
            "[Sync](sync.html#tokens)",
            id="architecture-to-guides-subdir",
        ),
        pytest.param(
            "[Architecture](../ARCHITECTURE.md#sync)",
            False,
            "[Architecture](architecture.html#sync)",
            id="guide-parent-architecture",
        ),
        pytest.param(
            "[Architecture](../ARCHITECTURE.md)",
            True,
            "[Architecture](guides/architecture.html)",
            id="index-parent-architecture",
        ),
    ],
)
def test_rewrite_guide_links_rewrites_known_guides(
    text: str, is_index: bool, expected: str
) -> None:
    """Known relative .md guide links are rewritten for pdoc HTML paths."""
    assert rewrite_guide_links(text, GUIDE_NAMES, is_index=is_index) == expected


@pytest.mark.parametrize(
    ("text", "is_index"),
    [
        pytest.param(
            "[Sync](guides/sync.html)",
            True,
            id="index-existing-html",
        ),
        pytest.param(
            "[Sync](sync.html#section)",
            False,
            id="guide-existing-html-anchor",
        ),
        pytest.param(
            "[External](https://example.com/sync.md)",
            False,
            id="external-https-md",
        ),
        pytest.param(
            "[External](http://example.com/index.md#top)",
            True,
            id="external-http-md",
        ),
        pytest.param(
            "[Unknown](other.md)",
            False,
            id="unknown-guide-md",
        ),
        pytest.param(
            "[Parent HTML](../guides.html)",
            False,
            id="parent-relative-html",
        ),
    ],
)
def test_rewrite_guide_links_leaves_non_guide_links_untouched(
    text: str, is_index: bool
) -> None:
    """Existing .html links, external URLs, and non-guide .md links are preserved."""
    assert rewrite_guide_links(text, GUIDE_NAMES, is_index=is_index) == text


@pytest.mark.parametrize(
    ("text", "is_index", "expected"),
    [
        pytest.param(
            "[Agents](../AGENTS.md)",
            False,
            "[Agents](https://github.com/allenporter/icaldav/blob/main/AGENTS.md)",
            id="guide-parent-agents",
        ),
        pytest.param(
            "[Agents](../AGENTS.md)",
            True,
            "[Agents](https://github.com/allenporter/icaldav/blob/main/AGENTS.md)",
            id="index-parent-agents",
        ),
        pytest.param(
            "[Roadmap](../docs/server-roadmap.md#locks)",
            False,
            "[Roadmap](https://github.com/allenporter/icaldav/blob/main/docs/server-roadmap.md#locks)",
            id="guide-parent-docs-with-anchor",
        ),
        pytest.param(
            "[Roadmap](docs/server-roadmap.md)",
            False,
            "[Roadmap](https://github.com/allenporter/icaldav/blob/main/docs/server-roadmap.md)",
            id="root-docs-link",
        ),
    ],
)
def test_rewrite_guide_links_rewrites_repo_relative_links(
    text: str, is_index: bool, expected: str
) -> None:
    """Repo-relative .md links outside guides are rewritten to GitHub blob URLs."""
    assert rewrite_guide_links(text, GUIDE_NAMES, is_index=is_index) == expected


@pytest.mark.parametrize(
    ("toc_html", "expected"),
    [
        pytest.param(None, "", id="none"),
        pytest.param("", "", id="empty"),
        pytest.param(
            "<ul><li><a href='#top'>Title</a><ul><li><a href='#a'>A</a><ul><li><a href='#sub'>Sub</a></li></ul></li><li><a href='#b'>B</a></li></ul></li></ul>",
            "<ul>\n<li><a href='#a'>A</a></li><li><a href='#b'>B</a></li>\n</ul>",
            id="unwrap-h1-and-strip-h3",
        ),
    ],
)
def test_clean_sidebar_toc(toc_html: str | None, expected: str) -> None:
    """Sidebar TOC unwraps a single H1 wrapper and strips nested H3+ levels."""
    assert _clean_sidebar_toc(toc_html) == expected


def test_virtual_guide_modules(tmp_path: Path) -> None:
    """Virtual guide and index modules rewrite links without touching disk."""
    index_md = tmp_path / "index.md"
    index_md.write_text("# Guides\n\nSee [Sync](sync.md).\n", encoding="utf-8")
    sync_md = tmp_path / "sync.md"
    sync_md.write_text(
        "# Sync\n\nBack to [Index](index.md) or [Server](server.md).\n",
        encoding="utf-8",
    )

    spec = GuideSpec(
        slug="sync",
        title="Sync",
        section="Using icaldav",
        path=sync_md,
    )
    guide_mod = MarkdownGuideModule(spec, {"sync", "server"})
    assert guide_mod.docstring == (
        "# Sync\n\nBack to [Index](../guides.html) or [Server](server.html).\n"
    )
    assert guide_mod.source == ""
    assert guide_mod.members == {}

    index_mod = GuideIndexModule(index_md, [guide_mod], {"sync", "server"})
    assert index_mod.is_package is True
    assert index_mod.docstring == "# Guides\n\nSee [Sync](guides/sync.html).\n"
    assert index_mod.submodules == [guide_mod]


def test_load_all_modules_includes_subpackages() -> None:
    """Loading all modules includes public API modules and any registered guides without guides in API nav."""
    all_modules = load_all_modules()
    assert "icaldav" in all_modules
    assert "icaldav.client" in all_modules
    assert "icaldav.server" in all_modules
    assert "icaldav.store" in all_modules
    for spec in GUIDE_SPECS:
        assert spec.modulename in all_modules

    api_children = [m.fullname for m in get_child_modules("icaldav", all_modules)]
    assert "icaldav.client" in api_children
    assert "icaldav.server" in api_children
    assert "icaldav.guides" not in api_children


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            "[Architecture](ARCHITECTURE.md)",
            "[Architecture](icaldav/guides/architecture.html)",
            id="root-architecture-embedded",
        ),
        pytest.param(
            "[Architecture](ARCHITECTURE.md#sync)",
            "[Architecture](icaldav/guides/architecture.html#sync)",
            id="root-architecture-with-anchor",
        ),
        pytest.param(
            "[Guides](guides/index.md)",
            "[Guides](icaldav/guides.html)",
            id="root-guides-index",
        ),
        pytest.param(
            "[Sync](guides/sync.md#tokens)",
            "[Sync](icaldav/guides/sync.html#tokens)",
            id="root-guide-page",
        ),
        pytest.param(
            "[Agents](AGENTS.md)",
            "[Agents](https://github.com/allenporter/icaldav/blob/main/AGENTS.md)",
            id="root-repo-doc",
        ),
    ],
)
def test_rewrite_root_links(text: str, expected: str) -> None:
    """Root README links are rewritten to embedded guide pages or GitHub blob URLs."""
    assert rewrite_root_links(text, GUIDE_NAMES) == expected


def test_rewrite_embedded_root_doc_links() -> None:
    """Embedded repo-root docs rewrite guide links locally and repo docs to GitHub."""
    text = (
        "[Index](guides/index.md) "
        "[Server](guides/server.md#auth) "
        "[Spec](tests/spec/README.md) "
        "[Design](docs/design-early.md)"
    )
    assert _rewrite_embedded_root_doc_links(text, GUIDE_NAMES) == (
        "[Index](../guides.html) "
        "[Server](server.html#auth) "
        "[Spec](https://github.com/allenporter/icaldav/blob/main/tests/spec/README.md) "
        "[Design](https://github.com/allenporter/icaldav/blob/main/docs/design-early.md)"
    )


def test_build_site_renders_html_and_search(tmp_path: Path) -> None:
    """Building the site emits index, root, API pages, and search index."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", UserWarning)
        build_site(tmp_path)
    pdoc_warnings = [
        f"{w.filename}:{w.lineno}: {w.message}"
        for w in caught
        if issubclass(w.category, UserWarning) and "pdoc" in Path(w.filename).parts
    ]
    assert pdoc_warnings == []
    assert (tmp_path / "index.html").exists()
    assert (tmp_path / "search.js").exists()
    assert (tmp_path / "llms.txt").exists()
    llms_text = (tmp_path / "llms.txt").read_text(encoding="utf-8")
    assert "(icaldav/guides/client-sync.html)" in llms_text
    assert "(guides/client-sync.md)" not in llms_text
    assert (tmp_path / "icaldav.html").exists()
    assert (tmp_path / "icaldav" / "client.html").exists()
    assert (tmp_path / "icaldav" / "client" / "auth.html").exists()
    assert (tmp_path / "icaldav" / "client" / "exceptions.html").exists()
    assert (tmp_path / "icaldav" / "client" / "sync.html").exists()
    assert (tmp_path / "icaldav" / "server.html").exists()
    assert (tmp_path / "icaldav" / "server" / "auth.html").exists()
    assert (tmp_path / "icaldav" / "store.html").exists()
    assert (tmp_path / "icaldav" / "store" / "principal.html").exists()
    assert not (tmp_path / "icaldav" / "client" / "transport.html").exists()
    assert not (tmp_path / "icaldav" / "store" / "sqlite_base.html").exists()
