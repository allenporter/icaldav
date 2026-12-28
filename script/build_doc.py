#!/usr/bin/env python3
"""Build the pdoc documentation site for icaldav with embedded markdown guides."""

from __future__ import annotations

import argparse
import re
import sys
import types
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any, cast

import pdoc.doc
import pdoc.extract
import pdoc.render

ROOT_DIR = Path(__file__).resolve().parent.parent
PACKAGE_NAME = "icaldav"
PACKAGE_DIR = ROOT_DIR / PACKAGE_NAME
GUIDES_SRC_DIR = ROOT_DIR / "guides"
TEMPLATE_DIR = GUIDES_SRC_DIR / "templates"
DEFAULT_OUTPUT_DIR = ROOT_DIR / "site"
GITHUB_BLOB_BASE = "https://github.com/allenporter/icaldav/blob/main"

# Match markdown links to relative .md targets (excluding external URLs).
_GUIDE_LINK_RE = re.compile(
    r"(\[[^\]]+\]\()((?!https?://|mailto:|#|/)[^)#\s]+\.md)(#[^)\s]*)?(\))"
)


@dataclass(frozen=True)
class GuideSpec:
    """Specification for a standalone Markdown document rendered as a pdoc page."""

    slug: str
    title: str
    section: str
    path: Path

    @property
    def modulename(self) -> str:
        return f"{PACKAGE_NAME}.guides.{self.slug}"


GUIDE_SPECS: list[GuideSpec] = [
    GuideSpec(
        slug="client-sync",
        title="Client & Local-First Sync",
        section="Using icaldav",
        path=GUIDES_SRC_DIR / "client-sync.md",
    ),
    GuideSpec(
        slug="server",
        title="Embeddable Server & CLI",
        section="Using icaldav",
        path=GUIDES_SRC_DIR / "server.md",
    ),
    GuideSpec(
        slug="webdav-server",
        title="Embeddable WebDAV Server",
        section="Using icaldav",
        path=GUIDES_SRC_DIR / "webdav-server.md",
    ),
    GuideSpec(
        slug="compatibility",
        title="Server Compatibility",
        section="Using icaldav",
        path=GUIDES_SRC_DIR / "compatibility.md",
    ),
    GuideSpec(
        slug="architecture",
        title="Architecture",
        section="Architecture",
        path=ROOT_DIR / "ARCHITECTURE.md",
    ),
]


def _guide_href(stem: str, anchor: str, *, is_index: bool) -> str:
    """Return the relative pdoc HTML href for a guide slug."""
    return f"guides/{stem}.html{anchor}" if is_index else f"{stem}.html{anchor}"


def _rewrite_parent_target(
    repo_rel: str,
    anchor: str,
    guide_names: set[str],
    *,
    is_index: bool,
) -> str:
    """Rewrite a parent-relative (`../...`) repo markdown link."""
    if repo_rel == "ARCHITECTURE.md" and "architecture" in guide_names:
        return _guide_href("architecture", anchor, is_index=is_index)
    return f"{GITHUB_BLOB_BASE}/{repo_rel}{anchor}"


def _rewrite_nested_target(
    normalized: str,
    anchor: str,
    guide_names: set[str],
    *,
    is_index: bool,
) -> str | None:
    """Rewrite a nested relative path (`guides/...` or `docs/...`), or return None."""
    if normalized.startswith("guides/"):
        guide_target = normalized.removeprefix("guides/")
        stem = guide_target.removesuffix(".md")
        if stem == "index":
            return f"guides.html{anchor}" if is_index else f"../guides.html{anchor}"
        if "/" not in guide_target and stem in guide_names:
            return _guide_href(stem, anchor, is_index=is_index)
        return None
    if normalized.startswith("docs/"):
        return f"{GITHUB_BLOB_BASE}/{normalized}{anchor}"
    return None


def _rewrite_sibling_target(
    normalized: str,
    anchor: str,
    guide_names: set[str],
    *,
    is_index: bool,
) -> str | None:
    """Rewrite a sibling `.md` target (`index.md`, `<slug>.md`, or root docs)."""
    stem = normalized.removesuffix(".md")
    if stem == "index":
        return f"guides.html{anchor}" if is_index else f"../guides.html{anchor}"
    if stem in guide_names:
        return _guide_href(stem, anchor, is_index=is_index)
    if normalized == "ARCHITECTURE.md":
        if "architecture" in guide_names:
            return _guide_href("architecture", anchor, is_index=is_index)
        return f"{GITHUB_BLOB_BASE}/ARCHITECTURE.md{anchor}"
    return None


def _rewrite_root_target(
    normalized: str,
    anchor: str,
    guide_names: set[str],
) -> str:
    """Rewrite a repo-root relative `.md` link from `README.md` (`icaldav.html`)."""
    if normalized == "ARCHITECTURE.md" and "architecture" in guide_names:
        return f"{PACKAGE_NAME}/guides/architecture.html{anchor}"
    if normalized.startswith("guides/"):
        guide_target = normalized.removeprefix("guides/")
        stem = guide_target.removesuffix(".md")
        if stem == "index":
            return f"{PACKAGE_NAME}/guides.html{anchor}"
        if "/" not in guide_target and stem in guide_names:
            return f"{PACKAGE_NAME}/guides/{stem}.html{anchor}"
    return f"{GITHUB_BLOB_BASE}/{normalized}{anchor}"


def rewrite_root_links(content: str, guide_names: set[str]) -> str:
    """Rewrite repo-root relative `.md` links in `README.md` for `icaldav.html`."""

    def _replace(match: re.Match[str]) -> str:
        prefix, target, anchor, suffix = match.groups()
        normalized = target.removeprefix("./")
        rewritten = _rewrite_root_target(normalized, anchor or "", guide_names)
        return f"{prefix}{rewritten}{suffix}"

    return _GUIDE_LINK_RE.sub(_replace, content)


def rewrite_guide_links(
    content: str,
    guide_names: set[str],
    *,
    is_index: bool,
) -> str:
    """Rewrite relative markdown guide links to pdoc HTML targets.

    Links to sibling guides (for example, ``sync.md`` or ``./server.md#auth``)
    are rewritten to ``guides/<name>.html`` when rendered from ``guides/index.md``
    (output at ``<out>/icaldav/guides.html``) or to ``<name>.html`` from sibling
    guide pages (output at ``<out>/icaldav/guides/<name>.html``). Links to
    ``index.md`` from a sibling guide become ``../guides.html``. Parent-directory
    repo-relative links (for example, ``../AGENTS.md`` or ``../ARCHITECTURE.md``) are
    rewritten to GitHub blob URLs (or ``architecture.html`` when targeting the embedded
    ``ARCHITECTURE.md`` page) so they do not 404 on GitHub Pages.
    """

    def _replace(match: re.Match[str]) -> str:
        prefix, target, anchor, suffix = match.groups()
        anchor_str = anchor or ""
        normalized = target.removeprefix("./")

        if normalized.startswith("../"):
            rewritten: str | None = _rewrite_parent_target(
                normalized[3:], anchor_str, guide_names, is_index=is_index
            )
        elif "/" in normalized:
            rewritten = _rewrite_nested_target(
                normalized, anchor_str, guide_names, is_index=is_index
            )
        else:
            rewritten = _rewrite_sibling_target(
                normalized, anchor_str, guide_names, is_index=is_index
            )

        if rewritten is None:
            return match.group(0)
        return f"{prefix}{rewritten}{suffix}"

    return _GUIDE_LINK_RE.sub(_replace, content)


def _rewrite_embedded_root_doc_links(content: str, guide_names: set[str]) -> str:
    """Rewrite repo-root `.md` links for a root doc rendered at `icaldav/guides/<slug>.html`."""

    def _replace(match: re.Match[str]) -> str:
        prefix, target, anchor, suffix = match.groups()
        anchor_str = anchor or ""
        normalized = target.removeprefix("./")
        if normalized.startswith("guides/"):
            guide_target = normalized.removeprefix("guides/")
            stem = guide_target.removesuffix(".md")
            if stem == "index":
                return f"{prefix}../guides.html{anchor_str}{suffix}"
            if "/" not in guide_target and stem in guide_names:
                return f"{prefix}{stem}.html{anchor_str}{suffix}"
        if normalized == "ARCHITECTURE.md" and "architecture" in guide_names:
            return f"{prefix}architecture.html{anchor_str}{suffix}"
        return f"{prefix}{GITHUB_BLOB_BASE}/{normalized}{anchor_str}{suffix}"

    return _GUIDE_LINK_RE.sub(_replace, content)


class MarkdownGuideModule(pdoc.doc.Module):
    """A virtual pdoc.doc.Module backed directly by a Markdown file on disk."""

    def __init__(self, spec: GuideSpec, guide_names: set[str]) -> None:
        mod = types.ModuleType(spec.modulename)
        raw = spec.path.read_text(encoding="utf-8")
        if spec.path.parent == ROOT_DIR:
            self._rendered_docstring = _rewrite_embedded_root_doc_links(
                raw, guide_names
            )
        else:
            self._rendered_docstring = rewrite_guide_links(
                raw, guide_names, is_index=False
            )
        mod.__doc__ = self._rendered_docstring
        super().__init__(mod)
        self._guide_spec = spec

    @cached_property
    def docstring(self) -> str:
        return self._rendered_docstring

    @cached_property
    def source_file(self) -> Path | None:
        return self._guide_spec.path

    @cached_property
    def source(self) -> str:
        return ""

    @cached_property
    def members(self) -> dict[str, pdoc.doc.Doc]:
        return {}

    @cached_property
    def own_members(self) -> list[pdoc.doc.Doc]:
        return []

    @cached_property
    def submodules(self) -> list[pdoc.doc.Module]:
        return []


class GuideIndexModule(pdoc.doc.Module):
    """Virtual package index for `icaldav.guides`, backed by `guides/index.md`."""

    def __init__(
        self,
        index_path: Path,
        guide_modules: list[MarkdownGuideModule],
        guide_names: set[str],
    ) -> None:
        mod = types.ModuleType(f"{PACKAGE_NAME}.guides")
        raw = index_path.read_text(encoding="utf-8")
        self._rendered_docstring = rewrite_guide_links(raw, guide_names, is_index=True)
        mod.__doc__ = self._rendered_docstring
        super().__init__(mod)
        self._guide_modules = guide_modules

    @cached_property
    def is_package(self) -> bool:
        return True

    @cached_property
    def docstring(self) -> str:
        return self._rendered_docstring

    @cached_property
    def source(self) -> str:
        return ""

    @cached_property
    def members(self) -> dict[str, pdoc.doc.Doc]:
        return {}

    @cached_property
    def own_members(self) -> list[pdoc.doc.Doc]:
        return []

    @cached_property
    def submodules(self) -> list[pdoc.doc.Module]:
        return list(self._guide_modules)


def _clean_sidebar_toc(toc_html: str | None) -> str:
    """Unwrap redundant outer H1 bullet and strip H3/H4 nesting from sidebar TOC."""
    if not toc_html:
        return ""
    cleaned = toc_html.strip()
    m = re.match(
        r"^\s*<ul>\s*<li>\s*<a\b[^>]*>.*?</a>\s*(<ul>.*</ul>)\s*</li>\s*</ul>\s*$",
        cleaned,
        flags=re.S,
    )
    if m:
        cleaned = m.group(1)
    inner = re.sub(r"^\s*<ul>\s*(.*?)\s*</ul>\s*$", r"\1", cleaned, flags=re.S)
    prev = None
    while prev != inner:
        prev = inner
        inner = re.sub(
            r"\s*<ul>\s*(?:<li>(?:(?!<ul\b).)*?</li>\s*)*</ul>",
            "",
            inner,
            flags=re.S,
        )
    if not re.search(r"<li\b", inner):
        return ""
    return f"<ul>\n{inner}\n</ul>"


def get_child_modules(
    parent_name: str, all_modules: dict[str, pdoc.doc.Module]
) -> list[pdoc.doc.Module]:
    """Return direct public child API modules under `parent_name`."""
    prefix = f"{parent_name}."
    return [
        mod
        for name, mod in sorted(all_modules.items())
        if name.startswith(prefix)
        and "." not in name[len(prefix) :]
        and not name[len(prefix) :].startswith("_")
        and name != f"{PACKAGE_NAME}.guides"
    ]


def _build_nav_metadata() -> (
    tuple[list[dict[str, Any]], dict[str, str], dict[str, str]]
):
    """Build sidebar sections, page titles, and GitHub edit URLs from GUIDE_SPECS."""
    sections_order: list[str] = []
    sections_map: dict[str, list[dict[str, str]]] = {}
    page_titles: dict[str, str] = {
        PACKAGE_NAME: "Overview & Quickstart",
        f"{PACKAGE_NAME}.guides": "Guides",
    }
    edit_urls: dict[str, str] = {
        PACKAGE_NAME: f"{GITHUB_BLOB_BASE}/README.md",
        f"{PACKAGE_NAME}.guides": f"{GITHUB_BLOB_BASE}/guides/index.md",
    }

    for spec in GUIDE_SPECS:
        if not spec.path.exists():
            continue
        if spec.section not in sections_map:
            sections_order.append(spec.section)
            sections_map[spec.section] = []
        sections_map[spec.section].append(
            {"module": spec.modulename, "title": spec.title}
        )
        page_titles[spec.modulename] = spec.title
        rel_path = spec.path.relative_to(ROOT_DIR).as_posix()
        edit_urls[spec.modulename] = f"{GITHUB_BLOB_BASE}/{rel_path}"

    nav_guide_sections = [
        {"title": sec, "items": sections_map[sec]} for sec in sections_order
    ]
    return nav_guide_sections, page_titles, edit_urls


def configure_pdoc(*, show_source: bool = True) -> None:
    """Configure pdoc templates, globals, and sidebar navigation metadata."""
    pdoc.render.configure(
        docformat="restructuredtext",
        edit_url_map={
            PACKAGE_NAME: f"{GITHUB_BLOB_BASE}/{PACKAGE_NAME}/",
        },
        footer_text="icaldav — Python CalDAV & WebDAV Library",
        mermaid=True,
        search=True,
        show_source=show_source,
        template_directory=TEMPLATE_DIR,
    )

    nav_guide_sections, page_titles, edit_urls = _build_nav_metadata()

    env_globals = cast(dict[str, Any], pdoc.render.env.globals)
    env_globals["nav_guide_sections"] = nav_guide_sections
    env_globals["nav_page_titles"] = page_titles
    env_globals["nav_edit_urls"] = edit_urls
    env_globals["get_child_modules"] = get_child_modules
    pdoc.render.env.filters["clean_sidebar_toc"] = _clean_sidebar_toc


def load_all_modules() -> dict[str, pdoc.doc.Module]:
    """Load all public Python modules in `icaldav` plus virtual Markdown guide modules."""
    all_modules: dict[str, pdoc.doc.Module] = {}
    for mod_name in pdoc.extract.walk_specs([str(PACKAGE_DIR)]):
        all_modules[mod_name] = pdoc.doc.Module.from_name(mod_name)

    guide_names = {spec.slug for spec in GUIDE_SPECS if spec.path.exists()}
    root_mod = all_modules.get(PACKAGE_NAME)
    readme_path = ROOT_DIR / "README.md"
    if root_mod is not None and readme_path.exists():
        root_mod.__dict__["docstring"] = rewrite_root_links(
            readme_path.read_text(encoding="utf-8"), guide_names
        )
    guide_modules = [
        MarkdownGuideModule(spec, guide_names)
        for spec in GUIDE_SPECS
        if spec.path.exists()
    ]

    index_path = GUIDES_SRC_DIR / "index.md"
    if guide_modules and index_path.exists():
        all_modules[f"{PACKAGE_NAME}.guides"] = GuideIndexModule(
            index_path, guide_modules, guide_names
        )
        for gmod in guide_modules:
            all_modules[gmod.modulename] = gmod

    return all_modules


def build_site(output_dir: Path, *, show_source: bool = True) -> None:
    """Render the complete documentation site to `output_dir`."""
    configure_pdoc(show_source=show_source)
    all_modules = load_all_modules()

    output_dir.mkdir(parents=True, exist_ok=True)

    for module in all_modules.values():
        out = pdoc.render.html_module(module, all_modules)
        outfile = output_dir / f"{module.fullname.replace('.', '/')}.html"
        outfile.parent.mkdir(parents=True, exist_ok=True)
        outfile.write_bytes(out.encode("utf-8"))

    index = pdoc.render.html_index(all_modules)
    if index:
        (output_dir / "index.html").write_bytes(index.encode("utf-8"))

    search = pdoc.render.search_index(all_modules)
    if search:
        (output_dir / "search.js").write_bytes(search.encode("utf-8"))

    llms_path = ROOT_DIR / "llms.txt"
    if llms_path.exists():
        guide_names = {spec.slug for spec in GUIDE_SPECS if spec.path.exists()}
        rendered_llms = rewrite_root_links(
            llms_path.read_text(encoding="utf-8"), guide_names
        )
        (output_dir / "llms.txt").write_bytes(rendered_llms.encode("utf-8"))

    print(f"Built {len(all_modules)} documentation pages in {output_dir}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build icaldav pdoc documentation.")
    parser.add_argument(
        "-o",
        "--output-directory",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Output directory for rendered HTML files (default: site/)",
    )
    args = parser.parse_args()

    if not GUIDES_SRC_DIR.exists() or not (GUIDES_SRC_DIR / "index.md").exists():
        print("Error: guides/ directory or index.md not found.", file=sys.stderr)
        return 1

    try:
        build_site(args.output_directory.resolve())
    except Exception as e:
        print(f"Error building documentation: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
