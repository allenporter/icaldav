---
trigger: glob
globs: "**/guides/**, **/README.md, **/ARCHITECTURE.md, **/CONTRIBUTING.md, **/llms.txt, **/script/build_doc.py"
description: Altitude model, voice, and grading rubric for user, technical article, and architecture documentation.
---

# Documentation Style & Altitude Rules

`icaldav` is built around **two equal core pillars**—an async CalDAV client with a local-first sync engine and an embeddable `aiohttp`/ASGI 3.0 CalDAV server—layered on a **standalone async WebDAV stack** (`icaldav.webdav`), with the `icaldav` CLI as a companion tool.

Every documentation file in `icaldav` serves a specific audience at a specific altitude. Keep each page focused on its tier, link cleanly up or down to other tiers, and verify every API claim and code snippet against the live codebase.

## 1. The Altitude Model

| Tier | Files | Audience | What belongs here | What never belongs here |
| :--- | :--- | :--- | :--- | :--- |
| **30,000 ft — Orientation** | `README.md` (~140–190 lines), `llms.txt` | First-time Python developer or AI agent evaluating `icaldav` | Show-first pitch + offering snapshot, install & runtime footprint (`aiohttp`, `aiosqlite`, `ical`, Python 3.12+), minimal quickstarts (client sync + embeddable server + CLI), honest tradeoffs & non-goals, 1-hop links down to guides, principles, and API docs | Marketing "Why X?" essays before code, RFC numbers or DAV wire jargon in the opening paragraphs, raw compliance dumps, internal XML/engine helpers, duplicated guides |
| **10,000 ft — Library How-To Guides** | `guides/*.md` listed under **Using `icaldav`** in `guides/index.md`, `examples/README.md` | Python developer integrating `icaldav` | Runnable <30s workflows: client auth/discovery, `CalDavSyncManager` sync + local `ical` timeline queries, embedding `CalDavRouter` (`aiohttp` / ASGI 3.0) or standalone `WebDavRouter`, `SQLiteStore`/`FilesystemStore`/`DirectoryStore`/`MemoryStore`, CLI usage | Deep RFC XML wire transcripts, compliance harness internals, contributor/CI setup |
| **Deep Dives — Technical Articles** | `guides/*.md` listed under **Technical Articles** in `guides/index.md` | Calendar and protocol engineering community | In-depth essays explaining *why* CalDAV/WebDAV, RFC 6578 sync-collection vs. ETag fallback, ACL/lock/ETag preconditions, real-world server quirks, and spec verification work the way they do. Link up to How-Tos for quick usage and down to `ARCHITECTURE.md` for architecture maps | Stale code claims, raw module inventories copied from `ARCHITECTURE.md`, AI writing tells, unverified snippets |
| **1,000 ft — API Reference** | `pdoc` output generated via `script/build_doc.py` from `icaldav/__init__.py` and submodule docstrings | Developer looking up exact contracts | Exact signatures, types, exceptions, and submodule contracts (`icaldav.client`, `icaldav.server`, `icaldav.store`, `icaldav.engine`, `icaldav.xml`, `icaldav.webdav`, `icaldav.cli`, `icaldav.protocol`) | Long narrative tutorials better suited to `guides/` |
| **Ground Level — Architecture & Contributor** | `ARCHITECTURE.md`, `CONTRIBUTING.md`, `AGENTS.md`, `docs/PRINCIPLES.md`, `docs/*.md`, `tests/spec/AGENTS.md`, `tests/spec/README.md` | Maintainers and contributors | Durable design trade-offs (`docs/PRINCIPLES.md`, kept free of volatile symbol names), contributor workflows (`CONTRIBUTING.md`), layer boundaries (`server -> xml -> engine -> store`), store schemas, compliance baselines, dev/test/lint/doc/spec-verification commands | End-user marketing pitch or introductory quickstarts |

## 2. Core Principles

### Golden Altitude Rule
Keep each document at its assigned altitude. Link down for deeper mechanics and link up for orientation or quick recipes; never inline lower-altitude reference tables or duplicate a guide across two pages.

### 30,000 ft Contract (`README.md` & `llms.txt`)
When editing or reviewing `README.md` or `llms.txt`, enforce these additional gates against `docs/PRINCIPLES.md`:
- **Show-first flow**: Lead with a 1-sentence pitch and a compact offering snapshot, then Installation, Quickstarts, and CLI before Trade-offs & Comparison and the Documentation router. Keep RFC numbers and DAV wire jargon out of the opening paragraphs.
- **Offering & scope honesty**: Give equal billing to the CalDAV client/sync engine and embeddable server, position `icaldav.webdav` and the CLI accurately, and state explicit non-goals plainly.
- **Safe defaults in quickstarts**: Show `result.errors` in client sync, explain the fail-closed ACL startup requirement (`default_user` vs. `HttpAuthConfig`) in the server quickstart, and use environment variables (`ICALDAV_PASSWORD`, `ICALDAV_USERNAME`, `ICALDAV_CLIENT_SECRET`) instead of argv secret flags (`-p`, `--client-secret`).
- **1-hop routing & `llms.txt` parity**: Every external offering and contributor entry point must be reachable in one click from `README.md`, and `llms.txt` must stay in lockstep with `README.md`, package `__all__` exports, and `icaldav/cli/` subcommands.
- **Hard disqualifiers (automatic fail)**: Broken imports or unverified snippets, missing fail-closed auth caveats, `file://` links, `pyproject.toml` dependency/version drift, or `README.md` exceeding 220 lines.

### Explicit Optionality & Honest Tradeoffs
Be direct about defaults, costs, and alternatives:
- **Local-first sync vs. server-side queries**: Explain why `icaldav` caches raw `.ics` locally and delegates recurrence/timeline evaluation to `ical` instead of relying on brittle server-side `calendar-query` implementations, and note the local storage tradeoff.
- **Dual-path sync**: Explain when `CalDavSyncManager` uses RFC 6578 `sync-collection` delta sync versus automatic ETag diff fallback for servers without RFC 6578 support.
- **Fail-closed auth & ACL defaults**: State exact authentication and permission behavior rather than leaving defaults vague.
- **Storage backends**: Clarify when to use `SQLiteSyncCache` (client sync), `SQLiteStore` (persistent server), or in-memory stores (tests/ephemeral servers).
- **Honest library comparisons**: Compare `icaldav` fairly with `python-caldav` and raw WebDAV tools (async-native `aiohttp` + `ical` Pydantic models + embeddable server versus sync-first maturity or lighter dependencies).

### One Topic Per Page & Single Source of Truth
Each guide owns one clear subject. Define each option, command, or concept in one canonical place and link to it from everywhere else so docs do not drift out of sync.

### Grounded in Verified Code & Synced with `script/build_doc.py`
- Verify every module path, class, method signature, and CLI flag against the current source before publishing (`icaldav/__init__.py` is intentionally minimal, so examples should use canonical submodule imports).
- Author cross-guide links as relative `.md` paths (for example, `sync.md` or `guides/sync.md`) so they work both on GitHub and in `pdoc` HTML output. Never commit `file://` URIs.
- Run `uv run python script/build_doc.py` (or `python3 script/build_doc.py`) to confirm the `pdoc` site builds cleanly, execute runnable code snippets against the working tree, and run `./script/lint` before pushing.

### Friendly, Human Voice
- Write in second person, present tense, and active voice ("Pass a collection URL and store..." rather than "A collection URL and store should be passed...").
- State exact behavior, defaults, and failure modes instead of hedging ("raises `DavHttpError` when..." rather than "typically handles..." or "generally helps..."), and never invent unanchored numbers, percentages, or performance claims without backing code or benchmarks.
- Start directly with what the tool, module, or feature does and stop when the facts are done; cut throat-clearing intros ("In today's...", "At its core...", "Here is an overview of...") and formulaic wrap-ups ("Overall,", "In conclusion,", "Key takeaways:", "Looking ahead...").
- Avoid repetitive AI rhetorical templates: negative parallelisms ("not just X, but Y"), compulsive triplets ("fast, reliable, and scalable"), inflated significance ("pivotal", "testament", "game-changer"), and empty interpretive tack-ons ("...highlighting its commitment to...").
- Cut SaaS and AI excess vocabulary such as *"robust"*, *"seamlessly"*, *"effortlessly"*, *"delve"*, *"leverage"*, *"streamline"*, *"empower"*, *"elevate"*, *"cutting-edge"*, *"comprehensive"*, *"landscape"*, *"tapestry"*, *"just work"*, *"complete, modern solution"*, or *"Performance Heroics"*.
- Prefer clear prose and concrete examples over bold-prefix prose bullet lists (`- **Catchy Label**: ...`) or deeply nested bullet soup. Use numbered lists for sequential steps and tables for structured comparisons or inventories, and avoid numbering markdown headings (`## 1.`, `### 2.`) unless critical to readability so insertions do not trigger re-numbering churn.
- Skip decorative emojis in headings or bullets (`🚀`, `✨`, `📦`), ASCII divider banners, unverified badges, and boilerplate sections (*Troubleshooting*, *Roadmap*, ASCII directory trees) that only hold generic filler or quickly go stale.
- Use em dashes sparingly and vary sentence length naturally; prefer commas, parentheses, or shorter sentences.
- Describe current behavior directly rather than narrating refactor or edit history ("We used to do X, now we do Y"). In docstrings and code comments, explain *why* (invariants, edge cases, RFC/server constraints) rather than restating obvious syntax or duplicating type annotations on trivial helpers.

## 3. Five-Point Grading Rubric (0–10)

Score each documentation change or page across five dimensions (0–2 points each). **Ship bar: 9–10 total, with no `0` in any category.**

| Dimension | 0 (Needs Rework) | 1 (Acceptable, Gaps Remain) | 2 (Ship-Ready) |
| :--- | :--- | :--- | :--- |
| **1. Altitude Fit** | Mixes tiers freely (e.g., XML codec internals in `README.md` or marketing fluff in `ARCHITECTURE.md`) | Mostly on-tier with minor leaks or missing up/down links | Strictly matches its tier in the altitude table and links cleanly up/down |
| **2. Time-to-First-Answer** | Reader must hunt through narrative or multiple files for the primary task | Main answer is present but buried below long context or incomplete | Target reader gets a runnable or actionable answer within seconds |
| **3. Optionality & Honest Tradeoffs** | Hides defaults, storage tradeoffs, or protocol limits; makes exaggerated claims | Mentions caveats but leaves defaults or alternatives vague | Clearly states defaults vs. opt-ins (sync path, auth/ACL, stores) and honest tradeoffs |
| **4. Single Source of Truth** | Duplicates whole guides, flag tables, or command lists across pages | Small overlaps exist between sibling docs | One topic per page; cross-references canonical docs instead of duplicating |
| **5. Code & Build Accuracy** | Broken imports, stale APIs, `file://` links, or failing `build_doc.py` | Minor drift or unverified snippet, but structure and build work | Every symbol, snippet, relative `.md` link, `script/build_doc.py`, and `./script/lint` verified |
