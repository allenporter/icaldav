# Project Principles

Six design trade-offs guide `icaldav`'s public API, protocol behavior, architecture, and scope. For how these rules are enforced mechanically in CI, see [Architecture](../ARCHITECTURE.md), [Contributor Rules](../AGENTS.md), and [Spec Verification](../tests/spec/README.md).

## High-Level Defaults With Low-Level Escape Hatches

Keep the common case concise, strongly typed, and hard to misuse while keeping protocol primitives accessible. High-level entry points handle discovery, sync fallbacks, conflict safety, and resource cleanup automatically; callers who need raw iCalendar control or custom DAV wiring can drop down to the lower-level client and server layers without fighting the abstraction. Prefer typed domain models and wire tokens over raw XML or unparsed strings.

We resist mirroring every protocol knob in the high-level API. When a caller needs obscure headers, custom XML, or non-standard request sequencing, they should use the low-level layer rather than expanding high-level wrappers with rarely used flags.

## Strict Server, Tolerant Client

Ground protocol behavior in verbatim RFC text rather than folklore. When standards and real-world deployments diverge, the server and client follow different rules:

| Side | Rule |
| :--- | :--- |
| Server | Emit and enforce verbatim RFC `MUST`/`SHALL` requirements by default. Never silently relax server correctness to mirror a broken client or server; if real-world interoperability requires tolerating non-conformant clients, expose it as an explicit opt-in compatibility mode (like `ical` does) rather than weakening the default. |
| Client | Absorb documented third-party server quirks at the edges through explicit fallbacks. Client tolerance stops at silent data loss and security downgrades: never silently drop an unreadable item or weaken TLS and credential-stripping rules to appease a broken server. |

Model RFC-permitted choices (`SHOULD`/`MAY`) explicitly rather than baking in silent assumptions, treat `ical` as the single source of truth for iCalendar validity, and prove compliance against external test suites and live servers without masking wire bugs in tests.

## Local-First Predictability for Synced Clients

Real-world CalDAV servers disagree widely on server-side filtering and recurrence expansion. For synced clients, `icaldav` spends modest local storage to pull changes incrementally and evaluates timelines locally via `ical`. Single malformed items surface as per-item errors so one bad entry never aborts valid items or stalls sync progress.

Pulling full calendars locally trades disk space, memory, and initial sync time, making local-first caching a poor fit for very large shared calendars or ephemeral stateless workers. Stateless live requests therefore remain first-class, and the server implements spec-compliant query and free-busy evaluation.

## Embeddable by Design, Minimal by Scope

`icaldav` is designed to embed inside a host Python application's web framework, authentication, and storage layer—mounted under any URL prefix, with storage contracts decoupled from HTTP and post-commit mutation hooks so the host app owns its domain state. It can also run standalone as a lightweight server (via the companion CLI) for local development, testing, or simple self-hosting behind a reverse proxy.

Even when run standalone as a server, `icaldav` is a focused component—likely run in a container within a broader ecosystem—rather than a turnkey groupware suite: the host application or surrounding infrastructure owns TLS termination, user administration, backups, and process supervision. Keep runtime dependencies lean, require a concrete caller before adding new storage backends or abstractions, and stay async-native.

| Explicit Non-Goal | Boundary |
| :--- | :--- |
| Turnkey groupware | No web UI, user-management admin panel, or built-in TLS termination (delegate TLS to reverse proxies or host servers). |
| Synchronous wrapper API | Async-native only; no blocking compatibility layer. |
| Scheduling or iCalendar parsing | Calendar scheduling/iTIP is out of scope, and iCalendar parsing and recurrence evaluation belong in `ical`. |

## Safe, Bounded Defaults

Refuse unsafe configurations at startup, surface concurrent edit conflicts loudly, and cap untrusted work by default:

| Area | Default Behavior |
| :--- | :--- |
| Security | Fail closed when authentication or access control is misconfigured, deny unknown authenticated principals, require TLS for cleartext credential schemes, strip credentials on cross-origin redirects, and route all XML parsing through a single hardened entry point. |
| Concurrency | Enforce strong conditional-write checks on client edits and fail loudly on conflict rather than silently overwriting edits from another client. |
| Resource bounds | Cap resource sizes, XML payloads, batch query sizes, recurrence expansions, request timeouts, redirect hops, and tombstone retention, and stream arbitrary WebDAV bodies. |

We accept intentional friction from these defaults: an unconfigured server refuses to start, concurrent edits fail instead of clobbering, and oversized payloads are rejected. Callers operating on trusted networks or unusually large calendars must widen limits or disable guards explicitly.

## Mechanically Enforced Boundaries and Narrow Public Contracts

Enforce architectural boundaries in CI instead of relying on tribal knowledge. Keep package layers strictly acyclic and keep the generic WebDAV stack free of CalDAV or iCalendar dependencies so it stays independently reusable and testable.

Only explicitly exported symbols are public API; internal modules may change freely. We accept small upfront layering ceremony and pre-1.0 breaking cleanups when an abstraction is wrong rather than accumulating cross-layer shortcuts or compatibility shims.
