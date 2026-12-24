# RFC Groundtruth Tracking Rules

- **Account for 100% of normative sections:** Every section in `docs/rfcs/rfc*.txt` containing `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, or `SHALL NOT` must appear in `sections:` (or a section's `covers:` list) or `non_applicable_sections:` in `docs/rfcs/status/rfc*.yaml`. Verify with `./script/check-rfc-coverage --details`.
- **Keep `covers:` honest:** Only group sub-sections under `covers:` when they share the same implementation status. Never hide an unimplemented or partial `MUST` inside an `implemented`/`production_grade` parent.
- **Reserve `non_applicable_sections` for genuinely non-server clauses:** Use only for RFC 2119 boilerplate, client-only guidance, deployment/transport requirements (e.g., TLS), or meta intro paragraphs — never to punt an unimplemented server `MUST`.
- **Verify `production_grade` against actual code and live tests:** Never set `maturity: "production_grade"` unless every normative `MUST` in the section is verified in `icaldav/` and all linked spec invariants pass without `xfail`. Downgrade to `partially_implemented` / `prototype` and link a tracking issue whenever a `MUST` gap exists.
- **Audit RFCs mechanically:** When auditing an RFC, extract every normative section from `docs/rfcs/rfc*.txt` into a checkpoint table before inspecting code so no section can be silently skipped.
