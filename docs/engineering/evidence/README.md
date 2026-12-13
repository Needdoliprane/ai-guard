# Historical Evidence Archive Policy (`docs/engineering/evidence/`)

This directory preserves **dated historical qualification evidence** (`2026-10-29` through `2026-11-25`) recorded during earlier development stages of `ai-guard`, in accordance with the non-destruction invariant in [`AGENTS.md`](../../../AGENTS.md).

## Retention & Non-Transfer Rules (`HYP-GRD-021`)

1. **Non-destructive archival**: dated evidence files under `docs/engineering/evidence/2026-*/` are preserved verbatim as historical logs of what was observed at their recorded dates, git commits, and host environments.
2. **No qualification transfer**: per [`AGENTS.md`](../../../AGENTS.md), historical evidence **never** qualifies the current checkout, another worktree, or a release candidate. Current qualification proofs live in [`HANDOFF.md`](../../../HANDOFF.md), [`docs/engineering/VALIDATION.md`](../VALIDATION.md), and [`docs/engineering/CURRENT_STATE.md`](../CURRENT_STATE.md).
3. **Retired paths and anchors**: historical logs contain non-portable absolute host paths (218 occurrences recorded during the `HYP-GRD-021` audit), one relative reference to a retired migration source (`migration.rs`), and five older heading anchors. These references are **intentionally left frozen** inside the dated archives:
   - Retired V0/Legacy migration code MUST NEVER be restored merely to satisfy a historical archive link (`AGENTS.md` V1 scope).
   - Active documentation link verification (`tests/dashboard_guide_links.rs` and active EN/FR guide checks) enforces **`0` broken local links** across all active documentation (`README*.md`, `HANDOFF.md`, `docs/*.md`, `docs/setup/**`, `docs/engineering/*.md`) while explicitly excluding immutable dated snapshots under `docs/engineering/evidence/2026-*/`.
