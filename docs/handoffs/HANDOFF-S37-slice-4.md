# S37 — Windows User Experience — HANDOFF, slice 4/6 complete

Repo: `/home/hosi/dev/REA-Rufus/furus/`, branch `main`, start HEAD
`6e86322` (after slices 1-3). Prefix every cargo command with
`export PATH="$HOME/.cargo/bin:$PATH"`. No commit was made; the
reviewer owns commits. No push, no tag, no publish. The untracked,
user-owned `build/` directory at the repo root was never staged,
deleted or touched.

## Current state

Slice 4/6 is **complete**: the eight `furus plan --win-*` flags are
parsed, validated at CLI acceptance, sealed into the plan's existing
`Options.windows_customization` field, and rendered in human plan
output. No schema change, no GUI change and no confirm-hash change.
Guardrails held: workspace `unsafe_code = "deny"`, crate-level
`#![forbid(unsafe_code)]`, zero new crates, zero new production
`.unwrap()`/`.expect()`, and no behavior change when the new field is
`None`.

## Completed work (file by file)

| File | Change |
|---|---|
| `crates/furus-cli/src/cli.rs` | Eight documented `Command::Plan` flags after `--confirm-serial`: `--win-bypass-tpm`, `--win-bypass-nro`, `--win-local-user <USERNAME>`, `--win-match-locale`, `--win-locale <BCP47>`, `--win-disable-privacy`, `--win-disable-bitlocker`, `--win-ca-2023`. |
| `crates/furus-cli/src/main.rs` | Destructures the flags; next to the `cluster`/`confirm_serial` gates, trims both text values, validates with `furus_core::windows::wue::{validate_username, validate_locale_tag, host_locale_to_windows_tag}`, returns `Fail { exit: Usage, kind: "usage", message: <validator text> }` on bad input, builds `Some(WindowsCustomization)` only when a flag is set, and moves it into the `planner::Options` literal. |
| `crates/furus-core/src/planner/mod.rs` | `Options` gains documented `windows_customization: Option<WindowsCustomization>`; `build()` clones it into the built plan's `Options` instead of hardcoding `None`; the planner test-options literal passes `None`. `plan.confirm` computation is untouched. |
| `crates/furus-cli/src/output.rs` | `print_human_plan` prints one `Windows customization:` line between `options:` and `steps:` for a non-empty cfg, listing only the set tweaks. |
| `crates/furus-gui/src/state.rs` | The existing `planner::Options` literal passes `windows_customization: None`; GUI behavior unchanged (slice 5 adds the form). |
| `crates/furus-cli/tests/cli.rs` | `plan --help` asserts the eight spellings; three new `--dry-run` tests: round trip with four fields set (plus human line), invalid username/locale refusals, explicit-locale precedence and trimming. |
| `TECHNICAL.md` | New `S37 ... slice 4/6` section: flag mapping table, validation location, locale precedence, plan entry point, hash invariant, human output and tests. Corrected the slice-3 claim about `processorArchitecture="amd64"`: only the `to_go` pipeline test pins it; the generator's own unit tests do, the Standard Copy test does not. |
| `size-baseline.json` | Refreshed with `cargo xtask size --write-baseline` after the size gate genuinely failed: furus **1,842,952 B** (+8,912), furus-gui **12,809,992 B** (+384), furus-helper unchanged. All within budget. |
| `docs/handoffs/HANDOFF-S37-slice-4.md` | This file. |

## Gotchas

* `--win-locale` is not the global `--locale` (S24 CLI locale): the
  former is written into the installed Windows, the latter is the
  CLI's own display language and is still inert.
* Explicit `--win-locale` short-circuits `--win-match-locale`: the
  host-locale helper is never called when a tag is given, so tests
  need no environment mutation and precedence is deterministic.
* `--win-match-locale` alone can fail with a usage error when the host
  exposes no parseable `LC_ALL`/`LC_MESSAGES`/`LANG`; the message tells
  the user to pass `--win-locale`. This path is deliberately not
  covered by a unit test because it would need process-env mutation.
* A bad username/locale exits 1 with `kind: "usage"` and the validator
  text (including the `invalid input: ` prefix from `CoreError`), not
  with the planner's `invalid_input` kind.
* The last `Options` field is skipped when `None`, so plans without
  WUE keep their confirm hash; this is why `plan.confirm` was left
  byte-for-byte unchanged.
* `cargo xtask ci` reports `cargo-audit` as SKIP here (not installed) —
  a pre-existing environment limitation, not a gate failure.

## Exact next steps — Slice 5/6 (GUI WUE controls)

1. Add a Windows User Experience section to the Slint GUI (a modal or a
   form section) with one control per slice-2 field, including an
   explicit locale entry and a host-locale default action.
2. Reuse `furus_core::windows::wue::{validate_username,
   validate_locale_tag, host_locale_to_windows_tag}` in the headless
   GUI state, mirroring the CLI's trim → validate → store order and
   the explicit-locale precedence; do not duplicate validation rules
   in Slint.
3. Replace the `windows_customization: None` placeholder in
   `crates/furus-gui/src/state.rs::build_plan` with the GUI-built
   value and extend the GUI state tests (no window, device or helper
   in tests).
4. Keep the confirm-hash contract: no WUE choices means `None` and an
   unchanged plan hash. Re-run the full gate set and update
   `TECHNICAL.md` plus a new `HANDOFF-S37-slice-5.md`.

## Acceptance criteria

### Closed in slice 4

- `cargo fmt --all -- --check` — pass.
- `cargo clippy --workspace --all-targets -- -D warnings` — pass.
- `cargo test --workspace` — pass.
- `cargo xtask ci` — pass.
- `cargo xtask qa` — pass.
- `git diff --check` — clean.

### Still open / for later slices

- Slice 5: GUI WUE controls and their headless tests.
- Slice 6: end-to-end CLI/helper/GUI verification and final size
  baseline review.
- Real-hardware Windows To Go write, boot and Setup verification with
  an unattended answer file remains a manual sign-off item (no
  display, removable device or Windows image in this environment).
- Reviewer sign-off and commit of this uncommitted slice; publication
  is not authorized.
