# S37 — Windows User Experience — HANDOFF, slice 5/6 complete

Repo: `/home/hosi/dev/REA-Rufus/furus/`, branch `main`, start HEAD
`cdca100` (after slice 4). Prefix every cargo command with
`export PATH="$HOME/.cargo/bin:$PATH"`. No commit was made; the reviewer
owns commits. No push, no tag, no publish. The untracked, user-owned
`build/` directory at the repo root was never staged, deleted or touched.

## Current state

Slice 5/6 is **complete**: the Windows User Experience (WUE) modal is in
the Slint GUI, `GuiState` holds the seven choices plus the separately
captured host locale tag, and START for a Windows image opens the modal
before planning. OK validates through the existing core validators,
stores the value and calls the unchanged `session.start()` + render flow
that opens `CONFIRM DESTRUCTIVE WRITE`. Non-Windows images keep the
straight-to-confirm flow and the pre-S37 confirm hash.

Guardrails held: workspace `unsafe_code = "deny"`, binary/test
`#![deny(unsafe_code)]` (Slint macro expansion only), zero new crates,
no new production `.unwrap()`/`.expect()`, no new dependency.

## Completed work (file by file)

| File | Change |
|---|---|
| `crates/furus-gui/src/state.rs` | Added `use furus_core::windows::wue::host_locale_to_windows_tag` and `use furus_proto::WindowsCustomization`; `GuiState` gains `windows_customization: WindowsCustomization` and `host_locale_tag: Option<String>` (both default empty). `apply_image_metadata` installs Rufus-aligned defaults for Windows images and captures the host tag once; `begin_image_analysis` and non-Windows analysis reset both. Added `windows_options_summary()` with CLI-consistent labels. `build_plan_inner` emits `Some(clone)` only for Windows images with a non-empty customization, else `None`. Three new state unit tests. |
| `crates/furus-gui/ui/main.slint` | Nine WUE properties (`wue-visible`, seven form values, `wue-error`) and two callbacks (`wue-cancel-clicked`, `wue-ok-clicked`). Persistent scrim + centered card modal with a full-size `TouchArea`, `Palette`-based colors, the seven exact labels, inline error text and Cancel/OK footer. |
| `crates/furus-gui/src/main.rs` | Imports for `validate_username`, `validate_locale_tag`, `WindowsCustomization`. Added `wue_username_prefill()` ($USER sanitized by the shared validator, fallback `"User"`), `WueForm` (Slint snapshot + pure `into_customization` mapping), and the `Windows options:` line in `confirmation_facts`. START opens the modal for Windows images only; Cancel hides without planning; OK validates, stores, hides and calls the existing start/render. `render()` never writes `wue-visible`. |
| `crates/furus-gui/src/main_tests.rs` | Updated `confirmation_facts` call sites for the new `Option<&str>` argument; added tests for the confirmation line, toggle-off → toggle-on host-tag restoration, and username/locale validation errors. |
| `crates/furus-gui/tests/render_smoke.rs` | WUE state in the all-overlays smoke test; new `wue_modal_renders_with_contrast` asserting a redraw, `>= 3` distinct colors in the card, an `>= 40` RGB gap between the dominant surface color and the most contrasting color, and the top-center/center difference that proves a bounded card. |
| `size-baseline.json` | Refreshed with the sanctioned `cargo xtask size --write-baseline` after the genuine size-gate failure: furus **1,842,952 B** (unchanged), furus-helper **2,171,648 B** (unchanged), furus-gui **12,849,032 B** (+39,040). All inside budget. |
| `TECHNICAL.md` | New `S37 ... slice 5/6` section: modal state flow, persistent overlay and `TouchArea` rationale, Rufus-aligned defaults, host-locale provenance and toggle persistence, validation timing, confirmation summary, plan bridge, tests and size baseline. |
| `docs/handoffs/HANDOFF-S37-slice-5.md` | This file. |

## Gotchas

* The host tag is captured at image-analysis time into `host_locale_tag`,
  separate from `windows_customization.regional_locale`. Unchecking the
  locale box clears only the plan value on OK; re-checking restores the
  captured tag. If the host exposes no parseable locale, checking the box
  produces an inline error rather than an invented tag.
* `$USER` is only a prefill. The final username is trimmed and validated
  again on OK by the same shared validator, so a padded or reserved name
  still fails inline (the fallback is `"User"`).
* `wue-visible` is owned exclusively by START/Cancel/OK. Background
  renders (analysis, hotplug, run events) intentionally do not touch it.
* The GUI builds no WUE value until OK. Cancel and a validation failure
  both leave `GuiState` and the plan untouched; START queues as before
  when the image digest is still pending.
* A stock Windows install (every WUE box unchecked) serializes
  `windows_customization` as `None`, so its confirm hash matches the
  pre-S37 plan. The helper's slice-1 pre-flight still validates any
  hand-built plan independently.
* `cargo xtask ci` reports `cargo-audit` as SKIP here (not installed) and
  prints pre-existing `cargo-deny` duplicate `zbus`/`zbus_macros` warnings
  from Slint's dependency tree; both are environment/pre-existing, not
  gate failures.
* Loop-device, mount and full-write integration tests remain ignored in
  this environment (need root and a loop device), as in earlier slices.

## Exact next steps — Slice 6/6 (final gate and docs)

1. Run the full final gate from the repo root with
   `export PATH="$HOME/.cargo/bin:$PATH"`: `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets -- -D warnings`,
   `cargo test --workspace`, `cargo xtask ci`, `cargo xtask qa`,
   `cargo xtask dist`, `git diff --check`. Refresh the size baseline only
   with `cargo xtask size --write-baseline` if a real size drift occurs.
2. Add the S37 row to `README.md` (feature/parity overview) so the
   finished Windows User Experience flow is discoverable.
3. Create `docs/handoffs/HANDOFF-S37.md` summarizing all six slices,
   their schema/plan/hash invariants and the remaining manual sign-offs.
4. Hand the result to the reviewer for sign-off and commit. Do not push
   or publish; publication requires explicit user permission.

## Acceptance criteria

### Closed in slice 5

- `cargo fmt --all -- --check` — pass.
- `cargo clippy --workspace --all-targets -- -D warnings` — pass.
- `cargo test -p furus-gui` — pass (115 lib + 20 bin + 1 helper-wire + 6
  render-smoke tests).
- `cargo test --workspace` — pass.
- `cargo xtask ci` — pass after the sanctioned size-baseline refresh.
- `cargo xtask qa` — pass.
- `git diff --check` — clean.
- New state/main tests for WUE defaults, reset, hash contract, summary,
  toggle persistence and validation; new RGB-contrast modal smoke test.

### Still open / for later slices

- Slice 6: final full gate, `cargo xtask dist`, README S37 row and the
  consolidated `docs/handoffs/HANDOFF-S37.md`.
- Real-hardware Windows To Go write, boot and Setup verification with an
  unattended answer file remains a manual sign-off item (no display,
  removable device or Windows image in this environment).
- Reviewer sign-off and commit of this uncommitted slice; publication is
  not authorized.
