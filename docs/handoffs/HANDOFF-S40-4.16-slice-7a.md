# S40 4.16 slice 7/9 part a — GUI read-back verification and Linux persistence — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Starting HEAD
was `ad8a5379` (slice 6/9); this slice is **implemented and
gate-verified but NOT committed** — the reviewer audits and commits
it. Nothing may be pushed or tagged without explicit user permission.
`cargo` lives in `~/.cargo/bin`; every command below was prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`. The untracked `build/`
directory is the user's and was never staged or touched.

Tag for this work: **Slice 7/9 part a**. The remaining slice 7/9 work
(part b and beyond) is owned by the main session; do not start it
here.

## Scope

The GUI hardcoded `verify: false` and `persistence: false` in
`build_plan_inner` although `planner::Options` and the sealed plan's
proto (both **required** fields, always serialised) already carry
them, and the CLI already has `--verify` / `--persistence`. Slice 7a
exposes the two toggles as advanced-section checkboxes and routes
them into the plan values. No proto change, no planner change, no CLI
change, no new crates.

## What changed, file by file

- **`crates/furus-gui/src/state.rs`**
  - `GuiState` gained `pub verify: bool` and `pub persistence: bool`,
    both default `false` in `Default`.
  - `verify` is seeded once at session start from
    `Config.advanced.verify` (the pre-existing `[advanced]` key in
    `crates/furus-core/src/config.rs`); **`persistence` has no config
    key** — none exists in `AdvancedConfig`, so it always starts off
    and is a per-run choice only.
  - `build_plan_inner` passes `verify: self.verify` and
    `persistence: self.persistence && self.persistence_available()`.
  - New `pub fn persistence_available()`: true only when the analysed
    image's `ImageReport.persistence` (`Option<String>`,
    persistence-mode label) is `Some`. Whenever the report is `None`,
    the plan value is forced `false` regardless of the state field.
  - New `pub fn format_options_summary()`: `None` when both toggles
    are off (and `persistence` omitted when unsupported), labels
    `verify` / `persistence` matching the CLI's `options:` output
    (`crates/furus-cli/src/output.rs`).
  - **Re-analysis resets the persisted selection on both analysis
    entry points**: `self.persistence = false` in
    `begin_image_analysis` and in `apply_image_metadata` (matching
    the `wim_image_index` reset). `verify` is not image-dependent and
    is deliberately not reset.
- **`crates/furus-gui/ui/main.slint`** — properties
  `verify-checked` / `persistence-checked` (in-out) and
  `persistence-available` (in), callbacks `verify-toggled()` /
  `persistence-toggled()`, and two checkboxes in the advanced
  format-options section below the runtime-validation row:
  "Read-back verification" (`enabled: root.form-enabled`) and "Linux
  persistence" (`enabled: root.form-enabled &&
  root.persistence-available`). English literals like the
  runtime-validation row; **no colours added** (toolkit default
  styling only, per the `Palette.*`-only rule).
- **`crates/furus-gui/src/main.rs`**
  - `Session::with_prefs` seeds
    `state.verify = prefs.config().advanced.verify` (mirrors the S40
    part b runtime-validation seed; nothing written back).
  - `render` mirrors `set_verify_checked(state.verify)`,
    `set_persistence_available(state.persistence_available())` and
    `set_persistence_checked(state.persistence_available() &&
    state.persistence)` — an unsupported image renders unchecked and
    disabled.
  - Two handlers following the existing `on_quick_format_toggled`
    pattern (mutate state, clear note, re-render). The persistence
    handler re-applies the availability gate:
    `persistence = checked && persistence_available()`. No prefs are
    persisted back.
  - `confirmation_facts` gained a third parameter
    (`format_options: Option<&str>`) and prints one extra
    `Format options: verify, persistence` line when the summary is
    non-empty; the confirm render call passes
    `state.format_options_summary().as_deref()`.
- **`crates/furus-gui/src/main_tests.rs`** — the three pre-existing
  `confirmation_facts` tests updated for the third parameter, plus
  new tests listed below.

## Tests (what is actually verified)

All tests are **headless state tests plus the offscreen render
smoke**; there is **no live UI click-through** of the new checkboxes
(see Limitation). The checkbox enable/disable behaviour is verified
through `GuiState` facts, the `render` mirroring and the handler
gates, not by driving a real window.

- `state::tests::verify_toggle_reaches_the_plan_and_defaults_to_false`
  — default plan serialises `"verify":false`; toggled plan serialises
  `"verify":true` (the field is required, so the key is always
  present; only the value is asserted).
- `state::tests::persistence_rides_into_the_plan_only_when_the_image_supports_it`
  — with `report.persistence = Some("persistence")` the plan carries
  `options.persistence == true` and stamps the two-partition
  `Layout::Persistence` mkpart; with `report.persistence == None` the
  plan value is forced `false` while the state field stays set; and a
  re-analysis (`select_image`) resets the selection to `false`.
- `state::tests::format_options_summary_lists_only_the_enabled_toggles`
  — `None` for a stock plan, `"verify"`, `"verify, persistence"` as
  toggles come on, and `persistence` drops out again when the report
  loses its mode.
- `main_tests::config_seeds_verify_into_the_session_state_and_persistence_starts_off`
  — a temp `[advanced] verify = true` config seeds `state.verify`
  through `Session::with_prefs`; the default config leaves verify
  off; `state.persistence` is off in both cases (no config key).
- `main_tests::verify_reaches_the_plan_and_persistence_is_gated_by_the_report`
  — on the raw-image fixture both required keys serialise `false` by
  default; toggling on moves `verify` into the plan while
  `persistence` stays forced `false` (raw report fills no mode).
- `main_tests::confirmation_facts_show_format_options_only_when_present`
  — the `Format options:` line appears only when a toggle is enabled;
  the original destructive warning is untouched.
- The offscreen render smoke (`tests/render_smoke.rs`, 7 tests) still
  compiles and renders the whole window with the new controls wired
  but unexercised — it proves the `.slint` file is valid and the
  property/callback wiring compiles, nothing more.

## Gates (all five, exact tails)

Every command run as
`export PATH="$HOME/.cargo/bin:$PATH"; cargo …` in the repo root.

1. `cargo fmt --all -- --check` — clean (one `state.rs` test-format
   diff found by the initial check was fixed by running
   `cargo fmt --all`; the re-check produced no output).
2. `cargo clippy --workspace --all-targets -- -D warnings` —
   ```
   Finished `dev` profile [unoptimized + debuginfo] target(s) in 9.44s
   ```
   No lint fired; no `#[allow]` was added anywhere in this slice.
3. `cargo test -p furus-gui` —
   ```
   test result: ok. 138 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.96s
   test result: ok. 32 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s
   test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.17s
   test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   ```
4. `cargo test --workspace` — exit 0; every suite line
   `test result: ok.` (largest suites: 1545 passed / 6 ignored
   (furus-core), 170 passed (furus-linux), 161 passed / 3 ignored
   (CLI); no failures anywhere).
5. `cargo xtask contract --check` —
   ```
   contract: all identifiers match the single source of truth
   ```
   (exit 0).

## Limitations and risks

- **No live UI click test.** The environment has no interactive
  display budget for driving the real window: checkbox toggling is
  verified headlessly (`GuiState` setters, `render` mirroring, and
  the handler gates); the offscreen render smoke only proves the
  window still builds and paints with the new controls present. The
  reviewer should not assume a human click-through happened.
- **Persistence is report-gated, not layout-gated, in the GUI.** The
  checkbox is offered whenever `report.persistence` is `Some`, even
  if the current bootloader/scheme choice would make the planner
  refuse (e.g. Windows To Go). That refusal surfaces at plan time as
  a normal `GuiError::Plan` status, like every other planner refusal;
  duplicating the layout rule in the checkbox was deliberately not
  done.
- **Persistence plans for dd-mode writes** were exercised only at the
  plan level (`Layout::Persistence` mkpart); the executor semantics
  (256 MiB ext4 tail via mkfs/debugfs) are earlier-slice work,
  unchanged and untested here.
- The GUI's `verify` seed changes the plan (and therefore the confirm
  hash) only when the user's config has `[advanced] verify = true`;
  the default config keeps the pre-slice bytes (`"verify":false` is
  required and serialises in both states either way).

## Next steps for the reviewer

1. Review the diff (no commit exists yet); run any subset of the
   gates above if desired.
2. Commit on `main` with the slice tag in the message. Never push.
3. Hand the next slice (7/9 part b or the main session's next
   command) back to the orchestrator.
