# HANDOFF — S40 (Rufus 4.16 parity), slice 5/9 part b: config, CLI and GUI wiring

Repo: `/home/hosi/dev/REA-Rufus/furus`, base `HEAD` `6ada889`, **uncommitted
work in tree** (this part plus the in-flight parts of slice 5 it wires).
Do not commit or push from this handoff; the reviewer audits and commits.
`cargo` needs `export PATH="$HOME/.cargo/bin:$PATH"`.

## What landed

- `crates/furus-core/src/config.rs` — `AdvancedConfig.enable_runtime_validation`
  (default `false`). The struct-level `#[serde(default)]` makes an old
  `[advanced]` table without the key load unchanged with the flag off, and a
  table carrying the key round-trips through an atomic save. Two new module
  tests: `advanced_toml_without_runtime_validation_key_loads_defaults` (forward
  compatibility), `advanced_runtime_validation_round_trips` (backward
  compatibility + atomic save). The key is a GUI seed only; the CLI never reads it.
- `crates/furus-core/src/planner/mod.rs` — `planner::Options.runtime_validation`
  rides unchanged into the built plan's `Options`; `false` serializes to
  nothing, so a plan built without the flag keeps the exact pre-S40 bytes and
  pre-S40 confirm hash, and turning the flag on moves the hash (it is part of
  the canonical options). `planner::set_runtime_validation(&mut plan, enabled)`
  flips the flag and re-seals by recomputing `plan.confirm` — the only
  sanctioned way to change the flag on a sealed plan. Module test asserts the
  hash moves on enable and matches the plain plan again after disabling.
- `crates/furus-cli/src/cli.rs` — `--runtime-validation` on both `plan` and
  `write`.
- `crates/furus-cli/src/main.rs` — `plan` passes the flag into
  `planner::Options` before `build`; `write` forwards it to `cmd_write`.
- `crates/furus-cli/src/commands/mod.rs` — `cmd_write` applies the override
  **after** the saved plan's confirm hash is verified: authenticate first, then
  `set_runtime_validation(&mut parsed, true)` re-seals (the re-seal is this
  stage's declared job, same `invalid_plan` failure class). The flag is gated
  on itself (`if runtime_validation`), so an absent flag never touches the
  plan: it can only ever turn validation on, never clear a `true` a plan
  already carries (mirrors the `win_image_index` override's one-way shape).
- `crates/furus-cli/src/output.rs` — `print_human_plan` prints
  `runtime-validation: yes` only when the flag is on; the off case prints
  nothing, so disabled human output is byte-identical to pre-S40. JSON output
  needs no line — the flag is in the plan serialization itself.
- `crates/furus-gui/src/state.rs` — `GuiState.runtime_validation`;
  `build_plan` copies it into `planner::Options.runtime_validation`, so the
  per-run choice rides into the sealed plan and its confirm hash.
- `crates/furus-gui/src/main.rs` — `Session::with_prefs` (the startup
  constructor; `Session::new` is the test shim delegating to it) seeds
  `state.runtime_validation` from `Config.advanced.enable_runtime_validation`;
  `render` mirrors the field into the UI property;
  `on_runtime_validation_toggled` copies the checkbox back into the state (and
  clears the note). The checkbox is **deliberately not persisted on toggle**:
  the GUI writes no config back, the config value is only a seed.
- `crates/furus-gui/ui/main.slint` — advanced-section checkbox
  "Verify copied media at boot (uefi-md5sum)" (English literal — no i18n msgid
  was minted for it), `runtime-validation-checked` property and
  `runtime-validation-toggled` callback routed through Rust like every other
  toggle.
- `crates/furus-cli/src/cli/tests.rs`, `crates/furus-cli/tests/cli.rs` —
  CLI coverage for the flag on both commands.
- `crates/furus-gui/src/main_tests.rs` — `config_seeds_runtime_validation_into_the_session_state`
  (config → state seed; default leaves the toggle off) and
  `runtime_validation_toggle_reaches_the_plan_and_off_keeps_the_key_absent`
  (on-plan serializes `"runtime_validation":true`; off-plan keeps the key
  absent entirely).
- `TECHNICAL.md` — appended
  `### slice 5/9 part b: config, CLI and GUI wiring` (config key and serde
  compatibility, planner field + re-sealing setter, CLI flag semantics on
  `plan`/`write`, GUI seed and non-persistence, conditional human line).

## Gates (all run from the repo root, PATH prefix as above)

- `cargo check --workspace --all-targets` — clean
  (`Finished \`dev\` profile [unoptimized + debuginfo] target(s) in 4.93s`).
- `cargo fmt --all` then `cargo fmt --all -- --check` — clean (`FMT_CLEAN`,
  no diff).
- `cargo clippy --workspace --all-targets -- -D warnings` — clean
  (`Finished \`dev\` profile [unoptimized + debuginfo] target(s) in 12.04s`).
- `cargo test -p furus-core config` — 25 passed, 0 failed
  (`test result: ok. 25 passed; 0 failed; 0 ignored; 0 measured; 1496 filtered out`),
  incl. the two new `config::tests::advanced_*_runtime_validation*` tests.
- `cargo test -p furus-core planner` — 25 passed, 0 failed
  (`test result: ok. 25 passed; 0 failed; 0 ignored; 0 measured; 1496 filtered out`),
  incl. `planner::tests::set_runtime_validation_flips_a_built_plan_and_reseals`.
  (The requested one-liner `cargo test -p furus-core config planner` cannot
  run as written — cargo takes a single TESTNAME filter — so it was run as
  two invocations, one per filter; both match 25 tests.)
- `cargo test -p furus-cli` — all passed: unit `17 passed; 0 failed`,
  integration `test result: ok. 73 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 34.81s`.
- `cargo test -p furus-gui` — all passed: lib `134 passed; 0 failed`,
  main unittests `29 passed; 0 failed`, `helper_wire` `1 passed`,
  `render_smoke` `7 passed`.
- `cargo test --workspace` — all green, 0 failed across every binary
  (notably core `1515 passed; 6 ignored`, cli `73 passed`, gui lib `134` +
  main `29`, proto `161 passed; 3 ignored`, helper `170 passed`).
- `cargo xtask contract --check` — clean
  (`contract: all identifiers match the single source of truth`; 10 PASS
  lines, 13 files scanned for namespace prefixes).

## Unproven / risky areas

- **The GUI checkbox is not exercised in a running UI.** The slint property,
  the toggle callback and the render wiring are covered only at the state /
  callback level (`main_tests.rs` calls `build_plan` directly); a real
  click-through of the checkbox in the running app was not performed here.
- The CLI flag semantics are unit/integration-test covered at the command
  layer; no privileged write run was performed, so the end-to-end path
  (plan → write → the validation pass of part a firing on a real device)
  remains covered only by the part a module tests and the privileged
  end-to-end suite.
- The "absent flag never clears a saved `true`" property is covered two ways:
  the `if runtime_validation` gate shape (same pattern as `win_image_index`),
  and `write_runtime_validation_turns_on_a_saved_plan_and_leaves_the_file`,
  whose second half writes a plan built with `plan --runtime-validation` bare
  and asserts the run succeeds with the plan file byte-identical. If a future
  change widens the gate to an unconditional `set_runtime_validation`, that
  test's byte-comparison is what catches it.
