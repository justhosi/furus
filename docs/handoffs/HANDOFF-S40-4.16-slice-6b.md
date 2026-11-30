# S40 Rufus 4.16 slice 6/9 part b — extended-label CLI and GUI wiring — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`. HEAD at start: `77756b1`
(slice 6/9 part a, committed). This slice is **implemented and
gate-verified but NOT committed** — the reviewer audits and commits it.
Nothing may be pushed or tagged without explicit user permission.
`cargo` lives in `~/.cargo/bin`; every command below was prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`.

## What landed

Part a added `planner::Options.extended_label` and the pipeline pass
that drops `autorun.inf` + `autorun.ico` at the media root (Rufus 4.16
`IDC_EXTENDED_LABEL`, ported from `SetAutorun` / `ExtractAppIcon`), but
no front end could turn the option on. This slice wires the flag
through both front ends:

- **`crates/furus-cli/src/cli.rs`** — `--extended-label` on both
  `plan` and `write` (mirrors `--runtime-validation`).
- **`crates/furus-cli/src/commands/mod.rs`** — `cmd_write` takes the
  flag; after the saved plan's own confirm hash is verified it calls
  the new `planner::set_extended_label(&mut plan, true)`.
- **`crates/furus-core/src/planner/mod.rs`** — new
  `set_extended_label`, which flips the option and re-seals the
  confirm hash exactly the way `build` does; doc comment on
  `Options.extended_label` now describes both front ends instead of
  deferring part b. Unit test
  `set_extended_label_flips_a_built_plan_and_reseals`: flip-on moves
  the confirm hash, flip-off restores the pre-S40 hash.
- **`crates/furus-cli/src/main.rs`** — both subcommand destructures
  pass the flag through to `cmd_plan` (via
  `planner::Options { extended_label: *extended_label, .. }`) and
  `cmd_write`.
- **`crates/furus-cli/src/output.rs`** — human rendering prints
  `extended-label: yes` only when the flag is set, same shape as the
  `runtime-validation: yes` line.
- **`crates/furus-gui/src/state.rs`** — `build_plan_inner` now passes
  `extended_label: self.extended_label` instead of the hardcoded
  `false`. The GUI checkbox already existed (bound to
  `IDC_EXTENDED_LABEL`, text "Create extended label and icon files");
  the `GuiState` field was simply never passed to the planner. The GUI
  toggle is **not persisted back** — like `runtime_validation`, a
  per-run choice.

## Gates (turn-on-only override semantics)

The flag is deliberately gated on itself, like `--runtime-validation`:

- **On `plan`:** the option seeds the planner, so the sealed plan
  serialises `extended_label: true` in its canonical options JSON
  (moving the confirm hash). `false` serialises to nothing — a plan
  built without the flag keeps the pre-S40 bytes.
- **On `write`:** the saved plan's own confirm hash is verified
  *first*; only then does `set_extended_label` flip the option and
  re-seal in memory. Absent, the saved choice stands, so the flag can
  **never clear a `true`** a plan already carries. There is nothing to
  validate (upstream gates the pass on the checkbox alone — no
  filesystem or image restriction, it runs inside the file-copy path,
  which furus matches); the re-seal is the whole job. The plan file's
  bytes are never rewritten.
- **Human output:** the `extended-label: yes` line appears only when
  the flag is on; the off case keeps the original human bytes.

## New tests

- `crates/furus-core/src/planner/mod.rs`:
  `set_extended_label_flips_a_built_plan_and_reseals`.
- `crates/furus-cli/src/cli/tests.rs`:
  `extended_label_parses_on_plan_and_write_and_defaults_to_off`
  (mirrors
  `runtime_validation_parses_on_plan_and_write_and_defaults_to_off`).
- `crates/furus-cli/tests/cli.rs` (mirrors the runtime-validation pair):
  - `plan_extended_label_round_trips_and_stays_absent_by_default` —
    plan JSON contains `extended_label: true` only with the flag (the
    key is absent entirely without it) and the human line
    `extended-label: yes` only when on.
  - `write_extended_label_turns_on_a_saved_plan_and_leaves_the_file` —
    `write --extended-label` on a saved plain plan succeeds end to end
    over the device-file seam and leaves the plan file bytes
    untouched; a plan built with `plan --extended-label` still runs
    when `write` is called bare, and the file keeps its bytes.
- `crates/furus-gui/src/state.rs`:
  `extended_label_toggle_reaches_the_plan_and_off_keeps_the_key_absent`
  (mirrors `runtime_validation_toggle_reaches_the_plan_and_off_keeps_the_key_absent`
  in `main_tests.rs`, reusing the `analyzed_state_with_label` helper):
  `extended_label = true` yields `Plan.options.extended_label == true`
  with the key present in the serialized JSON; off omits the key
  entirely.

## Docs

- `TECHNICAL.md` — appended
  `### slice 6/9 part b: CLI and GUI wiring` to the slice-6 section.
- `docs/handoffs/HANDOFF-S40-4.16-slice-6b.md` — this file.

## Gate results — exact tails

1. `cargo fmt --all -- --check` → exit 0, no output.
2. `cargo clippy --workspace --all-targets -- -D warnings` → exit 0,
   `Finished \`dev\` profile [unoptimized + debuginfo] target(s)`.
3. `cargo test -p furus-cli` → exit 0,
   `test result: ok. 75 passed; 0 failed; ...` (integration binary).
4. `cargo test -p furus-gui` → exit 0, 135 lib tests
   (`test result: ok. 135 passed; 0 failed; ...`), all other
   binaries 0 failures.
5. `cargo test --workspace` → exit 0, all result lines ok (see
   reviewer's own run; no failures, no new ignores).

## Next

- **Part c — Syslinux `Replacer`:** not started, do not begin from
  this file; wait for the main session's diagnosis and a single
  command handoff.
- **Part d — UDF/ISO bounds:** after part c.
- Reviewer sign-off and commit are pending; no push or tag without
  explicit user permission.
