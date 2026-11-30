# S40 4.16 slice 7/9 part c — GUI standalone boot modes (FreeDOS / MS-DOS / non-bootable) — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Starting HEAD
was `33e6b84` (slice 7/9 part b); this slice is **implemented and
gate-verified but NOT committed** — the reviewer audits and commits
it. Nothing may be pushed or tagged without explicit user permission.
`cargo` lives in `~/.cargo/bin`; every gate below was run with
`export PATH="$HOME/.cargo/bin:$PATH"`. The working tree contains only
this slice's twelve modified files (list below); nothing was staged.

Tag for this work: **Slice 7/9 part c**.

## Scope

The Boot selection combo already listed `FreeDOS`, `MS-DOS` and
`None (non-bootable)`, but every choice required an analysed image.
Slice 7c makes the three standalone: they plan a freshly formatted
medium with no image at all, `build_plan` succeeds with
`BootloaderOpt::{Freedos, MsDos, None}` and the right bootloader step,
and — because a plan the GUI can produce must also be executable —
the helper and CLI preflight skip the image checks for exactly that
plan shape while keeping every other rule fail closed. No new crates;
`furus-proto` and `PLAN_VERSION` untouched; the plan is sealed by the
existing planner and confirm hash.

## The write-time signal (as required, one pair)

`furus_core::planner::standalone_plan(plan) -> bool`: the plan's image
reference is the **empty path** placeholder AND the plan's bootloader
step carries **Freedos, MsDos or None**. A real image path is never
standalone, whatever the bootloader (the CLI's `msdos` plans carry and
still re-verify their detection-record image). The fail-closed
complement is pinned: an empty image path with an image-bound
bootloader is refused by both gates with the same message —
`"the plan carries no image reference; this bootloader transfers an
image - rebuild the plan"` (helper code `invalid_step`, preflight kind
`invalid_plan`). No new plan field was invented.

## What changed, file by file

- **`crates/furus-core/src/planner/mod.rs`** — `Options.no_image`
  (front-end-side; the CLI literal gained `no_image: false` only);
  `build` refuses `no_image` with any other bootloader and with
  persistence; `steps()` plans no write step for the accepted modes;
  `bootloader_flag_name` helper; public `standalone_plan`; 4 new tests.
- **`crates/furus-core/src/boot/msdos.rs`** — public `check(dir)`
  metadata-only gate; `read_one` split into `check_one` + byte read so
  `load` and `check` are one contract (refusal messages pinned
  byte-equal for missing file / directory slot / symlink slot /
  oversize file). Symlinks are refused, never resolved — exactly what
  the executor's `MsDosFiles::load` does at install time.
- **`crates/furus-core/src/pipeline/bootloader/mod.rs`** — an empty
  image path with `Freedos`/`MsDos` short-circuits after `check_mode`
  and the FAT32 gate, before the `Iso|Raw` image-kind gate the
  placeholder could not pass.
- **`crates/furus-helper/src/validate.rs`** — rule 6 and
  `verify_image_digest` skip `standalone_plan` plans; empty-path
  refusal inside `check_image`; 4 new tests (non-bootable accept,
  FreeDOS accept, MS-DOS-with-folder accept, empty-path+Grub2 refuse).
- **`crates/furus-cli/src/preflight.rs`** — `check_image` skips
  standalone plans, refuses the empty path with the same pinned
  message (kind `invalid_plan`); 3 new tests in
  `crates/furus-cli/src/commands/tests.rs` (non-bootable skip, FreeDOS
  skip, empty-path+Grub2 refuse with the exact message).
- **`crates/furus-cli/src/main.rs`** — `planner::Options` literal
  gains `no_image: false` (mechanical; CLI behaviour unchanged).
- **`crates/furus-gui/src/state.rs`** — `pub msdos_dir` field;
  `standalone_boot()`; `imageless_ref()` placeholder
  (`ImageRef { path: "", size_bytes: 0, sha256: "", kind: Unknown }`);
  `validate_msdos_dir` delegating to `boot::msdos::check`;
  `GuiError::MsDosDir`; `select_boot_mode` (standalone status text,
  stale errors cleared, MS-DOS folder dropped on every other choice);
  `set_msdos_dir` (stores verbatim, validates immediately, re-validated
  on every `build_plan`); `build_plan_inner` standalone branch (no
  image/digest gate, `iso_mode: false`, no windows customization, no
  WTG override, `no_image: true`); `image_digest_pending`
  standalone-aware; analysis entry points clear `msdos_dir`; 5 new
  tests + 1 pre-existing test updated (its MS-DOS row now seeds a
  valid folder because GUI MS-DOS refuses the missing folder before
  the planner's FAT32 check).
- **`crates/furus-gui/src/picker.rs`** — `pick_directory_path()`: the
  portal `FileChooser.OpenFile` with `directory: true` (parameterised
  `portal_open`, `FileFilters` alias), then zenity
  `--file-selection --directory` / kdialog `--getexistingdirectory`
  through the shared `legacy_pick` chain (same cancel rules).
- **`crates/furus-gui/src/main.rs`** — `on_boot_selected` routes
  through `select_boot_mode`; `on_msdos_browse_clicked` worker handler
  mirroring the SELECT picker's busy-flag/threading pattern;
  `render` mirrors `msdos-visible`/`msdos-dir`.
- **`crates/furus-gui/ui/main.slint`** — MS-DOS folder row (path +
  `Browse…` button, `visible: root.msdos-visible`,
  `enabled: root.form-enabled`); **no colours added** beyond
  `Palette.foreground` on the path text; the Boot combo model is
  unchanged (the modes were already listed).
- **`crates/furus-gui/src/main_tests.rs`** —
  `start_plans_a_standalone_freedos_stick_without_an_image` (Session
  level: combo handler → START → confirmation gate, placeholder
  sealed, no write step, `Freedos` bootloader step).

## Tests (what is actually verified)

All headless. Key names: planner
`build_plans_standalone_media_without_a_write_step`,
`build_refuses_no_image_with_an_image_bound_bootloader`,
`build_refuses_persistence_without_an_image`,
`standalone_plan_keys_on_the_empty_path_and_the_imageless_modes`;
core `boot::msdos::tests::check_accepts_a_complete_folder_without_
reading_bytes` and `check_refusals_match_the_load_contract_exactly`;
helper `validate::tests::a_standalone_non_bootable_plan_passes_
validation`, `a_standalone_freedos_plan_passes_validation`,
`a_standalone_msdos_plan_with_a_folder_passes_validation`,
`an_empty_image_path_with_an_image_bound_bootloader_refuses`; CLI
`commands::tests::preflight_image_skips_a_standalone_non_bootable_
plan`, `preflight_image_skips_a_standalone_freedos_plan`,
`preflight_image_refuses_an_empty_path_with_an_image_bound_bootloader`;
GUI `state::tests::standalone_freedos_and_non_bootable_plan_without_
an_image`, `standalone_msdos_plans_with_a_complete_folder`,
`standalone_msdos_refuses_each_missing_file_by_name` (each missing
file refuses naming it; the symlink slot refuses — parity delegated to
the core pin), `switching_modes_clears_msdos_dir_and_stale_errors`,
`standalone_plans_never_smuggle_windows_options` (Windows
customization, WTG override and persistence each asserted absent), and
the Session-level START test. The planner's pre-existing
"freedos with an image still plans its transfer step" pin
(`build_refuses_msdos_without_its_directory`) passes untouched —
image-based planning is unchanged.

## Gates (all five, exact tails)

Every command run as
`export PATH="$HOME/.cargo/bin:$PATH"; cargo …` in the repo root.

1. `cargo fmt --all -- --check` — exit 0, no output (after one
   `cargo fmt --all` pass over the new code; the re-check was clean).
2. `cargo clippy --workspace --all-targets -- -D warnings` —
   ```
   Finished `dev` profile [unoptimized + debuginfo] target(s) in 28.86s
   ```
   No lint fired; **no `#[allow]` was added anywhere**. The two
   `clippy::type_complexity` warnings were fixed with type aliases
   (`FileFilters` in `picker.rs`, `SeedCase` in `boot/msdos.rs`
   tests), and one lost newline (a `#[test]` glued into a doc comment
   in `main_tests.rs`) was restored.
3. `cargo test -p furus-gui` —
   ```
   test result: ok. 148 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.83s
   test result: ok. 36 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
   test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s
   test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.24s
   test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   ```
   (148 lib incl. the five new state tests; 36 bin incl. the new
   Session test; 1 helper-wire; 7 render smoke.)
4. `cargo test --workspace` — exit 0; 30 suite lines, every one
   `test result: ok.` (0 failed anywhere), totals **2334 passed /
   29 ignored** (largest: `furus-core` lib **1551 passed; 6 ignored**
   — the 6 ignored are the repo's pre-existing `#[ignore]`d
   QEMU/caller-supplied-asset tests; this environment resolves the
   embedded assets, so the previously reported baseline failures do
   not occur here; none renamed, added or deleted).
5. `cargo xtask contract --check` —
   ```
   PASS packaging/deb/postinst (references /usr/libexec/furus-helper)
   PASS no wrong namespace prefix or legacy helper path (13 files scanned)
   contract: all identifiers match the single source of truth
   ```
   (exit 0).

## Limitations and risks (stated plainly)

- **No live UI click test.** The environment has no interactive
  display budget for driving the real window: the Boot selection
  routing, the MS-DOS folder row and the START flow are verified
  headlessly (`GuiState`/`Session` tests + `render` mirroring + the
  offscreen render smoke, which proves the `.slint` compiles and the
  window builds/paints with the row present). **The folder picker
  itself was never exercised without a display** — no portal dialog
  was opened; the chain is compile-checked and its fallback/cancel
  rules are the already-tested ones from the image picker.
- **Helper acceptance is proven by unit tests, not a privileged
  end-to-end write.** The four new helper tests run `validate` over
  seeded sysfs/device/image fixtures; no real `/dev` node was opened
  and no stick was written. The executor's standalone arms (FreeDOS
  embedded payloads, MS-DOS `IO.SYS` install, plain format) were not
  driven against real media in this slice.
- **The GUI gate is a front-end pre-check for MS-DOS folder
  contents.** `set_msdos_dir`/`build_plan` mirror the executor's
  metadata gate (`boot::msdos::check`, byte-equal refusals with
  `MsDosFiles::load`); the helper still applies its own path-shape
  rules (absolute path, no `..`, symlinked ancestors) at write time,
  and the executor re-reads the folder at install time — a folder
  emptied between plan and write still fails closed at the run.
- **The empty-path signal is fail closed but new.** Any hand-built
  plan with an empty image path and a non-standalone bootloader is
  refused by both gates (pinned message); an empty path with
  `Freedos`/`MsDos`/`None` executes as a standalone run. Standalone
  plans cannot smuggle a Windows customization, a WTG override or
  persistence (asserted by
  `standalone_plans_never_smuggle_windows_options` and the planner's
  persistence refusal).
- **GUI MS-DOS semantics changed intentionally**: the Boot combo's
  `MS-DOS` entry now plans standalone (no image required), so the
  pre-existing `planner_usage_disagreements…` state test seeds a valid
  folder for its MS-DOS row. The planner's own FAT32 refusal for
  MS-DOS is unchanged and still surfaced verbatim when a folder is
  present.
- The top of `TECHNICAL.md`'s new subsection
  `### slice 7/9 part c: standalone boot modes` carries the same
  limitations in the permanent record.

## Next steps for the reviewer

1. Review the diff (no commit exists yet); run any subset of the
   gates above if desired.
2. Commit on `main` with the slice tag in the message. Never push.
3. Hand the next slice (7/9 part d or the main session's next
   command) back to the orchestrator.
