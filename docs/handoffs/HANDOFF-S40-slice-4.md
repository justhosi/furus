# S40 slice 4/12 — MBR-only gate for GRUB2 / GRUB4DOS on GPT disks — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. `HEAD` is
`52904e5` (slice 3/12); slices 1–3 are committed. This slice is
**implemented and gate-verified but NOT committed** — the reviewer
audits and commits it. Nothing may be pushed or tagged without
explicit user permission. `cargo` lives in `~/.cargo/bin`; every
command below was prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`.

Tag for this work: **Slice 4/12**. Next up: **Slice 5/12** — Windows
`regf.rs` multi-level `ri` index, Windows `lh` hash, and
case-insensitive lookup/sorting. Wait for the main session's
diagnosis; do not start it here.

## Root cause

GRUB2 (BIOS) and GRUB4DOS write boot code into the post-MBR gap and
deliberately preserve the MBR partition table at bytes `446..510`. On
a GPT disk that region holds the **protective MBR**, so installing
either bootloader silently corrupts the GPT layout. There was no
scheme-vs-bootloader guard anywhere:

- `pipeline::bootloader::gap_end` only refused a missing table, then
  called `single_data_window`, which happily plans a GPT single layout
  (GPT uses the same 1 MiB first-partition convention). It is the one
  shared bound used by both `install_grub2` and `install_grub4dos`.
- `planner::build` gates `UefiNtfs`, `Freedos`, `Kolibri` and `MsDos`
  against the filesystem but had no gate for these two modes against
  `options.scheme`. Both CLI and GUI route through this builder, so
  it is the only front door.
- `furus_helper::validate` mirrored the filesystem gates for
  Freedos/Kolibri/MsDos but not the scheme pairing, so a hand-built
  plan JSON could bypass the planner.

## What changed, file by file

- **`crates/furus-core/src/pipeline/bootloader/mod.rs`** — `gap_end`
  now refuses `TableKind::Gpt` before `single_data_window`, naming the
  owner (`grub2`/`grub4dos`), the preserved `446..510` window, the
  protective MBR and the `--scheme mbr` / UEFI remedies. The original
  `None` refusal keeps its exact wording and the MBR path is
  unchanged. Doc comment states the MBR-only precondition and why.
- **`crates/furus-core/src/planner/mod.rs`** — `build` refuses
  `Grub2`/`Grub4dos` + `Scheme::Gpt` with `PlanError::Usage` before
  `steps(...)` is called, in the same style as the neighbouring
  filesystem gates. `BootloaderOpt::{Grub2, Grub4dos}` doc comments
  name the MBR-only/BIOS precondition. New test
  `build_refuses_bios_grub_on_gpt`.
- **`crates/furus-helper/src/validate.rs`** — the per-step bootloader
  walk gains a second guard: `Grub2`/`Grub4dos` with
  `plan.options.scheme == Scheme::Gpt` returns `invalid_step` with the
  planner's wording. The existing Freedos/Kolibri/MsDos filesystem
  arm is untouched. New `gpt_plan` test fixture helper and test
  `grub2_and_grub4dos_bootloaders_need_mbr`.
- **`crates/furus-core/src/boot/grub2.rs`** and
  **`crates/furus-core/src/boot/grub4dos.rs`** — module comments only:
  the preserved-table claim is correct only on an MBR disk; on GPT
  the pipeline refuses before boot code lands. No signature changed.
- **`crates/furus-core/src/pipeline/bootloader/tests/grub.rs`** — new
  `gap_end_refuses_gpt_for_both_bios_owners`: GPT refused for both
  owners with the owner/fix named, MBR keeps the planner's offset,
  `None` keeps its original message.
- **`crates/furus-core/src/pipeline/bootloader/end_to_end/mod.rs`** —
  new `grub2_on_gpt_refuses_before_any_boot_code_is_written`: a real
  `pipeline::run` stamps GPT through mkfs, then the bootloader phase
  refuses step-wrapped, leaving LBA0..2 (protective MBR + GPT header)
  byte-identical. This is the pre-write regression, reusing the
  existing `msdos_rig`/`acceptance_plan` harness rather than a fake
  constant-only test.
- **`TECHNICAL.md`** — new `### Slice 4/12` section: root cause, the
  three layers and why each exists, the upfront-usage-error trade-off,
  and the explicit non-goal (no BIOS-on-GPT via a BIOS boot
  partition).
- **`docs/handoffs/HANDOFF.md`** — §0 now records slice 4/12 as
  current, slices 1–3 as previous, and slice 5/12 as next.
- **`docs/handoffs/HANDOFF-S40-slice-4.md`** (this file) — the record.

## Design decisions / gotchas

- **One message family, two endings.** All three layers name the same
  cause and fix. The core error ends with `: refusing` (the
  `CoreError::invalid` house style); the planner and helper mirror
  each other's wording without it, matching the neighbouring
  `PlanError::Usage` / `invalid_step` gates. Tests assert on the
  parts (owner, "protective MBR", `--scheme mbr`) rather than pinning
  the whole sentence, so a reviewer can tighten the phrasing without
  rewriting tests.
- **Order inside `gap_end`.** The `None` check stays first so its
  original message and behaviour are literally unchanged; the GPT
  check runs immediately after, still before `single_data_window`.
  `TableKind::Mbr` reaches exactly the same call as before.
- **No abstraction for a two-name pair.** The planner and helper each
  pick `"grub2"`/`"grub4dos"` inline from the mode they already
  match — no helper function or lookup table for a fixed pair.
- **Fixture lifetime matters in the helper test.** `Fixture` owns the
  scratch `TempDir`; a helper returning only `(Plan, Env)` drops the
  stand-in device file, so validation fails early with
  `not_a_block_device`. `gpt_plan` therefore takes `&Fixture` and the
  caller keeps it alive through `validate`.
- **The end-to-end test is honest about "before any write".** Wipe,
  mklabel, mkpart and mkfs have already run by the time the bootloader
  step is reached; what the test proves is that *no boot code* moves
  — LBA0's protective MBR and LBA1's GPT header stay as stamped.
  `mklabel` performs no I/O in phase two (it only records the table),
  so the snapshot comparison isolates the bootloader arm.
- **What is not covered:** no attempt to support BIOS-on-GPT via a
  dedicated BIOS boot partition. That path needs a different GRUB
  payload/embedding flow this codebase does not ship; the honest
  remedies remain `--scheme mbr` or a UEFI boot path.

## Verification — exact gate results

All from the repo root on top of committed slices 1–3 (`52904e5`):

1. `cargo fmt --all -- --check` → **exit 0**, no output. (An initial
   check showed rustfmt diffs only in the two new test blocks;
   `cargo fmt --all` was applied, then the check passed.)
2. `cargo clippy --workspace --all-targets -- -D warnings` → **exit
   0**, no warnings. Last line: `Finished \`dev\` profile [unoptimized
   + debuginfo] target(s) in 10.21s`.
3. `cargo test --workspace` → **exit 0**, 30 result lines, **2050
   passed / 0 failed / 29 ignored** (slice-3 floor: 2046 passed). The
   four new tests are:
   - `pipeline::bootloader::tests::grub::gap_end_refuses_gpt_for_both_bios_owners`
   - `planner::tests::build_refuses_bios_grub_on_gpt`
   - `validate::tests::grub2_and_grub4dos_bootloaders_need_mbr`
   - `pipeline::bootloader::end_to_end::grub2_on_gpt_refuses_before_any_boot_code_is_written`
   Log: `/tmp/opencode/s40-slice4-workspace-test.log`.
4. `git diff --check` → **exit 0**, no output.

`git status --short` showed the 9 intended modified files plus this
new handoff, plus the pre-existing untracked, user-owned `build/`
directory, which was never staged or touched. No commit, push or tag
was performed.

## Acceptance criteria — for the reviewer

- [x] `gap_end` refuses GPT for both owners before `single_data_window`;
      `Mbr` unchanged and `None` wording unchanged.
- [x] `planner::build` returns `PlanError::Usage` for both modes over
      GPT; `Auto` + GPT and both modes over MBR still build.
- [x] Helper rejects a hand-built GPT + GRUB2/GRUB4DOS plan with
      `invalid_step`; MBR and an unrelated GPT mode pass.
- [x] Module doc comments state the MBR-only precondition.
- [x] Pre-write end-to-end regression keeps the protective MBR and
      GPT header byte-identical.
- [x] `TECHNICAL.md` and both handoff documents updated; all four
      gates green.
- [ ] Reviewer sign-off; commit by reviewer when clean.
- [ ] Slice 5/12 scope/diagnosis from the main session; explicit user
      permission before any publication.

## Risks / residual items for the reviewer

- No live-device test: the end-to-end regression uses the existing
  file-backed disk harness. The byte-level claim is about LBA0..2 on
  that stand-in; real firmware behaviour is unchanged and untested.
- The message text is new; it was checked for ASCII and for the key
  substrings, but no golden-string test pins it. If exact wording
  matters to the CLI/GUI error surface, review the three call sites
  together.
- No separate CLI/GUI check was added: both consume
  `planner::build`, which is the deliberate single front door. A
  caller that constructs a `Plan` struct directly and also bypasses
  the helper is outside the trust boundary this slice addresses.
- `Auto` over GPT is intentionally unaffected: with a `Dd` write its
  bootloader mode is `None`, and with a `Copy` write it may select
  Syslinux rather than the two BIOS GRUB arms. The gap guard still
  fires if `Auto` actually resolves to a GRUB arm at run time.
