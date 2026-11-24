# S37 — Windows User Experience — HANDOFF, slice 3/6 complete

Repo: `/home/hosi/dev/REA-Rufus/furus/`, branch `main`, start HEAD
`3587a41` (after slices 1-2). Prefix every cargo command with
`export PATH="$HOME/.cargo/bin:$PATH"`. No commit was made; the
reviewer owns commits. No push, no tag, no publish. The untracked,
user-owned `build/` directory at the repo root was never staged,
deleted or touched.

## Current state

Slice 3/6 is **complete**: the plan's Windows User Experience choices
now reach both Windows write paths in `furus-core`. No CLI flag, GUI
control or schema change is part of this slice. Guardrails held:
workspace `unsafe_code = "deny"`, crate-level
`#![forbid(unsafe_code)]`, zero new crates, zero new production
`.unwrap()`/`.expect()`, and no behavior change when the WUE option is
`None`.

## Completed work (file by file)

| File | Change |
|---|---|
| `crates/furus-core/src/pipeline/mod.rs` | `run_step` passes `plan.options.windows_customization.as_ref()` as the last argument to `write::run` and `bootloader::run`, mirroring `msdos_dir`. |
| `crates/furus-core/src/pipeline/write.rs` | `run`, `run_copy` and `run_copy_mounted` take `Option<&WindowsCustomization>`. After a good walk and before release: render with `TargetMode::StandardInstall`, write `<mount>/autounattend.xml` symlink-safely with one info line; handle `use_ca_2023_bootloaders` by swapping `efi/boot/bootx64.efi` from one of three `_EX` candidates or emitting one warn line. Added `apply_windows_customization`, `replace_with_ex_loader`, `refuse_wue_symlink` and `ex_loader_candidate` helpers. WUE failures release via `release_after_failure`. Added 2 tests. |
| `crates/furus-core/src/pipeline/bootloader/mod.rs` | `run` takes the WUE borrow, documents that only the `Windows` arm reads it, and forwards it to `run_windows`. |
| `crates/furus-core/src/pipeline/bootloader/windows.rs` | `run_windows` takes the borrow, derives `use_2023_bootloaders` with `is_some_and`, sets the new `to_go::Request` field, and emits `windows: wrote Windows/Panther/unattend.xml` when `installed.unattend_written`. |
| `crates/furus-core/src/windows/to_go.rs` | `Request` gains `windows_customization: Option<&'a WindowsCustomization>`; `Installed` gains `unattend_written: bool`; `install` renders `TargetMode::WindowsToGo`, writes `Windows/Panther/unattend.xml` via the symlink-safe `write_unattend_xml` helper and sets the flag. Added a `seeded_windows_tree` helper and 3 tests. |
| `crates/furus-core/src/pipeline/bootloader/tests/{mod,run,windows}.rs` | Added the extra `None` argument to every direct `bootloader::run` call site. |
| `TECHNICAL.md` | New `S37 — Windows User Experience (slice 3/6: pipeline wiring)` section: data flow, the `amd64` default, symlink safety, release order, CA-2023 candidate order, test coverage and the rewritten size baseline. |
| `size-baseline.json` | Rewritten with `cargo xtask size --write-baseline` after the new pipeline code pushed `furus` past the slice-1 allowance: furus **1,834,040 B**, furus-helper **2,171,648 B**, furus-gui **12,809,608 B**; all within budget. |
| `docs/handoffs/HANDOFF-S37-slice-3.md` | This file. |

## Gotchas

* The architecture argument is the literal `"amd64"` in both paths:
  `Plan` carries no image architecture, and the generator itself maps
  anything but `"arm64"` to `amd64`, so this is its natural fallback.
* `use_ca_2023_bootloaders` never renders XML. A cfg whose only
  choice is that flag produces no answer file and no answer-file log
  line, but still performs the loader swap / warn.
* The copy arm writes WUE files **before** `mounted.release()`; a WUE
  error uses the same `release_after_failure` teardown as a failed
  walk. The To Go arm logs the answer file only after both mounts
  were released successfully.
* Symlinked WUE targets are refused, symlinked `_EX` candidates are
  skipped — neither is ever followed outside the mount.
* The `_EX` candidates are tried in a fixed order; the first regular
  file wins. The fallback file is overwritten, never deleted.
* `cargo xtask ci` skips `cargo-audit` because it is not installed
  (pre-existing environment limitation).

## Exact next steps — Slice 4/6 (CLI flags)

1. Add CLI flags for the seven WUE fields and build a
   `furus_proto::WindowsCustomization` in the CLI's plan command,
   attaching it to `Options.windows_customization` (the last field).
2. Keep the schema/versioning contract: absent means `None` and must
   not change the confirm hash of plans that do not use WUE.
3. Reuse `furus_core::windows::wue::validate_username`,
   `validate_locale_tag` and `host_locale_to_windows_tag` for
   pre-flight/default behavior rather than duplicating validation.
4. Extend CLI tests (flag parsing, plan JSON, invalid values) and
   re-run the full gate. Keep the no-unsafe, no-new-crate,
   no-`.unwrap()` rules.

## Acceptance criteria

### Closed in slice 3

- `cargo fmt --all -- --check` — pass.
- `cargo clippy --workspace --all-targets -- -D warnings` — pass.
- `cargo test --workspace` — pass.
- `cargo xtask ci` — pass.
- `cargo xtask qa` — pass.
- Standard Copy writes `/autounattend.xml` with WUE enabled and no
  answer file with `None`; To Go writes
  `Windows/Panther/unattend.xml` and selects `_EX` files on opt-in.

### Still open / for later slices

- Slices 4-6: CLI flags, GUI controls and their end-to-end tests.
- Real-hardware Windows To Go write, boot and Setup verification with
  an unattended answer file remains a manual sign-off item (no
  display, removable device or Windows image in this environment).
- Final-slice `cargo xtask dist` and size-baseline review.
- Reviewer sign-off and commit of this uncommitted slice; publication
  is not authorized.
