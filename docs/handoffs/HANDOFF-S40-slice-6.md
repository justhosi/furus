# S40 slice 6/12 — Windows path hardening, FAT32 split, architecture and reserved names — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. `HEAD` is
`d112ff1` (slice 5/12); slices 1–5 are committed. This slice is
**implemented and gate-verified but NOT committed** — the reviewer
audits and commits it. Nothing may be pushed or tagged without explicit
user permission. `cargo` lives in `~/.cargo/bin`; every command below
was prefixed with `export PATH="$HOME/.cargo/bin:$PATH"`. The untracked
`build/` directory is the user's and was never staged or touched.

Tag for this work: **Slice 6/12**. Next up: **Slice 7/12** — graceful
symlink fallback on FAT32/exFAT `EPERM`/`EOPNOTSUPP`/`ENOSYS` in
`crates/furus-core/src/copy/{mod.rs:1171-1180,dest.rs:150-165}`. Do not
start it here; wait for the main session's diagnosis and a single
command handoff.

## Root cause

Five independent defects, all in the Windows write paths:

1. **Leaf-only symlink checks.** `to_go.rs` used `refuse_symlink` on the
   BCD template, the SYSTEM hive, the Panther directory and
   `unattend.xml`; `pipeline/write.rs` used `refuse_wue_symlink` on
   `autounattend.xml`, the `_EX` candidates and the fallback loader.
   `create_dir_all`/`File::create` follow an *ancestor* symlink, so a
   crafted image shipping `Windows` or `EFI` as a link wrote outside the
   mount even though the leaf passed. `boot_files.rs` already had the
   correct `require_prefix_inside` walk, but it was local to that file.
2. **`fat32_limit` without a split.** `copy::walk` refuses any file over
   4 GiB - 1 when the flag is set; `WriteMode::Copy` set the flag but
   never invoked `windows::split::split_for_fat32`, so a modern
   `sources/install.wim` could not land on FAT32.
3. **Hard-coded architecture.** The plan and protobuf have no
   architecture field, so both WUE call sites passed literal `"amd64"`
   and `boot_files.rs` always wrote `EFI/Boot/BOOTX64.EFI`. The image
   itself carries the answer in its firmware loader file name.
4. **Case-mismatched EFI/BOOT.** `replace_with_ex_loader` looked up
   `efi/boot/bootx64.efi` literally while boot-file placement writes
   `EFI/Boot/BOOTX64.EFI`; on a case-sensitive tree the swap created a
   second loader the firmware never reads.
5. **Incomplete reserved-name list.** `wue::validate_username` covered
   eight names but not `COM1`..`COM9`, `LPT1`..`LPT9`, `CONIN$` or
   `CONOUT$`.

## What changed, file by file

- **`crates/furus-core/src/windows/safe_paths.rs`** (new) —
  `symlink_in_chain(root, target)` checks every component from the
  mount root down (including the root and leaf) with `symlink_metadata`,
  never following a link, and refuses `..` or out-of-root targets
  lexically. `refuse_symlink_chain` wraps that in the shared
  `CoreError::invalid` message. `find_case_insensitive(root, rel)`
  resolves existing components ASCII-case-insensitively; when several
  case variants exist it backtracks and prefers the branch where more
  of the path exists (ties: byte-wise smallest name), and refuses a
  symlinked component. Four unit tests.
- **`crates/furus-core/src/windows/arch.rs`** (new) — `WindowsArch`
  (`Amd64`, `Arm64`, `X86`) with one `LOADERS` table and one
  `from_names` matcher shared by `from_source(&dyn Source)` (copy arm)
  and `from_tree(&Path)` (To Go / boot-files arm). `wue_arch()` maps x86
  to amd64 because WUE renders only amd64/arm64;
  `firmware_loader_name()` gives `BOOTX64.EFI`/`BOOTAA64.EFI`/
  `BOOTIA32.EFI`. No loader found is an explicit `FALLBACK = Amd64`.
  Four unit tests including a symlinked-component refusal.
- **`crates/furus-core/src/windows/mod.rs`** — declares both new
  `pub(crate)` modules.
- **`crates/furus-core/src/windows/boot_files.rs`** — removed the local
  `require_prefix_inside` walk and leaf-only `refuse_dest_symlink`;
  `write_dest`/`write_fonts` now call `refuse_symlink_chain` before and
  after `create_dir_all`, keeping the canonicalize-and-prefix check as
  a second invariant. `install` detects `WindowsArch::from_tree(data)`
  once and writes the architecture's firmware fallback name. New test
  `uefi_writes_the_detected_architecture_fallback_name`.
- **`crates/furus-core/src/windows/to_go.rs`** — the BCD template,
  SYSTEM read and rewrite, and both Panther/unattend writes use
  `refuse_symlink_chain` from the mount root; `replace_system_hive`
  gained a `root` argument so the staging temporary is guarded too.
  WUE gets `WindowsArch::from_tree(&data_root).wue_arch()`. Three new
  tests (arm64 WUE+placement, symlinked Panther ancestor, symlinked
  `Windows` ancestor).
- **`crates/furus-core/src/pipeline/write.rs`** —
  `Fat32Splitter`/`WimlibSplitter` seam, `find_install_wim`,
  `WithoutInstallWim`, `ScratchDir` and `split_fat32_install_wim`;
  `run_copy_mounted` delegates to `run_copy_mounted_with` so tests can
  inject a small fake split. The split runs only for `Filesystem::Fat32`
  with a `needs_split(size)` WIM, with a capacity pre-flight, throttled
  `"write"` progress and the caller's cancellation closure; its bytes
  are charged to the walk's free-space check. `apply_windows_customization`
  takes the detected `WindowsArch` and guards the answer file's whole
  chain. `replace_with_ex_loader` resolves the three candidates
  case-insensitively in their original order, finds the existing
  fallback loader by architecture-correct name in any case, and uses
  `refuse_symlink_chain` for every destination. Seven new tests.
- **`crates/furus-core/src/windows/wue.rs`** — `validate_username`
  rejects the numbered COM/LPT devices and both console aliases;
  extended the reserved-name test and added a near-miss acceptance test.
- **`TECHNICAL.md`** — new `### Slice 6/12` section: five root causes,
  the extracted helper, the split seam and its scratch/capacity costs,
  image-name architecture detection with its amd64 fallback and
  limitations, case folding, reserved names, and an honest limits
  paragraph.
- **`docs/handoffs/HANDOFF.md`** — §0 now records slice 6/12 as current,
  slices 1–5 as previous, and slice 7/12 as next.
- **`docs/handoffs/HANDOFF-S40-slice-6.md`** (this file) — the record.

## Design decisions / gotchas

- **Extract, do not duplicate.** The `boot_files.rs` ancestor walk moved
  into `safe_paths.rs`; `to_go.rs` and `write.rs` call the same helper.
  Two independent leaf checks would drift, and neither would catch a
  symlink in `Windows` or `EFI`.
- **Check twice around `create_dir_all`.** The chain is checked before
  directory creation and again before the write, so a link swapped in
  between refuses. `boot_files.rs` additionally canonicalizes the
  created parent and checks its prefix.
- **The split is pre-walk, not a callback inside `copy::walk`.** wimlib
  opens a path, while the copy source exposes only chunked reads; the
  WIM is therefore streamed to a private Uuid-named temp directory and
  split into the mounted `sources` directory. The walk sees a source
  with that one file hidden, and the split's byte count is subtracted
  from the free-space budget. A per-file callback inside `walk` would
  have needed the same materialisation plus a second pass to agree on
  sizing, for no extra safety.
- **`Fat32Splitter::should_split` is injectable.** Production uses
  `windows::split::needs_split` (strictly greater than 4 GiB - 1); tests
  lower the threshold so a few-byte source exercises both branches
  without a 4 GiB fixture. `split_for_fat32` itself still refuses a WIM
  that fits, and production never calls it for one.
- **Case-insensitive lookup backtracks.** `find_case_insensitive` was
  first written to take the first matching directory entry; a test with
  two `efi` spellings showed that could miss the branch holding the
  full path. It now scores branches by how many components existed.
- **Destination spelling is preserved.** If a fallback loader already
  exists (any case, any architecture name) the swap replaces it in
  place. If none exists, the historical lowercase `efi/boot/bootx64.efi`
  spelling is used, so the pre-existing copy test still passes;
  `boot_files.rs` writes the uppercase firmware name as it did before.
- **amd64 is a fallback, not a claim.** No loader means amd64, so all
  existing synthetic fixtures keep their byte output. A 32-bit image
  gets `BOOTIA32.EFI` on the ESP but amd64 XML, because WUE renders only
  amd64/arm64 — stated in `arch.rs` and `TECHNICAL.md`.

## Verification — exact gate results

All from the repo root on top of committed slices 1–5 (`d112ff1`):

1. `cargo fmt --all -- --check` → **exit 0**, no output. `cargo fmt --all`
   was applied first (it normalised the large `write.rs` diff).
2. `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**.
   Two initial `redundant_guards` findings in `write.rs` and one
   `type_complexity` finding in the `arch.rs` test fixture were fixed;
   final line: `Finished \`dev\` profile [unoptimized + debuginfo]
   target(s) in 11.66s`.
3. `cargo test --workspace` → **exit 0**, 30 result lines, **2078
   passed / 0 failed / 29 ignored** (slice-5 floor: 2058 passed;
   +20 new tests, no new ignores).
4. `git diff --check` → **exit 0**, no output.

New and extended tests:

- `windows::safe_paths::tests::symlinked_ancestor_refuses_even_when_the_leaf_is_absent`
- `windows::safe_paths::tests::symlinked_root_and_escaping_paths_refuse`
- `windows::safe_paths::tests::find_case_insensitive_keeps_the_spelling_of_missing_components`
- `windows::safe_paths::tests::find_case_insensitive_refuses_a_symlinked_component`
- `windows::arch::tests::source_detection_maps_every_loader_and_falls_back`
- `windows::arch::tests::tree_detection_reads_the_loader_case_insensitively`
- `windows::arch::tests::tree_detection_never_follows_a_symlinked_efi_component`
- `windows::arch::tests::wue_and_firmware_names_follow_the_detected_architecture`
- `windows::boot_files::tests::uefi_writes_the_detected_architecture_fallback_name`
- `windows::to_go::tests::install_detects_arm64_from_the_applied_tree`
- `windows::to_go::tests::write_unattend_xml_refuses_a_symlinked_windows_ancestor`
- `windows::to_go::tests::install_refuses_a_symlinked_windows_ancestor`
- `windows::wue::tests::near_misses_of_reserved_device_names_are_accepted`
- `windows::wue::tests::reserved_usernames_are_refused_case_insensitively` (extended)
- `pipeline::write::tests::copy_fat32_splits_an_oversized_install_wim_before_the_walk`
- `pipeline::write::tests::copy_fat32_does_not_split_a_wim_that_fits`
- `pipeline::write::tests::copy_non_fat32_never_splits_an_oversized_wim`
- `pipeline::write::tests::copy_detects_arm64_from_the_source_for_wue_and_the_loader`
- `pipeline::write::tests::copy_fat32_split_refuses_a_symlinked_sources_ancestor`
- `pipeline::write::tests::copy_ca_2023_matches_mixed_case_efi_boot_in_place`
- `pipeline::write::tests::copy_ca_2023_refuses_a_symlinked_efi_ancestor`

`git status --short` showed the six intended modified files, the two new
`windows/{arch,safe_paths}.rs` files, the three new/updated docs, plus the
pre-existing untracked, user-owned `build/` directory. No commit, push
or tag was performed. The docs are `TECHNICAL.md`, `HANDOFF.md` and
this new handoff.

## Acceptance criteria — for the reviewer

- [x] Any symlinked component from the mount root to a Windows write
      destination refuses without following it; the leaf alone is not
      enough. Covered in `safe_paths.rs`, `to_go.rs` and `write.rs`.
- [x] Both WUE call sites and boot-file placement use an architecture
      detected from image contents; amd64 is an explicit fallback.
- [x] The three `_EX` candidates keep their order, are matched
      case-insensitively, and replace the existing fallback loader in
      place with the detected architecture's name.
- [x] A FAT32 `sources/install.wim` above the limit is split into
      `.swm` parts by `split_for_fat32` before the walk, with progress
      and cancellation; a WIM that fits and a non-FAT32 target are
      never split.
- [x] `COM1`..`COM9`, `LPT1`..`LPT9`, `CONIN$`, `CONOUT$` are refused
      case-insensitively; near misses are accepted.
- [x] `TECHNICAL.md` and both handoff documents updated; all four gates
      green.
- [ ] Reviewer sign-off; commit by reviewer when clean.
- [ ] Slice 7/12 scope/diagnosis from the main session; explicit user
      permission before any publication.

## Risks / residual items for the reviewer

- **All new path, architecture and split-path coverage is synthetic.**
  No real Windows image or real FAT32 mount was used; the split
  primitive itself has its own wimlib-backed tests in `windows/split.rs`,
  but the pipeline hook is exercised with an injected fake splitter.
  A real >4 GiB `install.wim` end-to-end run remains unverified.
- **Pre-split scratch space.** The ISO-embedded WIM is streamed to the
  system temp directory before wimlib splits it, so the host needs up
  to the WIM's size in scratch space and a capacity pre-flight refuses
  when the mount cannot hold it. The temp directory is removed on all
  paths via `Drop`.
- **Split parts are written before the walk; the copy is not
  transactional.** A cancellation or failure after the split leaves
  the parts on the mount. `split_for_fat32` cleans up its own parts if
  *it* fails, but a later walk failure does not remove them.
- **Detection is by file name, not PE/COFF machine type.** A medium
  whose loader is renamed falls back to amd64; x86 images get amd64 XML
  (WUE limitation) even though their boot file is correctly
  `BOOTIA32.EFI`.
- **Multiple case-variant directories.** `find_case_insensitive`
  backtracks over them, but a tree holding both `EFI` and `efi` with
  different contents is inherently ambiguous; the score rule is
  deterministic, not a guarantee of Windows' own resolution.
- **Large diff.** `pipeline/write.rs` grew by ~800 lines, mostly the
  split seam and the new tests. No unrelated code was reformatted;
  `cargo fmt` touched only the edited hunks.

## Next slice (7/12)

Do **not** start without the main session's diagnosis and a single
command handoff. Planned scope: graceful symlink fallback on
FAT32/exFAT `EPERM`/`EOPNOTSUPP`/`ENOSYS` in
`crates/furus-core/src/copy/{mod.rs:1171-1180,dest.rs:150-165}`.
