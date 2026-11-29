# HANDOFF — S40 4.16, slice 2/9 part a (Windows To Go ingestion)

**Status: committed** as `da4ea9c` (`feat(s40): ingest Windows To Go editions from ISO
images (Rufus 4.16 slice 2/9)`), branch `main`, base `2c0498d`; nothing pushed, nothing
tagged. The one blocker recorded below (the test-only scratch-directory race in
`copy_fat32_splits_an_oversized_install_wim_before_the_walk`) was fixed before the commit
— see the B1 section at the end — and every gate passed on the committed tree. The rest of
this file keeps the review trail as it stood before that fix.

## What changed and why

`run_windows()` used to hand `ImageRef.path` straight to `Wim::open`, so picking a
Windows `.iso` failed: wimlib needs a WIM container, not an ISO. The edition payload is
now resolved first, which is the actual Rufus 4.16 behaviour this slice parities.

- `crates/furus-core/src/windows/install_source.rs` (new, 852 lines): payload resolution.
  - `resolve_wim(image, reporter, cancelled)` — a standalone regular file whose kind is
    not `Iso` keeps the old direct open; everything else goes through
    `copy::source::open_image_source` (the S38 UDF-first / ISO9660-fallback opener,
    `role = "windows"`).
  - `locate_payload` walks the classification's own marker lists in preference order
    (`report::INSTALL_WIM_PATHS`, then `_ESD_`, then `_SWM_`), ASCII-case-insensitively,
    never descending into symlinks or reading a symlinked payload.
  - `locate_payload` SWM arm: numbered siblings `installN.swm` (N >= 2, digits only,
    case-folded), sorted, must be contiguous from 2; a gap refuses naming the first
    absent part, and `install.swm` alone refuses naming `install2.swm`.
  - `resolve_image_index(requested, info)` — 1-based.
  - `extract_payload` / `copy_one` — the stream.
- `crates/furus-core/src/windows/scratch.rs` (new): `ScratchDir` (private `0o700` temp
  dir, RAII removal) and `free_bytes` (`statvfs` `f_bavail * f_frsize`, saturating),
  moved out of `pipeline/write.rs` so the FAT32 split path and the To Go resolver share
  one guard instead of two RAII copies.
- `pipeline/bootloader/windows.rs`: resolves the payload, keeps the guard alive through
  `apply_ntfs`, then picks the index through `resolve_image_index`.
- `windows/boot_files.rs`: `fonts_EX`/`Fonts`, `PCAT`/`DVD/PCAT` `boot.sdi`, `_EX` boot
  managers and `memtest` now resolve through `find_case_insensitive`, because ntfs3 /
  ntfs-3g mounts are case-sensitive and Windows media may store lowercase names.
- `furus-proto`: `Options.wim_image_index: Option<u32>`, appended **last** (after
  `windows_customization`), `#[serde(default, skip_serializing_if = "Option::is_none")]`,
  so pre-S40 plans keep byte-identical confirm hashes. `PLAN_VERSION` stays **6**.
- `planner::set_wim_image_index(plan, index)` re-seals a built plan with the same
  `plan.confirm()` call `build` uses; refuses `0` and non-windows plans.
- CLI: `--win-image-index` on `plan` and `write` (`parse_wim_image_index` refuses `0`
  at argv time), `preflight::check_plan` re-checks hand-built plans, and
  `furus-helper::validate` mirrors the same two rules.

## Invariants

- **Extraction**: wimlib opens a host path, so image-volume payloads are materialised as
  `install.wim` / `install.esd` / `install.swm` + `install2.swm` … — canonical
  lowercase, whatever case the media stored, because wimlib's split-WIM sibling
  discovery keys off the first part's name.
- **Cancellation**: checked before resolution and before every copied chunk; a cancelled
  copy returns `CoreError::Cancelled` and leaves nothing behind (the guard drops).
- **Permissions**: the scratch dir is created with `DirBuilder::new().mode(0o700)`, so
  there is no umask-default window, and the payload can be tens of GB of user data.
- **Free space**: `statvfs` on the scratch filesystem is compared with the *whole* payload
  size before the first byte moves; a short filesystem refuses instead of failing halfway.
- **Index precedence**: explicit `wim_image_index` → the WIM's `boot_index` → `1`. Both
  `0` and `> image_count` refuse, naming the requested index and the count. No silent clamp.
- **Validation without a second reseal**: the helper validates the plan the CLI already
  sealed; `set_wim_image_index` is the *only* place the confirm hash is recomputed for
  the index (the CLI and `write --win-image-index` both call it), so no path hashes a
  plan twice or hashes it differently.

## Docs-honesty corrections made in this pass

- `TECHNICAL.md` SWM paragraph now reads "canonical lowercase names … wimlib's split-WIM
  sibling discovery matches the first part's name … a gap in the numbering is refused
  naming the absent part" — matches `part_file_name` (`install_source.rs:165`) and the
  refusal arms (`:281`, `:294`).
- The `open_image_source` attribution is to **S38** (slice 2/4), not S39; the S38 section
  in `TECHNICAL.md` is where that function is introduced.
- A one-line historical note in the S37 `windows_customization` paragraph records that
  S40 appends `wim_image_index` after it (the "last field" claim is true of S37, not of
  the current struct).
- `furus-helper/src/validate.rs` comment: the helper shares the CLI's prefix but omits the
  CLI-only `(see furus analyze)` hint, because the helper's rejection also reaches GUI
  callers.

## Test-hook mutex — and the blocker

`scratch.rs` carries `#[cfg(test)] pub(crate) mod test_hooks { lock_scratch() }`, a
`OnceLock<Mutex<()>>` whose poison is recovered with `poisoned.into_inner()`. It is
`#[cfg(test)]`-only (unreachable from production), holds no production path, and cannot
deadlock on a panicking sibling test.

**Blocker — the mutex fix is incomplete.**
`pipeline::write::tests::copy_fat32_splits_an_oversized_install_wim_before_the_walk`
(`crates/furus-core/src/pipeline/write.rs:3422`) reaches `split_fat32_install_wim`, which
calls `ScratchDir::new()` (`write.rs:1097`), so it creates a live `furus-scratch-*` tree in
the shared temp dir **without** taking `lock_scratch()`. The new
`install_source::tests::scratch_entries()` asserts the whole temp dir holds no
`furus-scratch-*` entries (`install_source.rs` lines 601, 626, 679, 744, 777, 803).
Measured on this machine with `--test-threads=64`:

- `cargo test -p furus-core --lib -- windows::install_source`: **0/40 failures**
- `cargo test -p furus-core --lib -- copy_fat32_splits`: **0/40 failures**
- both filters together: **87/200 failures (43 %)** — always one of the four emptiness
  assertions.

Both tests live in the same `furus-core` lib test binary, so `cargo test --workspace` can
flake. Fix (one line): take
`crate::windows::scratch::test_hooks::lock_scratch()` at the top of that write test, or
(better) have `install_source` assert "no **new** entries" from a before/after snapshot.

**Should-fix — the assertion is about global state.** Even with the lock complete, any
pre-existing `furus-scratch-*` (a SIGKILLed run — the test harness itself can leave one —
or another `furus` process on the same machine) fails these tests. Reproduced: with
`TMPDIR` pointed at a fresh directory containing one `furus-scratch-leftover`, 6 of the 10
tests failed. The snapshot form above closes both items at once.

## Gates (run at review time, commit `2c0498d` + working tree)

- `cargo fmt --all -- --check` → exit 0, no diff.
- `cargo clippy --workspace --all-targets -- -D warnings` → exit 0,
  `Finished dev profile [unoptimized + debuginfo] target(s)`, no warnings.
- `cargo test --workspace` → exit 0, 30 `test result: ok` suites, 0 failed
  (furus-core lib: `1444 passed; 0 failed; 6 ignored`; CLI integration: `170 passed`).
- `cargo xtask assets --check` → `assets: 86 entries, 86 files verified`, exit 0.
- `cargo xtask contract --check` → `contract: all identifiers match the single source of
  truth`, exit 0.

A full-suite pass does **not** discharge the blocker: it passed twice, and the pairing
experiment above shows the failure mode is real and frequent when the two tests overlap.

## Verified by reading, not just by green tests

- The four SWM tests exercise the real branch: the gap test asserts `install3.swm` and
  `install4.swm`, the alone test asserts `install2.swm`, the contiguous and mixed-case
  tests assert the **on-disk** lowercase listing plus byte-exact contents, not the media
  names.
- No `.unwrap()`/`.expect()` in the production paths of `install_source.rs`,
  `scratch.rs`, `boot_files.rs`, `planner::set_wim_image_index`, `validate.rs`, or the CLI
  parsers (all `expect(` hits are inside `#[cfg(test)]`).
- No new crates: `rustix` and `uuid` were already workspace dependencies
  (`Cargo.lock` gains one edge, `rustix` for `furus-core`).
- `assets/` and the frozen asset manifest are unchanged since `cf89576`
  (`git diff cf89576 -- assets` empty).
- `build/` is untracked and unstaged; it is **not** in `.gitignore` (nit).

## Accepted gaps

- No real `install.wim`/`install.swm` was opened by any test. Fixtures are a synthetic ISO
  (built from `test_support` records) plus a synthetic WIM XML header, so wimlib's own
  multi-part sibling discovery is **unproven** end to end; only the naming/contiguity
  contract is pinned.
- No CLI-level ISO→pipeline integration test: a Windows plan's NTFS `mkfs` refuses on a
  `--device-file` seam, so the best the CLI test can do is stop at the mkfs step.
- `planner::build` still hard-codes `wim_image_index: None`; the GUI wiring slice will
  feed it (documented in the field comment and the `set_wim_image_index` doc).

## Next steps

1. Coder: add `lock_scratch()` to `copy_fat32_splits_an_oversized_install_wim_before_the_walk`
   (and preferably switch the four emptiness assertions to a snapshot diff).
2. Coder: re-run the pairing loop above to prove it (`-- windows::install_source copy_fat32_splits`).
3. Reviewer: re-review, re-run the five gates, then commit as
   `feat(s40): ingest Windows To Go editions from ISO images (Rufus 4.16 slice 2/9)`
   with `Reviewed-by: reviewer`.
4. Optional nits: drop or keep `boot_files::resolve_candidate` (one-line wrapper over
   `find_case_insensitive`); add `/build/` to `.gitignore`.

## Slice 2/9 part a — B1 fix applied (final test-only change, 2026-11-30)

Next steps 1, 2 and 4 are done. State after the fix (no production-code change;
tests and `.gitignore` only):

- `install_source.rs`: `scratch_entries()` replaced by `scratch_snapshot()`
  (same scan, sorted, compared before/after). Each of the six affected tests
  takes a `before` snapshot right after `lock_scratch()` and asserts
  `scratch_snapshot() == before` afterwards — immune to a pre-existing leftover
  from a killed run or another process. The two tests holding a live guard
  (`iso_payload_is_found_case_insensitively_and_extracted`,
  `a_contiguous_swm_set_is_extracted_into_the_scratch_dir`) additionally capture
  the scratch tree path and assert it is gone after the drop.
- `write.rs`: `copy_fat32_splits_an_oversized_install_wim_before_the_walk` takes
  `crate::windows::scratch::test_hooks::lock_scratch()` at the top, so both
  `furus-scratch-*` creators are serialised in the shared lib test binary.
- `.gitignore`: `/build/` added next to `/target`.

Proof measured after the fix:

- Targeted pair loop `cargo test -p furus-core --lib -- windows::install_source
  copy_fat32_splits` × 40: **40 pass / 0 fail** (was 87/200 failing before).
- The pair also passes with a simulated leftover (`/tmp/furus-scratch-*` dir
  created beforehand), confirming the snapshot immunity.
- `cargo test -p furus-core windows`: 195 passed, 0 failed.
- `cargo fmt --all -- --check`: clean.
- `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- `cargo test --workspace`: all 30 test binaries `ok`, 0 failed
  (≈2136 passed total, 12 ignored).

Nothing is pushed and nothing is tagged.
