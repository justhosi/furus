# HANDOFF — S38 slice 1/4: core ISO/UDF bridge, split-WIM and dual-arch Windows ISO detection

Base commit: `72a1559` (S37 final). Working tree is **uncommitted**; nothing was pushed or tagged. The untracked, user-owned `build/` directory was never touched.

## State

All required code, tests and docs for S38.1 are in place and every required gate is green. `cargo xtask ci` initially failed its size check (the CLI binary grew by 4,384 B against a 4,096 B allowance), so `cargo xtask size --write-baseline` was run **once** because the gate actually failed, and `ci` then passed. No other baseline changes were made.

## What changed

* `crates/furus-core/src/report.rs`
  * Added a private `SharedVolume { inner: Rc<dyn Volume> }` that forwards reads, `total_bytes` and `sector_size`, and refuses writes with `CoreError::invalid("shared image volume is read-only")`.
  * `analyze` now turns the sole box into `Rc<dyn Volume>`, probes ISO magic and the UDF anchor by borrow *before* opening readers, and opens ISO/UDF readers through `SharedVolume` clones.
  * Added `pub(crate) is_udf_bridge_stub(&TreeIndex, bool)`: only a complete ISO index of at most root + one entry, with no Windows/Linux boot, install, metadata, EFI or bootloader marker, qualifies as a bridge.
  * Factored the UDF tail into `analyze_udf(reader, iso_catalog, iso_labels)`. Bridges pass the ISO primary/Joliet labels and the owned El Torito `BootCatalog` into it, then rewrite `kind: "iso"` / `is_iso: true` while keeping `is_udf: true`, `labels.udf` and ISO-derived `has_bios`/`has_efi`. Pure ISO and pure UDF behavior is otherwise unchanged.
  * Windows markers broadened: `/sources/install.swm`, `/x64/sources/*`, `/x86/sources/*` (boot.wim/install.wim/install.esd/install.swm), and `/bootmgr.efi` + `/setup.exe`.
  * Added `open_iso_wim_first` / `open_udf_wim_first`: root → x64 → x86 for each WIM family; priority plain WIM → split SWM → ESD. `udf_wants_entries` triggers the same one extra walk for the new paths.
  * Updated the field docs and the stale UDF-coverage comment; added a reusable synthetic UDF fixture (2048-byte blocks) and a `BridgeVolume` test adapter.
* `TECHNICAL.md` — appended `## S38 — UDF+ISO9660 bridge Windows detection (slice 1/4)` describing the shared adapter, the `"iso"` label choice, El Torito preservation, marker rules and fixture design.
* `size-baseline.json` — refreshed **only** because `cargo xtask ci` failed its size gate: `furus` 1,842,952 → 1,847,336 B, `furus-gui` 12,849,032 → 12,851,336 B, `furus-helper` unchanged at 2,171,648 B. All budgets still pass.

## Gate results (verbatim, from the repo root with `export PATH="$HOME/.cargo/bin:$PATH"`)

`cargo fmt --all -- --check` — exit 0, no output.

`cargo clippy --workspace --all-targets -- -D warnings` — exit 0:

    Blocking waiting for file lock on build directory
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 8.06s

`cargo test --workspace` — exit 0, 30 result lines, 2012 passed / 0 failed / 29 ignored.

`cargo xtask ci` — exit 0 (after the sanctioned baseline refresh); ending lines:

    advisories ok, bans ok, licenses ok, sources ok
    SKIP (not installed): cargo-audit
    ci: all gates passed

`cargo xtask qa` — exit 0; ending line:

    qa: all suites passed

`git diff --check` — exit 0, no output.

Pre-existing environment skips remain: `tier1/pipeline-loop` privilege skip, the caller-supplied-`grldr` QEMU ignore, absent `dpkg-deb` and cargo-deny's duplicate-`zbus` warnings from Slint's tree.

## Tests added

Inside `crates/furus-core/src/report.rs` (`report::tests`): `iso_udf_bridge_reports_windows_from_the_udf_payload`, `iso_udf_bridge_without_a_catalog_keeps_the_iso_shape`, `split_install_swm_marks_a_windows_iso`, `dual_arch_install_wim_marks_a_windows_iso`, `bootmgr_efi_with_setup_marks_a_windows_iso`, `an_ordinary_linux_iso_is_not_a_bridge`, `bridge_stub_gate_vetoes_marked_and_truncated_indexes`, `shared_volume_forwards_reads_but_refuses_writes`. All 57 `report::tests` tests pass.

## Gotchas

* Both readers claim overlapping bytes at 32768..38912 (ISO descriptors vs UDF recognition). The `BridgeVolume` *test-only* adapter serves each its own view; production code must not learn about this fixture.
* A bridge keeps `kind == "iso"` on purpose: CLI/GUI callers branch on that string. Do not "fix" it to `"udf"` without changing every downstream caller.
* The El Torito catalog is an owned `BootCatalog`, so passing it to the UDF helper needs no clone; a `WimFile<'a>` must never outlive its ISO reader.
* `is_udf_bridge_stub` vetoes on a truncated index: absence inside a capped walk is not proof of absence.
* The size baseline was legitimately rewritten in this slice; later slices that shrink the binary are not expected to revert it.

## Exact next steps — Slice 2/4

1. Build on the shared UDF fixture and `is_udf_bridge_stub` already in `report.rs` tests; do not reintroduce a private 512-byte-only fixture.
2. Implement the S38.2 behavior the plan specifies, reusing `analyze_udf` rather than adding a second UDF analysis path.
3. Keep the guardrails: no new crates, no `unsafe`, no production `.unwrap()`, no changes to untracked `build/`.
4. Re-run the full gate (fmt, clippy, workspace tests, `ci`, `qa`, `git diff --check`) after each slice; refresh `size-baseline.json` only if `ci` actually fails its size check.
5. Hand each slice to review; do not commit, push or publish without explicit permission.

## Acceptance criteria

### Closed in slice 1

* `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo xtask ci`, `cargo xtask qa`, `git diff --check` — all exit 0.
* Synthetic ISO+UDF bridge reports `kind == "iso"`, `is_iso && is_udf`, `is_windows`, `labels.udf.is_some()` and preserved BIOS+EFI flags.
* Split-WIM and dual-arch ISOs classify as Windows; a normal multi-entry Linux ISO keeps its old classification.

### Still open

* Slices 2/4, 3/4 and 4/4, reviewer sign-off, and the final acceptance gate.
* Publication/commit remains unauthorized.
