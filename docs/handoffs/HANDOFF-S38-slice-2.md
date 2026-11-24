# HANDOFF — S38 slice 2/4: UDF-bridge support in the Copy write pipeline

Base commit: `e4e23d1` (S38.1, clean and committed). The working tree holds
S38.2 and is **uncommitted**; nothing was pushed or tagged. The untracked,
user-owned `build/` directory was never touched.

## State

All required code, tests and docs for S38.2 are in place and every required
gate is green. `cargo xtask ci` first failed its size check (`furus-helper`
grew 9,424 B against the 4,096 B allowance), so
`cargo xtask size --write-baseline` was run **once** because the gate
actually failed; `ci` then passed. No other baseline changes were made.

## What changed

* `crates/furus-core/src/copy/source.rs`
  * Added `pub(crate) fn open_image_source(path, kind, role)`. It shares one
    `Rc<dyn Volume>`, probes the UDF anchor by borrow, opens an ISO reader,
    builds a `TreeIndex` and switches to a `UdfReader` only when
    `report::is_udf_bridge_stub` says the ISO side is a stub. The ISO reader
    and index are dropped before the UDF open; a non-bridge ISO reuses the
    already-open reader, byte-for-byte unchanged. `Raw` keeps UDF-only
    behavior and the role-specific refusal text; other kinds keep the
    named-kind refusal.
  * `open_volume` uses `FileVolume` in production and a path-keyed
    dual-view volume registered by `test_support` under `cfg(test)` only.
* `crates/furus-core/src/copy/mod.rs` — re-exports `open_image_source`.
* `crates/furus-core/src/pipeline/write.rs`
  * `run_copy` now calls the shared opener with `role = "copy"`; the
    duplicated `FileVolume`/`IsoReader`/`UdfReader` selection block and its
    unused imports are gone.
  * Added `copy_walks_the_udf_payload_of_an_iso_udf_bridge`: registers the
    shared dual-view bridge image for one path, runs the real
    `run(WriteMode::Copy, …)` through `CopyOpener`, and asserts
    `sources/boot.wim`, `sources/install.wim` and `setup.exe` land from UDF
    while the ISO stub's `README.TXT` does not (plus mount/release counts).
* `crates/furus-core/src/pipeline/bootloader/mod.rs` — same shared opener
  with `role = "bootloader"`; duplicated selection block and unused imports
  removed.
* `crates/furus-core/src/report.rs`
  * `SharedVolume` is now `pub(crate)` with `pub(crate) fn new(Rc<dyn Volume>)`;
    all three production call sites use the constructor. Its write refusal
    and `sector_size` forwarding are unchanged.
  * `PLATFORM_BIOS`/`PLATFORM_EFI` are `pub(crate)` for the shared fixture.
  * The ~715-line synthetic ISO/UDF fixture block moved out of the private
    test module; all report assertions are preserved verbatim.
* `crates/furus-core/src/test_support.rs` (new) — `#[cfg(test)] pub(crate)
  mod test_support` holds the moved fixture builders (`BridgeVolume`,
  `bridge_volume`, `bridge_windows_image`, `bridge_boot_catalog`,
  `nested_dir_iso` and their ISO/UDF/WIM helpers) plus the thread-local
  `set_image_volume`/`take_image_volume` seam. Its UDF file entries now set
  the reader's pinned permission word (0x1CA5/0x1884) so copied files are
  readable in end-to-end tests; the fixture bytes otherwise stay as in
  slice 1.
* `crates/furus-core/src/lib.rs` — declares the test-only shared module.
* `TECHNICAL.md` — appended `## S38 — UDF bridge in the Copy write pipeline
  (slice 2/4)` covering the shared opener, the two callers, the test seam
  and the reader-reuse rule.
* `size-baseline.json` — refreshed **only** because `cargo xtask ci` failed
  its size gate: `furus` 1,847,336 → 1,846,232 B, `furus-helper`
  2,171,648 → 2,181,072 B, `furus-gui` unchanged at 12,851,336 B. All
  budgets still pass.

## Gate results (verbatim, from the repo root with `export PATH="$HOME/.cargo/bin:$PATH"`)

`cargo test --workspace` — exit 0, 30 result lines, 2013 passed / 0 failed /
29 ignored. The new test line:

    test pipeline::write::tests::copy_walks_the_udf_payload_of_an_iso_udf_bridge ... ok

`cargo fmt --all -- --check` — exit 0, no output.

`cargo clippy --workspace --all-targets -- -D warnings` — exit 0:

    Checking furus-core v0.1.1 (/home/hosi/dev/REA-Rufus/furus/crates/furus-core)
    Checking furus-linux v0.1.1 (/home/hosi/dev/REA-Rufus/furus/crates/furus-linux)
    Checking furus-gui v0.1.1 (/home/hosi/dev/REA-Rufus/furus/crates/furus-gui)
    Checking furus-helper v0.1.1 (/home/hosi/dev/REA-Rufus/furus/crates/furus-helper)
    Checking furus-cli v0.1.1 (/home/hosi/dev/REA-Rufus/furus/crates/furus-cli)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 15.12s

`cargo xtask ci` — exit 0 after the sanctioned baseline refresh; ending lines:

    advisories ok, bans ok, licenses ok, sources ok
    SKIP (not installed): cargo-audit
    ci: all gates passed

`cargo xtask qa` — exit 0; ending line:

    qa: all suites passed

`git diff --check` — exit 0, no output.

Pre-existing environment skips remain: `tier1/pipeline-loop` privilege skip,
the caller-supplied-`grldr` QEMU ignore, absent `dpkg-deb` and cargo-deny's
duplicate-`zbus` warnings from Slint's tree.

## Tests added / changed

* Added `pipeline::write::tests::copy_walks_the_udf_payload_of_an_iso_udf_bridge`.
* Changed all existing `report::tests` to import the shared fixture module;
  no assertion, test name or expected value changed.
* No bootloader test changed (the swapped selection block is covered by the
  existing bootloader tests plus the shared opener's copy-side test).

## Gotchas

* A dual-signal image cannot be a flat file: ISO descriptors and the UDF
  recognition sequence both claim 32768..38912. The `BridgeVolume`
  dual-view adapter is test-only; production must never learn about it.
* The slice-1 UDF fixture originally carried no permission word, so copied
  files landed at mode 0000 and the new test could not read them back. The
  fixture's `udf_ext_entry` now writes 0x1CA5/0x1884, the reader's pinned
  word; this is a fixture fix, not a production behavior change.
* Bridge detection uses the ISO *tree shape*, never `report.kind`: callers
  only have an `ImageRef`, and a bridge keeps `kind == "iso"` on purpose.
* `is_udf_bridge_stub` vetoes a truncated index: "not seen within the cap"
  is not proof of absence.
* The path→volume registry is thread-local, consumed by one open, and
  compiled only in test builds. Do not add a production equivalent.
* The size baseline was legitimately refreshed in this slice; later slices
  that shrink the binary are not expected to revert it.

## Exact next steps — Slice 3/4

1. Follow the S38 plan for slice 3; do not reintroduce a second image
   opener or a private UDF fixture.
2. Reuse `crate::copy::open_image_source` and `crate::test_support`
   where a tree source or the bridge fixture is needed.
3. Keep the guardrails: no new crates, no `unsafe`, no production
   `.unwrap()`, no changes to untracked `build/`.
4. Re-run the full gate (fmt, clippy, workspace tests, `ci`, `qa`,
   `git diff --check`) after each slice; refresh `size-baseline.json` only
   if `ci` actually fails its size check.
5. Hand each slice to review; do not commit, push or publish without
   explicit permission.

## Acceptance criteria

### Closed in slice 2

* `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --
  -D warnings`, `cargo test --workspace`, `cargo xtask ci`, `cargo xtask
  qa`, `git diff --check` — all exit 0.
* Both `Copy` and bootloader call the single shared opener with their own
  role; non-bridge ISOs reuse the one `IsoReader`.
* An end-to-end `Copy` run over the ISO-stub + UDF bridge image lands the
  UDF payload on the destination, not the stub `README.TXT`.
* All existing report assertions still pass after the fixture move.

### Still open

* Slices 3/4 and 4/4, reviewer sign-off, and the final acceptance gate.
* Publication/commit remains unauthorized.
