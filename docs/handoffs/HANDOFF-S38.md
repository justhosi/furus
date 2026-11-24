# S38 — UDF bridge, locale catalog and GUI i18n — FINAL HANDOFF (slice 4/4 complete)

Repo: `/home/hosi/dev/REA-Rufus/furus/`, branch `main`. Code HEAD `7b8832e`
(`feat(s38): ship locale catalog in native packages (slice 3/4)`). The three
committed S38 slices are, oldest first, `e4e23d1`, `b759200`, `7b8832e`; each
carries `Reviewed-by: reviewer`. This final slice (4/4) is **uncommitted for
the reviewer**, so its commit is listed as `final docs commit pending review`
below. `cargo`/`rustc` live in `~/.cargo/bin`; prefix every cargo command with
`export PATH="$HOME/.cargo/bin:$PATH"`.

This is the authoritative S38 handoff. It supersedes the three per-slice
handoffs (`HANDOFF-S38-slice-1.md`, `-slice-2.md`, `-slice-3.md`) as the single
status record. S38 teaches the analyser and both write pipelines to consume
ISO+UDF bridge images, ships the locale catalog in every native package, and
wires all 16 static GUI captions through the locale bridge with an RTL-safe
Persian fallback. Working rule throughout: one slice at a time, coder then
independent reviewer. No commit, push, tag or Publisher action is authorized
by this document.

## Status: ALL slices 1-4/4 complete and gate-verified — local only, nothing pushed or tagged

| Commit | Slice | Subject |
|---|---|---|
| `e4e23d1` | S38.1 | `feat(s38): detect UDF bridge, split-WIM and dual-arch Windows ISOs` |
| `b759200` | S38.2 | `feat(s38): share UDF-bridge image opener across copy and bootloader` |
| `7b8832e` | S38.3 | `feat(s38): ship locale catalog in native packages` |
| final docs commit pending review | S38.4 | GUI i18n wiring, caption sanitizer, fa-IR catalog, RTL smoke, final acceptance docs |

Slice 4 changes `crates/furus-gui/src/i18n_bridge.rs`,
`crates/furus-gui/src/main.rs`, `crates/furus-gui/ui/main.slint`,
`crates/furus-gui/tests/render_smoke.rs`, `size-baseline.json`, `TECHNICAL.md`,
`README.md` and this handoff. No source file from slices 1-3 was revisited.
The size baseline was refreshed **once** in this slice because `cargo xtask
ci` genuinely failed its drift check (see "Size baseline" below); no other
baseline edit was made. No reset, rebase, amend, push or tag was performed.
The published `v0.1.1` tag already exists from an earlier release; S38
creates or moves no tags.

**The user has not authorized publishing any of this. S38 is ready for manual
sign-off, but nothing may be pushed or tagged until that explicit permission
is given. Publication and tagging are left entirely to the manual maintainer
/ `Publisher`; this work never pushes and never tags.**

## Overall S38 slice plan (1/4 .. 4/4)

| Slice | Scope | Status |
|---|---|---|
| 1/4 | S38.1 — shared read-only volume in `report::analyze`; bridge detection by ISO tree shape; one `analyze_udf` tail preserving El Torito flags; split-WIM, dual-arch and `bootmgr.efi`+`setup.exe` Windows markers; synthetic UDF fixture | **Complete, verified** — `e4e23d1` |
| 2/4 | S38.2 — `copy::open_image_source(path, kind, role)` shared by `run_copy` and the bootloader; bridges walk the UDF payload, ordinary ISOs reuse the open reader; test-only dual-view volume registry | **Complete, verified** — `b759200` |
| 3/4 | S38.3 — `RCDATA_500.bin` staged at `usr/share/furus-linux/assets/RCDATA_500.bin` (0644); owned by tarball, `.deb`, `.rpm` and `.pkg.tar.zst`; release workflow file-list checks | **Complete, verified** — `7b8832e` |
| 4/4 | S38.4 — 16 GUI caption ids, caption sanitizer, complete fa-IR embedded catalog, RTL render smoke, final full gate, README row, `TECHNICAL.md` acceptance, this handoff | **Complete; docs left uncommitted for reviewer** |

## Slice 1/4 — bridge detection (commit `e4e23d1`, `Reviewed-by: reviewer`)

`crates/furus-core/src/report.rs` and `TECHNICAL.md`.

- `analyze` converts the single `Box<dyn Volume>` into `Rc<dyn Volume>`,
  probes ISO magic and the UDF anchor through borrows, then hands each reader
  a `SharedVolume` clone. `SharedVolume` forwards reads, `total_bytes` and
  `sector_size` and refuses writes with `CoreError::invalid("shared image
  volume is read-only")`. No new crate, no `unsafe`, no byte clone.
- `is_udf_bridge_stub(&TreeIndex, bool)` is the only bridge gate: UDF probed
  positive, a *complete* ISO index with at most root + one entry, and no
  boot/install/metadata/EFI/bootloader marker in that ISO tree. A truncated
  index vetoes the bridge — absence within a capped walk is not proof of
  absence.
- The UDF tail is one `analyze_udf(reader, iso_catalog, iso_labels)`. Pure UDF
  keeps `kind: "udf"`; a bridge is rewritten to `kind: "iso"` / `is_iso: true`
  while `is_udf`, `labels.udf` and El Torito-derived `has_bios`/`has_efi`
  survive. The `"iso"` label is deliberate: CLI and GUI callers branch on it.
- Windows markers now include `/sources/install.swm`, `/x64/sources/*`,
  `/x86/sources/*` (boot/install WIM, SWM, ESD) and `/bootmgr.efi` with
  `/setup.exe`. WIM opening tries root → x64 → x86, plain WIM → SWM → ESD.
- Eight new `report::tests` cover the bridge report, the no-catalog bridge,
  split SWM, dual-arch WIM, `bootmgr.efi`, the stub gate veto, an ordinary
  Linux ISO and the read-only shared volume. The synthetic 2048-byte-block
  UDF fixture and `BridgeVolume` dual-view adapter were introduced here.

`cargo xtask ci` failed its size gate on the first run (CLI grew 4,384 B vs a
4,096 B allowance), so `cargo xtask size --write-baseline` was run once as
sanctioned; all gates then passed. See `HANDOFF-S38-slice-1.md`.

## Slice 2/4 — shared write-pipeline opener (commit `b759200`, `Reviewed-by: reviewer`)

`crates/furus-core/src/copy/source.rs`, `copy/mod.rs`,
`pipeline/write.rs`, `pipeline/bootloader/mod.rs`, `report.rs`,
`test_support.rs`, `lib.rs` and `TECHNICAL.md`.

- One `copy::open_image_source(path, kind, role)` owns the whole image choice.
  `run_copy` calls it with `role = "copy"` and the bootloader with
  `"bootloader"`; the duplicated `ImageKind` matches and their unused imports
  are gone. `Raw` remains UDF-only and refuses with the caller's role in the
  message; other kinds name themselves exactly as before.
- The opener probes UDF by borrow, opens an `IsoReader`, builds a `TreeIndex`
  and asks `is_udf_bridge_stub`. On a bridge it drops the ISO reader/index
  before opening a `UdfReader` from another shared clone; on an ordinary ISO
  it reuses the same reader, byte-for-byte unchanged.
- `report::SharedVolume` became `pub(crate)` with a `new(Rc<dyn Volume>)`
  constructor. The ~715-line bridge fixture moved into a `#[cfg(test)]
  pub(crate) mod test_support` with a thread-local path→volume registry; its
  UDF entries now carry the reader's pinned permission word so copied files
  are readable. `copy_walks_the_udf_payload_of_an_iso_udf_bridge` drives the
  real `run(WriteMode::Copy, …)` and asserts UDF WIMs land while the ISO stub
  `README.TXT` does not.

`cargo xtask ci` again failed its size gate first (helper grew 9,424 B), so
the baseline was refreshed once; all gates then passed. See
`HANDOFF-S38-slice-2.md`.

## Slice 3/4 — locale catalog packaging (commit `7b8832e`, `Reviewed-by: reviewer`)

`xtask/src/dist.rs`, `xtask/src/dist/tests.rs`, `packaging/rpm/furus.spec`,
`packaging/arch/PKGBUILD`, `packaging/README.md`,
`.github/workflows/release.yml` and `TECHNICAL.md`.

- `stage_tree` copies `assets/resources/RCDATA_500.bin` into the shared dist
  tree at `usr/share/furus-linux/assets/RCDATA_500.bin` (mode `0644`),
  matching the path `furus_core::paths::asset_path` resolves at runtime. The
  existing staged-layout test now asserts 13 exact paths and modes.
- The tarball, `.deb`, `.rpm` and `.pkg.tar.zst` all consume that one staging
  tree; the release workflow verifies the asset in both the RPM and Arch file
  lists. No new artifact or `SHA256SUMS` entry; the Arch `SKIP` digest is
  unchanged because the tarball is verified upstream.
- The asset digest in the tarball is
  `ffeef3ab9f2369105021fdf3220f013f51e9f832fe3cf2598b096432e67e2d6c`,
  matching `assets/manifest.json`. No size baseline change: this is a data
  asset. See `HANDOFF-S38-slice-3.md`.

## Slice 4/4 — GUI i18n wiring and final acceptance (uncommitted)

`crates/furus-gui/src/i18n_bridge.rs`, `src/main.rs`, `ui/main.slint`,
`tests/render_smoke.rs`, `size-baseline.json`, `TECHNICAL.md`, `README.md`,
this handoff.

- **16 caption ids.** `CAPTIONS` grew from seven to sixteen. The nine new ids
  are `IDC_SELECT`, `IDS_IMAGE_OPTION_TXT`, `IDS_LABEL_TXT`,
  `IDC_EXTENDED_LABEL`, `IDC_QUICK_FORMAT`, `IDC_BAD_BLOCKS`, `IDC_START`,
  `MSG_007` (Cancel) and `IDCANCEL` (Close). All sixteen also have an `en-US`
  entry in `EMBEDDED_CATALOG`, so the fallback chain has a source text.
- **Deliberate caption-ID deviation.** The plan's literal `IDCANCEL`/`IDOK`
  suggestion is wrong for the shipped catalog. In `RCDATA_500.bin`, `MSG_007`
  is the `IDD_DIALOG` Cancel button (`لغو` in fa-IR), `IDCANCEL` is Close
  (`خروج`), while `IDOK` is OK / `بستن` and appears only in `IDD_ABOUTBOX`;
  `IDCLOSE` does not exist. Using `IDOK` for Cancel would show a Persian
  "Close" on the Cancel button. The mapping is therefore
  `caption-cancel → MSG_007`, `caption-close → IDCANCEL`, and no About-box id
  is used in the main form.
- **Sanitizer.** `sanitize_caption` replaces `&&` with a private-use `U+E000`
  sentinel, drops remaining `&` (Win32 accelerator markers) and the six bidi
  controls `U+202A`..`U+202E` (including RLE `U+202B` and PDF `U+202C`), and
  preserves ZWNJ `U+200C` plus LRM/RLM `U+200E`/`U+200F`. It runs inside
  `LocaleCatalog::translate`, the only path `main.rs::caption` uses, so the
  asset and embedded modes produce equally clean text. The core i18n parser
  was not touched.
- **Embedded fa-IR.** All sixteen ids have real Persian strings, with the
  five ZWNJ joins written as the actual `U+200C` character. Other RTL locales
  keep their `a "r"` stubs; only Persian is populated. A test compares the
  five key captions against the shipped 1.36 MB asset and requires exact
  equality, so dev builds without FHS assets show the same Persian labels.
- **Slint / Rust.** Nine new `in property <string>` defaults replace the
  hardcoded SELECT, Image option, Volume label, extended-label, Quick format,
  bad-blocks, CANCEL, START and CLOSE strings; Image option and Volume label
  use the existing `root.rtl ? right : left` alignment. `render()` adds nine
  `set_caption_*` calls after the existing seven, using the same
  `caption(bridge, lang, id)` helper. Language, CHECKSUM, Advanced options,
  passes, log controls, the confirm/checksum modals and the S37 WUE modal are
  untouched.
- **Tests added.** `i18n_bridge::tests::caption_sanitizer_strips_accelerators_and_bidi_controls_but_keeps_zwnj`,
  `i18n_bridge::tests::real_asset_fa_ir_captions_are_persian_and_match_the_embedded_fallback`
  and `render_smoke::rtl_persian_captions_render_cleanly`. The existing
  `translated_captions_use_ids_and_keep_english_when_untranslated` and all S37
  WUE tests pass unchanged.

### Verification — Slice 4/4

Targeted `cargo test -p furus-gui`: 117 lib + 20 bin + 1 helper-wire + 7
render-smoke, all green. Full gate results are below.

## Final acceptance gate — exact results (all run from repo root)

All commands ran with `export PATH="$HOME/.cargo/bin:$PATH"`. Logs are in
`/tmp/opencode/s38-final/` (`fmt.log`, `clippy.log`, `test.log`, `ci.log` for
the first run, `ci2.log` after the baseline refresh, `qa.log`, `dist.log` /
`dist2.log`). Every gate exited 0 in the final state.

- `cargo fmt --all -- --check` → **exit 0**, clean (no output).
- `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**, no
  warnings. Final two lines:

  ```text
      Compiling furus-gui v0.1.1 (/home/hosi/dev/REA-Rufus/furus/crates/furus-gui)
      Finished `dev` profile [unoptimized + debuginfo] target(s) in 8.65s
  ```

- `cargo test --workspace` → **exit 0**: **2016 passed / 0 failed / 29 ignored
  = 2045** across 30 result lines (S37 floor was 2033; S38 added 12 tests).
  Representative verbatim lines:

  ```text
  test result: ok. 1369 passed; 0 failed; 6 ignored; 0 measured; 0 filtered out; finished in 32.32s
  test result: ok. 117 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.79s
  test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
  test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.05s
  ```

  New test lines:

  ```text
  test i18n_bridge::tests::caption_sanitizer_strips_accelerators_and_bidi_controls_but_keeps_zwnj ... ok
  test i18n_bridge::tests::real_asset_fa_ir_captions_are_persian_and_match_the_embedded_fallback ... ok
  test rtl_persian_captions_render_cleanly ... ok
  ```

- `cargo xtask ci` → **first run exit 1 only on size**:

  ```text
  Error: size drift for `furus-gui`: baseline 12851336 bytes, measured 12855816 bytes (growth 4480 bytes exceeds allowance 4096 bytes); run `cargo xtask size --write-baseline` to update the baseline
  ```

  Because the gate genuinely failed, `cargo xtask size --write-baseline` was
  run **once**. The rerun exited 0. Selected verbatim lines:

  ```text
  ==> fmt
  ==> clippy
  ==> test
  ==> assets --check
  PASS RCDATA_500.bin (1357987 bytes, sha256 ok)
  ==> parity --check
  parity: data/parity.csv is fresh (regeneration changes nothing)
  parity: 2709 data rows
  parity: address sets of parity.csv and functions.csv match (2,709)
  ==> contract --check
  contract: all identifiers match the single source of truth
  ==> size
  furus: 1846232 bytes (budget 3000000) [OK]
  furus-helper: 2181072 bytes (budget 2500000) [OK]
  furus-gui: 12855816 bytes (budget 14000000) [OK]
  size: within committed baseline allowance, all budgets OK
  ==> cargo-deny
  advisories ok, bans ok, licenses ok, sources ok
  SKIP (not installed): cargo-audit
  ci: all gates passed
  ```

- `cargo xtask qa` → **exit 0**, ending:

  ```text
  SKIP  tier1/pipeline-loop: loop-device / throughput tests need --privileged
  PASS  tier2/bios-smoke
  PASS  tier2/bios-bootloaders
  PASS  tier2/uefi-ntfs-ovmf
  qa: all suites passed
  ```

  The caller-supplied-`grldr` QEMU ignore (`grub4dos_boots_to_its_prompt_in_qemu`)
  remains pre-existing.

- `cargo xtask dist` (default out-dir only — **not** `./build`) → **exit 0**.
  Full verbatim output:

  ```text
      Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.10s
       Running `target/debug/xtask dist`
  dist: building release workspace for x86_64-unknown-linux-gnu...
      Finished `release` profile [optimized] target(s) in 0.25s
  dist: furus: 1846232 bytes (budget 3000000) [OK]
  dist: furus-helper: 2181072 bytes (budget 2500000) [OK]
  dist: furus-gui: 12855816 bytes (budget 14000000) [OK]
  dist: validated 11 packaging files
  dist: staged bundle into /home/hosi/dev/REA-Rufus/furus/target/dist-staging/x86_64-unknown-linux-gnu
  dist: wrote /home/hosi/dev/REA-Rufus/furus/target/dist/x86_64-unknown-linux-gnu/furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz
  skip .deb: dpkg-deb not available
  dist: target=x86_64-unknown-linux-gnu out_dir=/home/hosi/dev/REA-Rufus/furus/target/dist/x86_64-unknown-linux-gnu
  dist: artifacts: furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz
  ```

  Catalog proof:

  ```text
  $ tar -tzf target/dist/x86_64-unknown-linux-gnu/furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz | grep RCDATA_500.bin
  usr/share/furus-linux/assets/RCDATA_500.bin
  $ sha256sum target/dist/x86_64-unknown-linux-gnu/furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz
  8440e19af0450e7a9e0e86520283f16c54fe0ea97f65ad97ff4e13b73b7d35f9  target/dist/x86_64-unknown-linux-gnu/furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz
  ```

- `git diff --check` → **exit 0**, clean.

### Size baseline — current committed-on-review values

`size-baseline.json` was refreshed **once in slice 4** because `ci` failed its
drift check; furus **1,846,232 / 3,000,000**, furus-helper
**2,181,072 / 2,500,000**, furus-gui **12,855,816 / 14,000,000**. All are
within budget and `xtask ci` / `xtask dist` size checks pass. Do not run
`cargo xtask size --write-baseline` again without a new, genuine gate failure.

### Pre-existing environment skips / warnings (not S38 regressions)

- `cargo-audit` not installed → `ci` prints `SKIP (not installed)`.
- Duplicate `zbus` / `zbus_macros` (and other) `Cargo.lock` warnings from
  cargo-deny, all rooted in Slint's pinned dependency tree.
- `.deb` packaging skipped because `dpkg-deb` is absent.
- `tier1/pipeline-loop` needs `--privileged`; one caller-supplied-`grldr` QEMU
  ignore. No Qt/kwin `xcb-cursor` warning appeared (offscreen software renderer).

## Guardrails held across S38

- `unsafe_code = "deny"` at the workspace level and crate-level
  `#![forbid(unsafe_code)]` / `#![deny(unsafe_code)]` (Slint macro expansion
  only) preserved; **zero** new unsafe blocks.
- **Zero new crates and zero new dependencies** in any slice.
- **Zero new production `.unwrap()` / `.expect()`**. The pre-existing
  `LocaleCatalog::from_bytes` `.expect("locale catalog bytes must be valid .loc")`
  was not added to or removed; no other production call site gained one.
- The core `.loc` parser is untouched: ZWNJ and other non-ASCII bytes are
  preserved verbatim; sanitisation happens only at the GUI caption boundary.
- Plan confirm compatibility is unchanged: no `PLAN_VERSION` or serialisation
  change in S38.
- The untracked, user-owned `./build/` directory was never staged, deleted,
  read into docs or otherwise touched; `dist` used only its default
  `target/dist/<triple>` out-dir.
- No commit by this slice, no push, no tag and no Publisher invocation.

## Gotchas and residual risks

- **Caption IDs follow the asset, not the plan prose.** `MSG_007` is Cancel and
  `IDCANCEL` is Close; `IDOK`/`IDCLOSE` are not usable here. Reverting to the
  literal suggestion would silently show the wrong word in Persian.
- **Architecture is still hardcoded `"amd64"` in the S37 WUE pipeline** (Copy
  and To Go): `Plan` carries no architecture and the generator maps anything
  but `arm64` to `amd64`. S38 split-WIM/dual-arch detection does not change
  this; pass `"arm64"` at those two call sites if architecture detection is
  added later.
- **Bridge fixtures are synthetic.** The 2048-byte-block ISO/UDF bridge image
  and `BridgeVolume` dual-view adapter live in `#[cfg(test)] test_support`;
  a real bridge disc was not available. The adapter answers the overlapping
  32768..38912 byte window per reader — production code must never learn
  about it, and bridge detection must never rely on `report.kind`.
- **CA 2023 needs firmware support** (carried over from S37). The `_EX` loader
  selection only helps when the target firmware already has the "Windows UEFI
  CA 2023" Secure Boot DB update; missing `_EX` files warn rather than fail.
- **No real-hardware verification.** There is no display, removable USB,
  Polkit session or Windows image in this environment. UDF bridge behaviour
  on real discs, installed-package locale lookup, Persian rendering on a real
  desktop, and Windows Setup with the S37 answer file all need manual
  live-desktop sign-off.
- **Other RTL locales remain stubs** in `EMBEDDED_CATALOG` (`a "r"` only).
  Installed builds get their real translations from the shipped asset; an
  Arabic/Hebrew/Urdu dev build without FHS assets still falls back to English.
- **Slint 1.19 has no RTL layout engine.** `rtl` only mirrors text alignment;
  it does not reorder controls or reverse the button row.

## Manual live-desktop sign-off checklist — maintainer BEFORE Publisher sign-off

Unchecked on purpose; these need a real display, a real removable USB and a
Polkit session. Check each box after testing on the target desktop:

- [ ] With `RCDATA_500.bin` installed at
      `/usr/share/furus-linux/assets/RCDATA_500.bin`, the GUI locale combo
      lists Persian and selecting it mirrors the translated text labels.
- [ ] All 16 captions read correctly in en-US, de-DE, fa-IR; in fa-IR the
      Cancel footer button says `لغو` and Close says `خروج` (never `بستن`).
- [ ] No stray `&`, RLE/PDF tofu boxes or missing ZWNJ joins appear in any
      translated caption.
- [ ] A real ISO+UDF bridge Windows image is analysed as `is_iso && is_udf`
      with Windows facts from the UDF payload, and Copy/To Go land that payload.
- [ ] Split-WIM (`install.swm`) and dual-arch (`x64/`, `x86/`) images classify
      as Windows and remain bootable after a verified write.
- [ ] The installed `.tar.gz`, `.deb`, `.rpm` and `.pkg.tar.zst` each own the
      catalog file at the FHS path; the GUI still shows Persian when no
      `$APPDIR` override is set.
- [ ] The S37 WUE modal, confirm modal, checksum modal and log drawer still
      render and behave as before in both dark and light themes.

## Publication stance

No push and no tag. S38 is complete and locally reviewed, but leaves all
publication and tagging to manual maintainer / `Publisher` sign-off. The user
has **not** authorized publishing; do not create, move or force-update
`v0.1.1`, and do not push any local commits, until that explicit permission is
given. This final documentation slice is still pending reviewer; the table above
lists its commit as `final docs commit pending review` because a commit cannot
contain its own hash. The manual checklist is the last gate before Publisher may
act. The untracked `./build/` directory is user-owned and must not be staged,
deleted or treated as a release artifact.
