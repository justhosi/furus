# S39 — ECMA-167 VRS bridge scanner — FINAL HANDOFF (slice 1/1 complete)

Repo: `/home/hosi/dev/REA-Rufus/furus/`, branch `main`. Base HEAD
`9b098ba` (`docs(s38): final acceptance, README row and authoritative
handoff (slice 4/4)`). This slice is deliberately **uncommitted for the
reviewer**; its commit is named `final docs commit pending review` in the
README table because a commit cannot contain its own hash. `cargo`/`rustc`
live in `~/.cargo/bin`; every cargo command was prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`.

This is the authoritative S39 status record. S39 repairs
`UdfReader::open()` on real ISO9660+UDF bridge discs: instead of demanding
`BEA01` in the very first 2048-byte sector at byte 32768, the reader now
scans up to 64 sectors, tolerates leading ISO9660 descriptors, and parses
the ECMA-167 Extended Area with a strict state machine. No commit, push,
tag or Publisher action is authorized by this document.

## Status: slice 1/1 complete and gate-verified — local only, nothing pushed or tagged

| Commit | Slice | Subject |
|---|---|---|
| final docs commit pending review | S39.1 | Bounded ECMA-167 VRS bridge scanner, reader tests, `BridgeVolume` fixture adaptation, final acceptance docs |

Changed files in this slice:

- `crates/furus-core/src/udf/reader.rs` — the scanner and seven new tests.
- `crates/furus-core/src/test_support.rs` — the test-only dual-view fixture.
- `TECHNICAL.md` — the S39 acceptance section.
- `README.md` — the S39 row after S38.
- `docs/handoffs/HANDOFF-S39.md` — this handoff.

`size-baseline.json` was **not** changed: the size gate passes within its
4,096-byte allowance. `fs/udf.rs`, `fsprobe.rs`, `report.rs`, `copy/source.rs`
and `pipeline/write.rs` were not touched. The untracked user-owned `build/`
directory was never staged, read into docs or otherwise touched. No reset,
rebase, amend, push or tag was performed.

**The user has not authorized publishing any of this. S39 is ready for
manual sign-off, but nothing may be pushed or tagged until that explicit
permission is given. Publication and tagging are left entirely to the
manual maintainer / `Publisher`.**

## Root cause and fix

`read_nsr()` read one fixed 6144-byte region at byte 32768 and required
sector 16 = `BEA01`, sector 17 = `NSR02`/`NSR03`, sector 18 = `TEA01`.
On a bridge disc sector 16 is the ISO9660 Primary Volume Descriptor
(`type 0x01`, `CD001`), followed by boot/supplementary descriptors and the
terminator; the UDF chain begins several sectors later. The first check
therefore refused with
`the UDF recognition sector at byte 32768 has struct type 0x01 not 0x00`.

The replacement scan owns two constants: `VRS_SECTOR_BYTES = 2048` and
`MAX_VRS_SECTORS = 64`. For each index it computes the absolute offset with
checked arithmetic, bounds-checks `offset + 2048` against `total`, reads one
sector with `read_bytes`, and inspects `[0]` type, `[1..6]` identifier
(sanitised with `device_text`) and `[6]` version. Maximum I/O is 128 KiB.
Out-of-bytes refusals name the old window `32768..38912` so the existing
short-store test still holds.

The state machine has two phases. Before `BEA01`, `CD001` (any type) and
`BOOT2` are accepted as leading descriptors; a bad *first* sector keeps the
old descriptive refusal, and later unknown sectors are skipped because that
space belongs to the ISO tree. `type 0x00` + `BEA01` + version `0x01` enters
the Extended Area, where type and version must both be right, exactly one
`NSR02`/`NSR03` may appear, `BOOT2` is legal, and `TEA01` returns the NSR.
Missing NSR, duplicate NSR, wrong bytes or a missing `TEA01` each refuse
with the absolute offset and the bytes found. A scan that exhausts the
bound names the missing part (`BEA01`, `NSR02/NSR03` or `TEA01`).

The old fixed-window helpers are gone (`check_sector`, `check_nsr`,
`check_type_byte`, `sector_identifier`, `check_version_byte`,
`identifier_mismatch`, `RECOGNITION_LEN`); `clippy -D warnings` sees no dead
code. No production `.unwrap()` or `.expect()` was added and no crate was
added; `furus-core` keeps `#![forbid(unsafe_code)]`.

### VRS audit

`git grep -n '32768\|BEA01\|RECOGNITION_AT' -- crates/furus-core/src/`
confirmed `udf/reader.rs::read_nsr` is the only production read path that
rejects a leading `CD001`. `fs/udf.rs` validates freshly written pure-UDF
images for the pinned writer revision (`NSR03` only) and must stay strict.
`fsprobe.rs` only probes a prefix for `BEA01`/`NSR0` in descriptors 16..=23
and never rejects a leading `CD001`. The `32768` occurrences in
`copy/source.rs` and `pipeline/write.rs` are fixture builders. Both files
named in the "leave untouched" instruction are unchanged.

### Test fixture adaptation

`BridgeVolume` previously intercepted exactly one 6144-byte read at byte
32768. The new scanner reads 2048 bytes at a time — the same shape as the
ISO reader's sector reads — so the fixture now composes the whole 64-sector
VRS window from ISO image bytes and writes `BEA01`/`NSR03`/`TEA01` into free
sectors 40..42, past the ISO descriptors, El Torito catalog, stub root and
README. Reads whose whole range falls inside the window come from the
composed buffer; everything else comes from the ISO image. ISO-visible
sectors are byte-identical, so the S38 bridge report keeps its `ISOSTUB`
label, boot flags and stub tree while the UDF reader genuinely walks the new
scanner path. The adapter is `#[cfg(test)]`-only.

### Tests added (seven, all in `udf::reader::tests`)

- `bridge_recognition_after_leading_cd001_opens_and_reads` — three leading
  `CD001` sectors, then `BEA01`/`NSR03`/`TEA01`; open, NSR, listing and file
  read all work.
- `bridge_recognition_with_boot2_in_the_extended_area_opens` —
  `BEA01` → `BOOT2` → `NSR02` → `TEA01` opens with `Nsr02`.
- `bridge_recognition_skips_unknown_leading_sectors` — a non-`CD001` sector
  before `BEA01` is skipped within the bound.
- `bridge_recognition_without_tea01_refuses` — truncated store names `TEA01`
  and the old window end `38912`.
- `bridge_recognition_without_nsr_refuses` — `TEA01 before NSR02/NSR03`
  with absolute byte offset.
- `bridge_recognition_duplicate_nsr_refuses` — a second NSR names the
  descriptor and offset.
- `bounded_vrs_scan_refuses_when_bea01_is_absent` — 64 sectors of leading
  descriptors end with `BEA01 was not found` and the window end `163840`.

Existing pure-UDF tests (`nsr02_opens_too`,
`bad_recognition_identifier_refuses`, `short_store_refuses_before_any_parse`)
and all S38 bridge/report/copy tests pass unchanged.

## Verification — exact gate results

All commands ran from the repo root on uncommitted source on top of
`9b098ba`. Logs are in `/tmp/opencode/s39-final/` (`fmt.log`, `clippy.log`,
`test.log`, `ci.log`, `ci-retry.log`, `qa.log`, `dist.log`, `diffcheck.log`).

- `cargo fmt --all -- --check` → **exit 0**, no output.
- `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**, no
  warnings. Final lines:

  ```text
      Checking furus-core v0.1.1 (/home/hosi/dev/REA-Rufus/furus/crates/furus-core)
      Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.57s
  ```

- `cargo test --workspace` → **exit 0**: **2023 passed / 0 failed / 29
  ignored = 2052** across 30 result lines (S38 floor was 2045; S39 added
  seven tests). Representative verbatim lines:

  ```text
  test result: ok. 1376 passed; 0 failed; 6 ignored; 0 measured; 0 filtered out; finished in 32.48s
  test result: ok. 117 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.79s
  test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.18s
  ```

  The seven new test lines are:

  ```text
  test udf::reader::tests::bridge_recognition_after_leading_cd001_opens_and_reads ... ok
  test udf::reader::tests::bridge_recognition_with_boot2_in_the_extended_area_opens ... ok
  test udf::reader::tests::bridge_recognition_skips_unknown_leading_sectors ... ok
  test udf::reader::tests::bridge_recognition_without_tea01_refuses ... ok
  test udf::reader::tests::bounded_vrs_scan_refuses_when_bea01_is_absent ... ok
  test udf::reader::tests::bridge_recognition_without_nsr_refuses ... ok
  test udf::reader::tests::bridge_recognition_duplicate_nsr_refuses ... ok
  ```

- Focused `cargo test -p furus-core udf` → **exit 0**, `138 passed;
  0 failed; 0 ignored` in the lib suite. Focused `cargo test -p furus-core
  report` → **exit 0**, `83 passed; 0 failed; 0 ignored` in the lib suite
  (report bridge tests are named `bridge_*` / `*_iso_*`, so the full
  workspace suite was also run).
- `cargo xtask ci` → **exit 1 on both the first run and the one retry,
  solely at the last `cargo deny check` step**. Every earlier gate passed:
  `==> fmt`, `==> clippy`, `==> test`, `==> assets --check`,
  `==> parity --check`, `==> contract --check`, `==> size`. Verbatim size
  and failure lines from the retry:

  ```text
  ==> size
      Finished `release` profile [optimized] target(s) in 0.41s
  furus: 1846888 bytes (budget 3000000) [OK]
  furus-helper: 2181728 bytes (budget 2500000) [OK]
  furus-gui: 12856456 bytes (budget 14000000) [OK]
  total: 16885072 bytes
  size: within committed baseline allowance, all budgets OK
  ==> cargo-deny
  2026-11-24 12:29:53 [ERROR] failed to fetch advisory database https://github.com/RustSec/advisory-db with cli: failed to fetch latest changes: ["-C", "/home/hosi/.cargo/advisory-dbs/advisory-db-3157b0e258782691", "fetch", "--depth=1", "-u", "origin", "+main:main"]
  fatal: unable to access 'https://github.com/RustSec/advisory-db/': Could not resolve host: github.com

  Error: `cargo deny check` exited with exit status: 1
  ```

  This is a pre-existing sandbox network limitation (no DNS for
  `github.com`), **not** a code defect and **not** a size drift. Because the
  size gate passes, `cargo xtask size --write-baseline` was **not** run.
  Re-run `cargo xtask ci` on a networked machine to obtain the advisory
  sign-off.
- `cargo xtask qa` → **exit 0**. Final verbatim lines:

  ```text
  PASS  tier1/windows-bootloader
  SKIP  tier1/pipeline-loop: loop-device / throughput tests need --privileged
  ==> tier 2: headless QEMU boot
  PASS  tier2/bios-smoke
  PASS  tier2/bios-bootloaders
  PASS  tier2/uefi-ntfs-ovmf
  qa: all suites passed
  ```

  The caller-supplied-`grldr` QEMU ignore
  (`grub4dos_boots_to_its_prompt_in_qemu`) remains pre-existing.
- `cargo xtask dist` (default out-dir only — **not** `./build`) → **exit 0**.
  Full verbatim output:

  ```text
      Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.10s
       Running `target/debug/xtask dist`
  dist: building release workspace for x86_64-unknown-linux-gnu...
      Finished `release` profile [optimized] target(s) in 0.57s
  dist: furus: 1846888 bytes (budget 3000000) [OK]
  dist: furus-helper: 2181728 bytes (budget 2500000) [OK]
  dist: furus-gui: 12856456 bytes (budget 14000000) [OK]
  dist: validated 11 packaging files
  dist: staged bundle into /home/hosi/dev/REA-Rufus/furus/target/dist-staging/x86_64-unknown-linux-gnu
  dist: wrote /home/hosi/dev/REA-Rufus/furus/target/dist/x86_64-unknown-linux-gnu/furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz
  skip .deb: dpkg-deb not available
  dist: target=x86_64-unknown-linux-gnu out_dir=/home/hosi/dev/REA-Rufus/furus/target/dist/x86_64-unknown-linux-gnu
  dist: artifacts: furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz
  ```

- `git diff --check` → **exit 0**, no output (final run after these docs).

### Size baseline — unchanged

`size-baseline.json` still holds furus **1,846,232 / 3,000,000**,
furus-helper **2,181,072 / 2,500,000** and furus-gui **12,855,816 /
14,000,000**. The measured S39 binaries are 1,846,888 / 2,181,728 /
12,856,456 B — growth of 656 / 656 / 640 B, all inside the 4,096-byte
allowance. Do not run `cargo xtask size --write-baseline` without a new,
genuine size-gate failure.

### Pre-existing environment skips / warnings (not S39 regressions)

- `cargo-audit` not installed → `ci` prints `SKIP (not installed)`.
- No DNS for `github.com` → `cargo deny check` cannot refresh the RustSec
  advisory DB; this is the only `xtask ci` failure.
- `.deb` packaging skipped because `dpkg-deb` is absent.
- `tier1/pipeline-loop` needs `--privileged`; one caller-supplied-`grldr`
  QEMU ignore.

## Guardrails held

- `furus-core` keeps `#![forbid(unsafe_code)]`; zero new unsafe blocks and
  zero new crates or dependencies.
- Zero new production `.unwrap()` / unnecessary `.expect()`.
- Bounded I/O: at most 64 reads of 2048 bytes (128 KiB) from byte 32768;
  every read's end is checked against `total` before the read.
- `fs/udf.rs` (writer validator) and `fsprobe.rs` (prefix probe) untouched.
- No commit, push, tag or Publisher invocation. The untracked, user-owned
  `build/` directory was never touched; `dist` used only its default
  `target/dist/<triple>` out-dir.

## Gotchas and residual risks

- **Synthetic fixtures only.** The bridge image and `BridgeVolume` adapter
  are `#[cfg(test)]` fixtures. They model the sector arrangement of real
  `oscdimg` bridge discs (leading `CD001`, Extended Area after the ISO
  terminator) but no real Windows ISO was available in this environment.
- **No live Desktop check.** The plan's manual step — reinstall `usr` from
  `target/dist/.../furus-*.tar.gz`, open `furus-gui`, select
  `en-us_windows_11_business_editions_version_26h2_updated_nov_2026_x64_dvd_b9b9c498.iso`,
  confirm it analyses as Windows 11 with **Image option** and opens the
  **Windows User Experience** modal on **START** — was not performed. No
  display, removable USB or Polkit session exists here.
- **Network advisory DB.** `cargo xtask ci` cannot finish on this sandbox;
  the failure is environmental and must be re-checked on a networked host,
  where the earlier gates should then complete with `ci: all gates passed`.
- **Unknown leading sectors are skipped, not validated.** The tolerant
  pre-BEA01 phase accepts any identifier after sector 0. This is required
  for bridge discs but means a corrupt sector in that window does not by
  itself refuse the image; the Extended Area checks remain strict.
- **64-sector ceiling.** A bridge whose Extended Area starts beyond sector
  79 from byte 32768 will be refused. That is a deliberate hostile-image
  bound, not a discovered limit of real media.

## Acceptance criteria — for the reviewer

- [x] `UdfReader::open()` succeeds on a bridge with leading `CD001`
      descriptors; NSR, listing and file read are correct.
- [x] `BOOT2` inside the Extended Area is accepted; missing/duplicate NSR,
      missing `TEA01`, wrong type/version and the sector bound all refuse
      with absolute offsets and sanitised identifiers.
- [x] Existing pure-UDF and S38 bridge/report/copy tests pass unchanged.
- [x] Bounded I/O (64 x 2048 bytes), no new crate, no unsafe, no new
      production unwrap/expect.
- [x] `fmt`, `clippy`, `test --workspace`, `qa`, `dist`, `git diff --check`
      pass; `ci` passes every gate except the network-blocked advisory DB.
- [ ] Reviewer sign-off, then manual `cargo xtask ci` on a networked host
      and the live-desktop Windows ISO check above.
- [ ] Explicit user permission before any commit, push or tag. Nothing in
      S39 authorizes publication; the README row uses
      `final docs commit pending review` because this slice is uncommitted.
