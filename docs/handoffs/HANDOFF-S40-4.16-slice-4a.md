# Handoff — S40 (Rufus 4.16 parity) slice 4/9, part a: offline Secure Boot audit

**Status:** committed on top of `3db71cc`. Nothing pushed or tagged. The commit
cannot name its own hash, so this line names its parent instead.

**Scope:** part a only — the offline audit core in `furus-core` plus its
`ImageReport` wiring. CLI/GUI surfacing and the runtime-validation slice are
not here (see "Remaining work").

## What landed

### `crates/furus-core/src/uefi_sb.rs` (new, 1396 lines)

- **`PeImage::parse`** — the workspace's first PE32/PE32+ parser. Strict bounds,
  no clamping: DOS `MZ`/`e_lfanew`, `PE\0\0`, COFF header, optional header
  (magic `0x10b`/`0x20b`), section table and each section's raw range must all
  fit the file. Caps: 64 sections, optional-header size 96..=512, security
  data-directory entry must fit inside it.
- **`authenticode_sha256`** — the standard image digest excluding exactly the
  4-byte `CheckSum` (optional header +64), the 8-byte security data-directory
  entry (index 4 at `dir_base + 32`, `dir_base` = opt+96 PE32 / opt+112 PE32+),
  and the certificate table `[VA, VA+Size)` only when `Size != 0`. An overlap
  with the checksum field, the security entry or a section refuses.
- **`sbat_rows` / `audit_sbat`** — CSV floor check. `sbat` compares its 3rd
  field (date), every other component its 2nd (generation / security version).
  Dispatch is by component **name**, not value shape; hex (`0x…`) and decimal
  both parse; absent/unknown/malformed rows are silently skipped; a `.sbat`
  over 1 MiB is `unparsable-efi`.
- **`parse_dbx`** — `EFI_VARIABLE_AUTHENTICATION_2` (16-byte `EFI_TIME` +
  `WIN_CERTIFICATE_UEFI_GUID` with `dwLength` at offset 16) followed by the
  `EFI_SIGNATURE_LIST` payload at `16 + dwLength`. Keeps only
  `EFI_CERT_SHA256_GUID` entries' 32-byte hashes; SHA-1 lists ignored; zero,
  overrunning, non-dividing or short lists refuse; no panic on any truncation.
- **`audit` / `run_audit`** — per image: ≤64 `.efi` files, ≤32 MiB per file and
  ≤32 MiB total; every read/parse/hash failure becomes one `unparsable-efi`
  finding, never an abort; findings sorted by `(path, code)`.
- **`DbxDatabase`** — loads the four pinned payloads; any load/parse failure
  disables DBX matching for the run (no finding). Machine → resource:
  `0x14c`→i386, `0x8664`→x64, `0x1c0`→ARM, `0xaa64`→ARM64; unknown → union.

### `crates/furus-core/src/report.rs`

- `ImageReport.secure_boot_warnings: Vec<SecureBootFinding>` appended **last**
  with `serde(default, skip_serializing_if = "Vec::is_empty")`.
- `secure_boot_candidates`, `secure_boot_audit_iso`, `secure_boot_audit_udf`
  run off the existing `TreeIndex` in both the ISO and UDF branches (bridges
  report the UDF side) — no second walk.
- `udf_wants_entries` extended so an `.efi` node triggers the UDF entry walk.

### `crates/furus-core/src/lib.rs`

- `pub mod uefi_sb;` plus the module-index bullet.

## Invariants

- `PLAN_VERSION` untouched (the audit reads an image; it is not plan state).
- `Options` untouched; `assets/` unchanged (the four DBX payloads already
  shipped in slice 1).
- No new crates (`sha2` only) and no `.unwrap()`/`.expect()` in production
  code; the crate still carries `#![forbid(unsafe_code)]`.
- `build/` remains untracked/ignored; no drive-by edits.

## Gates (all exit 0, run on this tree)

```
cargo fmt --all -- --check
  → clean
cargo clippy --workspace --all-targets -- -D warnings
  → Finished dev profile, no warnings
cargo test --workspace
  → furus-core 1491 passed / 0 failed / 6 ignored; every other suite ok
  → uefi_sb module: 13 tests pass
cargo xtask assets --check
  → assets: 86 entries, 86 files verified
cargo xtask contract --check
  → contract: all identifiers match the single source of truth
```

Reviewer additionally verified out-of-band (python, read-only):

```
RCDATA_701.bin: dwLength@16=3259 header_end=3275 lists=1 sha256=47  (consumes to EOF)
RCDATA_702.bin: dwLength@16=3244 header_end=3260 lists=1 sha256=291 (consumes to EOF)
RCDATA_703.bin: dwLength@16=3259 header_end=3275 lists=1 sha256=16  (consumes to EOF)
RCDATA_704.bin: dwLength@16=3244 header_end=3260 lists=1 sha256=22  (consumes to EOF)
```

confirming both the `16 + dwLength` payload offset and the 47/291/16/22 counts.

## Accepted gaps / notes

- **SHA-1 signer allowlist not implemented.** Rufus's four ignored SHA-1
  signer thumbprints need an X.509/PKCS#7 parser and would only *suppress*
  warnings; DBX matches here are literal PE image hashes. Documented in the
  module header and `TECHNICAL.md` §S40.
- **No real vendor ISO exercised.** Proven against synthetic PEs and the real
  pinned DBX bytes; a first end-to-end pass over a shipping Ubuntu/Windows ISO
  is still owed.
- **Floor provenance.** The checked-in decompilation is 4.15
  (`0x1400446a0.c`/`0x140028430.c`), which used `…0x70000` and read the second
  column for every row. The `0xB0000` floor and the date-for-`sbat` rule are
  from the 4.16 analysis in `S40.md` §S40.4 (not checked in). On real
  metadata-format `.sbat` sections the `sbat` row's third field is a
  description, so it parses to `None` and is skipped — the same inert result as
  flooring `sbat` at `1` — while shim/grub/grub.proxmox/bootmgr match the
  extended rows' generation column.
- **README.** The report-object paragraph in `README.md` does not yet list
  `secure_boot_warnings`; the Publisher's docs commit is expected to add it
  (README updates are Publisher-owned).

## Remaining work (later slices)

- Surface findings in `furus analyze` (human + `--json`) and the GUI banner
  (S40.4 item 3) — not part a.
- The runtime `uefi-md5sum`/`md5sum.txt` slice (S40.5) is independent.
