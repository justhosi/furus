# S40 — Rufus 4.16.2445 parity: final handoff

Status: **complete on local `main`, reviewed, not pushed or tagged.**
Branch: `main`. Series start: `d927454`. Series end: `f13e7b5` plus this
documentation/packaging commit.

This plan is distinct from the earlier twelve-commit `fix(s40): … (slice
N/12)` security audit that ended at `d927454`; its record is
`docs/handoffs/HANDOFF-S40.md` and the per-slice `HANDOFF-S40-slice-*.md`
files. The per-slice handoffs for this plan are
`HANDOFF-S40-4.16-slice-<N><part>.md`.

## Goal and guardrails

Bring `furus` to parity with every Linux-applicable change in Rufus
`4.16.2445`, using the read-only evidence set: the unpacked PE
(`rufus-4.16.exe`, packed SHA-256 `8351a56c…6cfc`, unpacked
`438b5b7a…396e`), the extracted resources, the decompiled functions and
the comparison report.

Guardrails that held throughout:

- `[workspace.lints.rust] unsafe_code = "deny"` and crate-level
  `#![forbid(unsafe_code)]` everywhere except the pre-approved
  `furus-linux`/`wimlib-sys` seams.
- **Zero new crates.** `sha1`, `sha2`, `md-5`, `serde`, `serde_json`,
  `toml`, `clap`, `rustix`, `uuid`, `zbus` and `tempfile` were already
  workspace dependencies; everything new is pure Rust over them.
- **No `.unwrap()`/`.expect()` in production code** (one deliberate,
  documented `expect` in `export::byte_count`, where `usize → u64` is
  provably infallible).
- `PLAN_VERSION` stayed **6**. Every new `Options`/`WindowsCustomization`
  field is appended **last**, carries a serde default and is skipped when
  unset, so a pre-S40 plan re-serialises byte-identically and keeps its
  `confirm` hash. Tests pin this per field.
- **Decision A12** (offline only) held: no HTTP client, no update check,
  no online DBX/`efiauth2` download, no Fido/ISO fetching.
- **Windows-only mechanisms were not implemented**: `SetNDTA`/
  `NoDriveTypeAutorun`, `dism.exe`, `compact.exe`, VDS/COM, and running
  `rufus.com`, the setup wrappers or any EFI binary. Every PE/EFI payload
  is data written to media or inspected read-only.
- All planning and validation lives in headless `GuiState`; the Slint
  layer only mirrors state and uses `Palette.*` roles (the modal scrims
  reuse the one pre-existing `#000000aa` literal).

## Sub-slices and commits

| Slice | Commits | Scope |
|---|---|---|
| 1/9 | `cf89576` | Eight drifted payloads refreshed (GRUB 2.16 `core.img` 43 239 B, locale catalog, DBX `701..704`, dialog and version strings); manifest corrected (`resource_count` 86, DBX labels by architecture); `boot::Resource` 7→25 variants with pinned sizes and SHA-256; `cargo xtask contract --check` dispatch fixed separately in `2c0498d` |
| 2/9 | `da4ea9c` (a), `8193d13` (b) | Windows To Go from an ISO: `windows/install_source.rs` resolves `sources/install.wim|esd|swm` case-insensitively through the UDF-first opener, streams into a private `0o700` scratch dir under canonical lowercase names (wimlib's split discovery depends on the first part's name), refuses gaps and short space, cancels per chunk. New `Options.wim_image_index`, CLI `--win-image-index`, GUI edition combo fed by `report.wim_images`. Case-insensitive `fonts_EX`/`PCAT`/`boot.sdi`/boot-manager resolution |
| 3/9 | `a574683` (a+b), `3db71cc` (c) | WUE parity: `time_zone`/`qol_tweaks`/`apply_sku_si_policy`; timezone validation, host IANA→Windows mapping from a static CLDR table (142 keys / 447 ids, no crate, no download), `<TimeZone>`; BitLocker emitted as the 4.16 XML components (see deviation below); 17-command QoL `FirstLogonCommands` including the 4.16 context-menu CLSID and `PreventDeviceMetadataFromNetwork`; `SkuSiPolicy.p7b` mountvol command; `RunSynchronousCommand` `<Path>` bug fixed; setup wrapper for build ≥26000 on Standard Install |
| 4/9 | `6284ae9` (a), `c163465` (b) | `uefi_sb.rs`: bounds-checked PE32/PE32+ parser, `.sbat` floors (`sbat,1,2025051000`, `shim,4`, `grub,5`, `grub.proxmox,2`, `BOOTMGRSECURITYVERSIONNUMBER,0xB0000`), pure-Rust Authenticode SHA-256, DBX parsing of the four pinned blobs (47/291/16/22 SHA-256 entries), arch→resource mapping; findings surfaced in `ImageReport.secure_boot_warnings`, `furus analyze` and the GUI status text, all sanitised |
| 5/9 | `6ada889` (a), `6485340` (b) | Runtime validation: `md5sum.rs` (render/parse, `# md5sum_totalbytes = 0x…`, hostile-line immunity) and `pipeline/media_validation.rs` (reuse shipped digests, hash what furus wrote, chain the arch-matched `uefi-md5sum` over `boot<arch>.efi` → `boot<arch>_original.efi` with rollback and idempotence); `Options.runtime_validation`, `AdvancedConfig.enable_runtime_validation`, CLI `--runtime-validation`, GUI toggle |
| 6/9 | `77756b1`/`fc1231f` (a/b), `bc6ccaa` (c), `ad8a537` (d) | Extended label writes `autorun.inf` (UTF-16LE BOM) plus a `.ico` assembled from the bundled group icon; Syslinux stage skip (`ldlinux.sys`) so the installer's payload owns the stage, with the `Auto` arm gated on the same probe the bootloader step runs; ISO/UDF hardening (`0xffff_f800` directory cap, Rock Ridge leading `\`/`?`/`:` and embedded `\`/`:`/NUL refusals, 1024-byte NM join cap, in-walk 200 000-entry cap) |
| 7/9 | `3aa0d0e`/`33e6b84`/`195f8e6`/`1159efa` | GUI parity: read-back verification and Linux persistence; "show all devices" re-filtered through `sysfs::filter` plus a typed-serial confirmation modal (exact case-sensitive serial, fail-closed, removable devices can never carry a confirmation); standalone FreeDOS / MS-DOS (folder picker + `boot::msdos::check`) / non-bootable planning without an image, with a triple signal (empty path, imageless bootloader, no `Step::Write`) mirrored byte-identically by helper and CLI preflight |
| 8/9 | `35f0a12` (a), `c959f02` (b) | Filesystem probes EROFS/F2FS/CramFS/APFS/MD RAID (MD RAID refusable) and informational firmware magics (uImage, FDT, Android sparse/AVB, Rockchip, Amlogic, Allwinner, MediaTek); `ImageReport.firmware` and a human `firmware:` line; USB `speed`/`version` read from the sysfs ancestor, formatted as `USB 3.2 (10 Gbps)`, surfaced in `furus list` and GUI with a downgrade warning |
| 9/9 | `644a834` (a), `0dd34db` (b), `0c6d332` (fix), `f13e7b5` (c) | Read-only export: pure-Rust Fixed-VHD `conectix` footer (512 B, BE sizes, one's-complement checksum, QEMU CHS geometry, creator `frus`) accepted by `image::open_image`; cancellable streaming export; `StartSave` D-Bus method taking device, format, advisory length and a `zbus::OwnedFd` opened by the **unprivileged caller**; separate `org.furuslinux.read-device` Polkit action; helper opens the source `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK` after a pre-open kind gate; `furus save`; GUI SAVE button |

Also: `2c0498d` (contract dispatch) and the packaging/size-baseline/docs
commit that carries this file.

## Intentional deviations, proven from the binary or source

- **BitLocker**: Rufus 4.16 emits `<TCGSecurityActivationDisabled>1</…>`
  under `Microsoft-Windows-EnhancedStorage-Adm` and
  `<PreventDeviceEncryption>true</…>` under
  `Microsoft-Windows-SecureStartup-FilterDriver`; it does **not** run
  `reg add …TCGSecurityActivationDisabled`. Furus follows the binary.
- **"USB 2.0" vs "USB 2.1"**: Rufus derives the generation from the
  negotiated *speed* table, so its 480 Mbps rung prints `USB 2.1`; furus
  derives it from the device's own bcdUSB. `2.10 → USB 2.1` is
  display-evidenced, `2.00 → USB 2.0` is inferred from `dev.h`/bcdUSB.
- **CramFS** at offset `0x200` was claimed in the task text but has no
  evidence (the decompile compares only offset 0 and the UAPI header
  defines no preamble), so only offset 0 is probed.
- **Extended label** skips per file; upstream aborts the whole pass when
  `autorun.inf` exists.
- **1-byte ISO identifiers** other than `0x00`/`0x01` remain legal names
  (user decision; ECMA-119 and libcdio agree); only zero-length
  identifiers are refused.
- **MD RAID** is probed at v1.1 (offset 0) and v1.2 (4 KiB); v1.0 lives
  at the end of the device and stays uncovered.
- **`0x534b554c`** is the LUKS magic, not a vendor firmware tag; a LUKS
  volume is neither recognised nor refused.

## Verification evidence (final tree)

Run from `/home/hosi/dev/REA-Rufus/furus` with `~/.cargo/bin` on `PATH`;
workspace tests use `TMPDIR=/var/tmp/furus-test-tmp` because `/tmp` is a
3.9 GB tmpfs and one CLI integration test writes a 2 GiB fixture.

| Gate | Result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo test --workspace` | 30 suites, 0 failures (`furus-core` lib 1577 passed, 6 ignored) |
| `cargo xtask assets --check` | `assets: 86 entries, 86 files verified` |
| `cargo xtask contract --check` | `contract: all identifiers match the single source of truth` |
| `cargo xtask ci` | `ci: all gates passed` (cargo-deny clean apart from the pre-existing duplicate `zbus_macros`; `cargo-audit` not installed) |
| `cargo xtask qa` | `qa: all suites passed` (tier2 BIOS smoke, BIOS bootloaders, UEFI:NTFS OVMF) |
| `cargo xtask size` | `furus` 2 883 168 B / 3 000 000; `furus-helper` 2 390 784 B / 2 500 000; `furus-gui` 13 062 280 B / 14 000 000 — baseline refreshed (`--write-baseline`) for nine slices of feature growth |
| `cargo xtask dist --target x86_64-unknown-linux-gnu` | tarball + `SHA256SUMS`; binaries 2 883 280 / 2 388 648 / 13 065 608 B |

External cross-checks performed during review: `qemu-img convert -f vpc`
accepts a generated Fixed VHD and reproduces the raw export byte for
byte; the CHS geometry matches `qemu-img create -f vpc` footers; the
DBX blobs parse as `EFI_VARIABLE_AUTHENTICATION_2`; a throwaway
session-bus probe proved `zbus::OwnedFd` argument passing
(`FD_ROUND_TRIP_OK 64 bytes through the fd`).

## Documented limitations (not defects)

- No real Windows 11 24H2 ISO, real split `install.wim`, or live device
  was exercised; the setup wrapper and WTG extraction are proven on
  synthetic trees plus the real pinned payloads.
- The privileged `StartSave` path (system bus + Polkit) is unproven in
  this environment; the fd round trip is proven on the session bus and
  the save core is proven by direct-call harnesses.
- The GUI was never clicked through: every GUI decision is headless and
  the Slint file is compile/offscreen-render checked only.
- UDF tag version/checksum bytes are deliberately not validated
  (`udf/tag.rs` documents the scope).
- ISO path tables remain unparsed; `IsoReader::open` still tolerates a
  root-read failure, with the first listing refusing on the same bytes.
- `Obsolete` Syslinux replacement stays unwired: the pipeline has no byte
  source for the obsolete modules; only the stage skip is wired.

## Packaging

The release staging used to ship only `RCDATA_500.bin`, but bootloader
installers resolve every payload at runtime from
`<exe>/../share/furus-linux/assets` via `boot::load`, which verifies the
pinned size and SHA-256. `xtask/src/dist.rs` now stages all 86 assets,
and `packaging/arch/PKGBUILD`, `packaging/rpm/furus.spec` and
`.github/workflows/release.yml` install/assert the whole directory. The
dist test pins that the staged assets are byte-identical to
`assets/resources`.

Built locally:

1. `cargo xtask dist --target x86_64-unknown-linux-gnu`
2. `makepkg -f --noconfirm` in `/tmp/opencode/furus-archbuild` (tarball +
   `PKGBUILD` copied there; never as root)
3. `furus-0.1.1-1-x86_64.pkg.tar.zst` (10 429 471 B) copied into
   `build/`, superseding the stale 8 804 271 B package.

`pacman -Qlp` shows 118 entries, 87 under `furus-linux/assets` (86 files
plus the directory), and the three binaries.

## Remaining / follow-ups

- Nothing in S40 is unaudited; the items below are non-blocking notes
  carried from reviews.
- `furus-gui` calls `overwrite_policy(true, …)`: the save overwrite guard
  is the picker chain's confirmation, not that function's refusal branch.
- Helper save sources are any block device or root-readable regular file
  the read action can open; restricting to enumerated devices would
  tighten the action's stated scope.
- Small cosmetic nits recorded in the per-slice handoffs (untranslated
  literal captions introduced by S40 GUI rows, duplicated modal scrim
  literal, `raw_devices` assigned before the epoch guard).
- Publishing is **not** done: no push, no tag. `publisher` must not be
  invoked without explicit user permission.
