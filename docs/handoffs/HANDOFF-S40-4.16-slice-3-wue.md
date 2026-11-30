# Handoff — S40 (Rufus 4.16 parity) slice 3/9: Windows User Experience

**Status:** committed on top of `8193d13` (`git show --stat 8193d13..HEAD`).
Nothing pushed or tagged. The commit cannot name its own hash, so this line
names its parent instead.

**Scope:** parts a and b — the WUE data model, renderer, helper gate, CLI and
GUI. The setup wrapper (`RCDATA_503`/`504`) is **not** in this commit; part c
covers it (see "Remaining work").

## What changed

### `furus-proto`
- `WindowsCustomization` gained, appended **last**:
  `time_zone: Option<String>` (`skip_serializing_if = "Option::is_none"`),
  `qol_tweaks: bool` and `apply_sku_si_policy: bool`
  (`skip_serializing_if = "is_false"`).
- `is_empty()` covers the new fields; `PLAN_VERSION` stays 6.
- New tests: an old seven-field object re-serializes byte-identically
  (`appended_s40_fields_absent_from_old_plans_keep_their_confirm_hash`), the
  confirm hash covers the new fields, and a full object round-trips.

### `furus-core/src/windows/wue.rs`
- `validate_windows_timezone`: empty / >128 characters / control chars / `< > & " '`
  refused.
- Host zone detection: `TZ` → `/etc/localtime` `zoneinfo/` suffix →
  `/etc/timezone`, with a pure `resolve_host_iana_zone(tz, localtime_target,
  etc_timezone)` because edition-2024 `set_var` is `unsafe` and the workspace
  denies unsafe code. Relative localtime targets are rejected; a target naming
  the `posix`/`right` subtree directory itself yields `None`.
- Static CLDR-derived `WINDOWS_ZONES` table: 142 Windows keys, 447 distinct
  IANA ids.
- `<TimeZone>` emitted once, only when set; markup-carrying values refused
  before rendering.
- QoL: 17 `FirstLogonCommands`, including `{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}`
  and `PreventDeviceMetadataFromNetwork=1`. Shell-Setup is opened whenever the
  block or the zone needs it (Rufus's literal mask gate would emit the block
  outside a component).
- SkuSiPolicy command escaped (`&&` → `&amp;&amp;`).
- Local account: `net user "<user>" /logonpasswordchg:yes` then
  `net accounts /maxpwage:unlimited`; `%` and `&` now refused in names.
- **Deviation, verified against the binary:** Rufus 4.16 does not emit
  `reg add ... TCGSecurityActivationDisabled`. It emits
  `<TCGSecurityActivationDisabled>1</TCGSecurityActivationDisabled>` under
  `Microsoft-Windows-EnhancedStorage-Adm` and
  `<PreventDeviceEncryption>true</PreventDeviceEncryption>` under
  `Microsoft-Windows-SecureStartup-FilterDriver`, both `oobeSystem`
  (`0x140063ac0.c` ~1000). The renderer follows the binary; the existing
  `specialize` registry command stays.
- Pre-existing fix: `RunSynchronousCommand` now emits `<Path>` (was
  `<CommandLine>`).

### `furus-helper/src/validate.rs`
- Invalid `wue.time_zone` refuses as `invalid_step` in the pre-flight gate; two
  tests.

### CLI
- `--win-timezone <WIN_TZ>`, `--win-match-timezone`, `--win-qol-tweaks`,
  `--win-sku-si-policy` on `plan` only (same policy as the other `--win-*`
  flags).
- Explicit timezone beats match; an unmappable host under match is a usage
  error naming `--win-match-timezone`; invalid explicit values are refused
  without echoing control characters.
- Human summary gained `time-zone=`, `qol-tweaks`, `sku-si-policy`.

### GUI
- `GuiState.host_time_zone` captured beside `host_locale_tag`, cleared on
  analysis restart.
- `WueForm`: `match_time_zone`, `time_zone`, `qol_tweaks`, `sku_si_policy`;
  `into_customization(host_locale_tag, host_time_zone)` follows the locale
  precedent (match → captured, off → trimmed typed value, empty → `None`,
  invalid → inline error, never panics).
- Slint modal: match checkbox, time zone field disabled while matching, QoL and
  SkuSiPolicy checkboxes. No new colours; `Palette.*` only.
- Defaults: both toggles off, zone `None` — the Rufus 4.16 fresh-install mask
  `_DAT_1401a39b8` is `0x15` (bits `0x1000` and `0x400` unset).

## Gates (all green on this tree)

```
cargo fmt --all -- --check                     → clean
cargo clippy --workspace --all-targets -D warnings
                                               → Finished dev profile, no warnings
cargo test -p furus-core wue                   → 45 passed; 0 failed
cargo test -p furus-cli                        → 11 + 71 passed; 0 failed
cargo test -p furus-gui                        → 127 + 26 + 1 + 7 passed; 0 failed
cargo test -p furus-helper validate            → 82 passed; 0 failed
cargo xtask contract --check                   → all identifiers match
```

## Remaining work — part c: setup wrapper (`RCDATA_503`/`504`)

Rule verified from upstream Rufus (`src/wue.c` ~1136–1225), which is stronger
evidence than the decompilation and matches `0x1400684b0`:

- Gate: `UNATTEND_WINPE_SETUP_MASK` (bypass TPM/Secure Boot/RAM **and** silent
  install), Standard Install only (not Windows To Go), **and**
  `win_version.build >= 26000` (Windows 11 24H2+).
- Read `<root>\setup.exe`; get its PE machine. Only `0x8664` and `0xaa64` get a
  wrapper; anything else logs `WARNING: Unsupported arch ... wrapper will not
  be added`.
- Rename `<root>\setup.exe` → `<root>\setup.dll`, then write
  `RCDATA_503.bin` (x64) or `RCDATA_504.bin` (ARM64) as `<root>\setup.exe`,
  loaded through `furus_core::boot` (pinned size + SHA-256, never
  `include_bytes!`).
- With runtime validation on (slice 5), append
  `00000000000000000000000000000000  ./setup.dll` to `md5sum.txt`, add both
  files to the modified set, and add the wrapper length to
  `md5sum_totalbytes`.

Open design point for part c: the write-time `ImageRef` carries no Windows
build, so the gate needs the build from the image tree (reuse the existing WIM
XML parsing) rather than a new plan field.

## Windows-only non-goals (not implemented by design)

`SetNDTA` / `NoDriveTypeAutorun` registry edits, `dism.exe`, `compact.exe`,
VDS/COM: these run on the Windows host and have no media-side equivalent.
Payloads (`rufus.com`, setup wrappers, EFI binaries) are treated strictly as
bytes written to media or inspected read-only.

## Notes

- Code comments and test names say "S40" (slice 3/9), matching the plan and
  these handoffs.
- `build/` remains untracked and ignored.

## Part c — setup wrapper: what landed

The "Remaining work — part c" section above is delivered by this slice;
`PLAN_VERSION` is still 6 and `assets/` is unchanged (the pinned payloads
already shipped in slice 1).

- New `crates/furus-core/src/windows/setup_wrapper.rs` (registered in
  `windows/mod.rs`), called from `apply_windows_customization` in
  `pipeline/write.rs` only when `WindowsCustomization::bypass_tpm_secure_boot_ram`.
  Standard Install only is structural: a To Go plan carries no `Step::Write`
  (its bootloader applies the WIM), and this function only runs from
  `run_copy`.
- Gates, each returning `Ok(())` after one line without writing: unknown
  build or build `< 26000` (info, names build and floor); root `setup.exe`
  absent / not a regular file (info); `WindowsArch::X86` (warn with upstream's
  "unsupported image arch" wording). `setup.dll` already present is the
  idempotence gate (info, "already applied") — checked before the rename so a
  second run cannot layer the wrapper over the original.
- Write order: `setup.exe` → `setup.dll` first, then the pinned
  `Resource::SetupWrapperX64`/`SetupWrapperArm64` bytes to
  `.furus-setup-wrapper-<pid>` and a `rename` over `setup.exe`; `apply_with`
  refuses a payload whose `resource()` is not the arch's own. Tests assert
  the written bytes' SHA-256 against `Resource::sha256()` for both arches.
- `sources/appraiserres.dll` → `sources/appraiserres.bak` (replacing an
  existing `.bak`) plus a 0-byte placeholder; an already-empty DLL is the
  applied state and is left alone. Runs last, so a skipped-out media is never
  touched. An absent DLL is reported and skipped (narrower than upstream's
  unconditional placeholder; documented in the module header).
- Symlinked paths: `find_case_insensitive`/`refuse_symlink_chain` refuse with
  `InvalidInput` and never follow — covered by `symlinked_setup_exe…` and
  `symlinked_appraiserres_dll…`.
- Build source: `report::windows_build_at_path(root)` — a new `WimFile::Path`
  variant over the existing `read_wim`/`first_version` parse, resolving
  `INSTALL_WIM_PATHS` → `_ESD_` → `_SWM_` case-insensitively and skipping a
  symlinked candidate; `None` (not an error) when no payload or no
  `<WINDOWS><VERSION>` resolves. Chosen over a plan field because the
  write-time `ImageRef` has no build and adding one would bump `PLAN_VERSION`.
- Tests: 9 in `setup_wrapper.rs` (26100 x64 happy path with digests and
  messages, 19041 skip, unknown build, missing root `setup.exe`, idempotent
  `setup.dll`, ARM64, x86 warn, two symlink refusals), 4 in `report.rs`
  (wim/esd/swm read, wim-over-esd-over-swm preference, no payload/no version,
  symlinked payload skipped).
- `md5sum.txt` / `md5sum_totalbytes` integration from the note above is **not**
  in this slice: it belongs to the runtime-validation slice (5), which owns
  the modified-set bookkeeping.

### Gate tails

Run on this tree (all exit 0):

```
cargo fmt --all -- --check
  → clean
cargo clippy --workspace --all-targets -- -D warnings
  → Finished `dev` profile, no warnings
cargo test --workspace
  → furus-core 1478 passed / 0 failed / 6 ignored; furus-cli 11 + 71;
    furus-gui 127 + 27 + 1 + 7; every other suite ok (this run)
cargo xtask assets --check
  → assets: 86 entries, 86 files verified
cargo xtask contract --check
  → contract: all identifiers match the single source of truth
```

### Accepted gap

No real Windows 11 24H2 ISO (or a real mounted NTFS install tree) was
exercised: the gates, the rename-then-write order, the byte-level wrapper
digest and the `appraiserres` swap are proven against synthetic trees built
from the `wim_file` fixture and real pinned payload bytes. First end-to-end
confirmation needs a physical 24H2 stick; the write path is unchanged from
parts a and b otherwise.
