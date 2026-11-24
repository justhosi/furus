# S37 — Windows User Experience — FINAL HANDOFF (slice 6/6 complete)

Repo: `/home/hosi/dev/REA-Rufus/furus/`, branch `main`, code HEAD `9780626`
(`feat(s37): add Windows User Experience modal to GUI (slice 5/6)`). The five
code commits, oldest first, are `2decfd2`, `3587a41`, `6e86322`, `cdca100`,
`9780626`. `cargo`/`rustc` live in `~/.cargo/bin`; prefix every cargo command
with `export PATH="$HOME/.cargo/bin:$PATH"`.

This is the authoritative S37 handoff. It records all six slices — five code
slices plus this final documentation/acceptance slice. S37 carries the Windows
User Experience (WUE) choices from the front end to the helper and the write
pipelines: seven safe-default options, fail-closed validators, a pure
`unattend.xml` generator placed symlink-safely on both Windows write paths,
Windows UEFI CA 2023 `_EX` boot-loader selection, CLI flags and a themed GUI
modal. Working rule throughout: one slice at a time, coder then independent
reviewer.

## Status: ALL slices 1-6/6 complete and verified — local only, nothing pushed or tagged

All five code commits are committed locally on top of the post-S36 tip
`4321bf0` (the final v0.1.2-rc1 release-state docs):

| Commit | Slice | Subject |
|---|---|---|
| `2decfd2` | S37.1 | `feat(s37): add Windows customization schema, validators and pre-flight checks` |
| `3587a41` | S37.2 | `feat(s37): generate unattend.xml for Windows customization` |
| `6e86322` | S37.3 | `feat(s37): wire Windows customization into write pipelines` |
| `cdca100` | S37.4 | `feat(s37): add Windows customization CLI plan flags` |
| `9780626` | S37.5 | `feat(s37): add Windows User Experience modal to GUI` |

Every code commit carries `Reviewed-by: reviewer`. This final slice (6/6)
changes exactly three documentation files — `README.md`, `TECHNICAL.md` and
this handoff — and is left **uncommitted for the reviewer**; the final docs
commit is pending review. No source file, Cargo file, packaging file or
`size-baseline.json` was touched in this final slice. No reset/rebase/amend/
push/tag was performed. The published tag `v0.1.1` already exists from an
earlier release; S37 creates or moves no tags.

**The user has not authorized publishing any of this — S37 is ready for manual
sign-off but nothing may be pushed or tagged until that explicit permission is
given. Publication/tagging is left entirely to the manual maintainer /
`Publisher`; this work never pushes and never tags.**

## Overall S37 slice plan (1/6 .. 6/6)

| Slice | Scope | Status |
|---|---|---|
| 1/6 | S37.1 — `furus_proto::WindowsCustomization` (7 safe-default fields) appended last to `Options` with `skip_serializing_if`, so `PLAN_VERSION` stays 6 and old plans keep their confirm hash; core `validate_username` / `validate_locale_tag` / `host_locale_to_windows_tag` validators; helper `check_steps` pre-flight with `invalid_username` / `invalid_locale` refusals | **Complete, verified** — `2decfd2` |
| 2/6 | S37.2 — pure `render_unattend_xml(&WindowsCustomization, TargetMode, &str)` in `windows::wue` with `xml_escape`, the three Setup passes, `windowsPE` / `specialize` / `oobeSystem`, and `Ok(None)` for boot-file-only configs | **Complete, verified** — `3587a41` |
| 3/6 | S37.3 — `run_step` threads the WUE borrow into `write` and `bootloader`; symlink-safe `/autounattend.xml` (Copy) and `Windows/Panther/unattend.xml` (To Go); CA 2023 `_EX` swap with warn fallback | **Complete, verified** — `6e86322` |
| 4/6 | S37.4 — eight `furus plan --win-*` flags, CLI-acceptance validation via shared helpers, `planner::Options` plumbing and one human plan line; confirm hash untouched | **Complete, verified** — `cdca100` |
| 5/6 | S37.5 — Palette-themed Windows User Experience modal in Slint, `GuiState` form state and Rufus-aligned defaults, START → WUE → OK → confirm flow, inline validation and confirmation summary | **Complete, verified** — `9780626` |
| 6/6 | Final full gate, README S37 row, `TECHNICAL.md` S37 acceptance section, this handoff | **Complete; docs left uncommitted for reviewer** |

## Slice 1/6 — schema, validators and helper pre-flight (commit `2decfd2`, `Reviewed-by: reviewer`)

`crates/furus-proto/src/lib.rs`, new `crates/furus-core/src/windows/wue.rs`,
`crates/furus-core/src/windows/mod.rs`, `crates/furus-helper/src/validate.rs`
and `size-baseline.json`.

- **Schema and the no-bump rule.** `WindowsCustomization` carries five bools
  (`bypass_tpm_secure_boot_ram`, `bypass_microsoft_account`,
  `disable_data_collection`, `disable_bitlocker`, `use_ca_2023_bootloaders`)
  and two `Option<String>` fields (`local_account_username`, `regional_locale`),
  with `Default` and `is_empty()`. `Options.windows_customization` is the
  **last** field with `#[serde(default, skip_serializing_if = "Option::is_none")]`.
  This is the one documented exception to the "any field change bumps
  `PLAN_VERSION`" rule: an old plan deserializes the absent key to `None` and
  re-serializes to byte-identical JSON, so its SHA-256 confirm hash is
  unchanged and `PLAN_VERSION` stays **6**. Without `skip_serializing_if`
  every old plan would gain `"windows_customization":null` and break all
  confirm hashes. A `Some(...)` value *does* change the hash, which is the
  intended tamper-evidence.
- **Validators** (`CoreError::InvalidInput`) — `validate_username` enforces
  the 20-character SAM limit, rejects controls and the 15 forbidden characters
  `\ / " [ ] : | < > + = ; , ? * @`, refuses leading/trailing dots **or spaces**
  on the raw input, and refuses the eight reserved names (case-insensitive).
  `validate_locale_tag` is a shallow BCP-47-like shape check (2..=35 ASCII
  letters/digits/hyphens, no edge hyphen) — a registry lookup would need a new
  dependency and still would not match every Windows locale.
  `host_locale_to_windows_tag` reads `LC_ALL` → `LC_MESSAGES` → `LANG` and maps
  `en_US.UTF-8` → `en-US`, `fa_IR.UTF-8` → `fa-IR`, `de_DE` → `de-DE`; `C` /
  `POSIX` / unparseable values return `None`. Parsing lives in a private
  `parse_host_locale(&str)` so tests never mutate process env.
- **Helper pre-flight.** `validate::check_steps` inspects the field only when
  non-empty; a bad username refuses with `invalid_username`, a bad locale with
  `invalid_locale`, both before step interpretation and any device touch.
  `None`, an all-default struct and a bootloader-only tweak all pass.

### Verification — Slice 1/6

`cargo check --workspace --all-targets`, fmt, clippy, `cargo test --workspace`,
`cargo xtask ci` (after the sanctioned baseline rewrite) and `cargo xtask qa`
all pass. `size-baseline.json` was rewritten to furus 1,817,976 B,
furus-helper 2,157,840 B, furus-gui 12,809,608 B.

## Slice 2/6 — `unattend.xml` generation (commit `3587a41`, `Reviewed-by: reviewer`)

Extended `crates/furus-core/src/windows/wue.rs` with the pure generator; no
pipeline, CLI, GUI or helper behavior changed.

- `render_unattend_xml(&WindowsCustomization, TargetMode, &str) -> crate::Result<Option<String>>`
  revalidates username and locale with `?` before rendering (defence in depth
  for hand-built plans), then escapes with `xml_escape` (`&` first, then
  `< > " '`). It returns `Ok(None)` when no pass has content; a config whose
  only tweak is `use_ca_2023_bootloaders` is boot-file-only and emits **no**
  answer file.
- Root declares both `xmlns="urn:schemas-microsoft-com:unattend"` and
  `xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"`; each
  `<component>` carries `processorArchitecture` (`amd64` unless the arch is
  `arm64`). Passes are real `<settings pass="...">` elements:
  - **`windowsPE`** (Standard Install only, LabConfig checks): three
    `wcm:action="add"` commands at orders 1–3 —
    `reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f`,
    `reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f`,
    `reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f`.
  - **`specialize`** (both modes): `reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f`
    and `reg add HKLM\SYSTEM\CurrentControlSet\BitLocker /v PreventDeviceEncryption /t REG_DWORD /d 1 /f`,
    as sequential commands from order 1.
  - **`oobeSystem`** (both modes): International-Core locale tags (`InputLocale`,
    `SystemLocale`, `UILanguage`, `UserLocale`) and a Shell-Setup `<OOBE>` with
    `HideOnlineAccountScreens` (account bypass) / `ProtectYourPC=3` (telemetry
    opt-out), plus a passwordless `LocalAccount` with
    `<Group>Administrators</Group>`, empty `<Value>` and
    `<PlainText>true</PlainText>`. No password is stored or prompted.

### Verification — Slice 2/6

Fmt, clippy, workspace tests, `ci` and `qa` pass; 19 `windows::wue` unit tests
(including the original 7 validators) green. `size-baseline.json` untouched.

## Slice 3/6 — pipeline wiring (commit `6e86322`, `Reviewed-by: reviewer`)

`pipeline::run_step` passes `plan.options.windows_customization.as_ref()` as the
last argument to both `write::run` and `bootloader::run`, mirroring `msdos_dir`.
With `None`, every path behaves exactly as before S37.

- **Standard Copy** — after a good walk and *before* `mounted.release()`,
  `apply_windows_customization` renders with `TargetMode::StandardInstall` and
  writes `<mount root>/autounattend.xml` (reported as
  `windows: wrote /autounattend.xml`). `write::refuse_wue_symlink` refuses a
  symlink at `autounattend.xml` and at the `efi`, `efi/boot` and
  `efi/boot/bootx64.efi` destinations before writing. A WUE error tears down
  through the same `release_after_failure` helper as a failed walk.
- **Windows To Go** — `run_windows` puts the borrow on `to_go::Request`;
  `to_go::install` renders with `TargetMode::WindowsToGo`, creates
  `<data>/Windows/Panther` and writes `unattend.xml` there, guarded by
  `to_go::write_unattend_xml` which refuses symlinks at both the Panther
  directory and the file. `Installed.unattend_written` carries the result back
  for the `windows: wrote Windows/Panther/unattend.xml` log line after both
  mounts are released; the same field replaces the old hardcoded
  `use_2023_bootloaders: false`.
- **CA 2023 fallback / warn** — on Standard Copy, three `_EX` candidates are
  tried in order (`efi/microsoft/boot/bootmgfw_ex.efi`,
  `EFI/MICROSOFT/BOOT/BOOTMGFW_EX.EFI`,
  `Windows/Boot/EFI_EX/bootmgfw_EX.efi`); the first regular file is copied over
  `efi/boot/bootx64.efi` with an info line. Symlinked candidates are skipped.
  If none exists, exactly one warn line says the ISO has no CA 2023 `_EX`
  loader and the standard loader is kept. This flag never emits XML by itself.
- The architecture argument is the literal `"amd64"` in both paths: `Plan`
  carries no architecture and the generator maps anything other than `arm64`
  to `amd64`.

### Verification — Slice 3/6

Fmt, clippy, workspace tests, `ci` and `qa` pass. New tests cover Copy with
WUE on/off, the swap and warn path, and To Go writing (or not writing) the
Panther answer file. `size-baseline.json` rewritten to furus 1,834,040 B,
furus-helper 2,171,648 B, furus-gui 12,809,608 B.

## Slice 4/6 — CLI flags (commit `cdca100`, `Reviewed-by: reviewer`)

Eight `Command::Plan` flags land immediately after `--confirm-serial`:
`--win-bypass-tpm`, `--win-bypass-nro`, `--win-local-user <USERNAME>`,
`--win-match-locale`, `--win-locale <BCP47>`, `--win-disable-privacy`,
`--win-disable-bitlocker`, `--win-ca-2023` (mapped to the seven struct fields;
the two locale flags share `regional_locale`). The `--win-*` prefix keeps the
global `--locale` (CLI display language, still inert) distinct.

- **Validation precedence** — all validation is in the `Command::Plan` arm,
  beside the `cluster`/`confirm_serial` gates and before device grading, via
  the shared `validate_username` / `validate_locale_tag` /
  `host_locale_to_windows_tag` helpers (no duplicate rules). Both text values
  are trimmed once, then validated and stored; a bad value returns
  `Fail { exit: Usage, kind: "usage", message: <validator text> }` (exit 1).
  An explicit `--win-locale` short-circuits `--win-match-locale` so the host
  helper is not consulted; `--win-match-locale` alone with no parseable host
  locale is a usage error pointing at `--win-locale`. No flags → `None`.
- `planner::Options` gains the field and `build()` clones it into the built
  plan; `plan.confirm` computation is untouched, so plans without WUE keep
  their hash. `print_human_plan` prints one `Windows customization:` line for
  a non-empty config. `plan --help` and three new `--dry-run` CLI tests cover
  the flags and invalid values.

### Verification — Slice 4/6

Fmt, clippy, workspace tests, `ci`, `qa` and `git diff --check` pass.
`size-baseline.json` rewritten to furus 1,842,952 B (+8,912),
furus-gui 12,809,992 B (+384), furus-helper unchanged at 2,171,648 B.

## Slice 5/6 — GUI modal (commit `9780626`, `Reviewed-by: reviewer`)

`GuiState`, `main.rs`, `ui/main.slint`, `main_tests.rs` and `render_smoke.rs`.

- **Flow** — image analysis installs Rufus-aligned defaults for Windows
  images (TPM/Secure Boot/RAM, NRO, data-collection and BitLocker bypasses on;
  CA 2023 off; no local account; locale from the host helper). START for a
  Windows image copies the seven values into Slint properties and sets
  `wue-visible` without planning; Cancel hides without planning; OK snapshots
  the form, validates, stores the `WindowsCustomization`, hides and calls the
  unchanged `session.start()` + render that opens
  `CONFIRM DESTRUCTIVE WRITE`. A validation failure sets `wue-error` and
  leaves the modal open. `render()` never writes `wue-visible`, so background
  renders cannot close the modal.
- **Theme** — a persistent full-size scrim with a `TouchArea` that traps
  clicks and a content-sized centered card using `Palette.background`,
  `Palette.foreground` and `Palette.border`; no hardcoded card/text colors.
  This follows S33.8's finding that a dynamic `if` overlay stretches the card
  to a blank white sheet under the software renderer.
- **Validation / defaults / confirmation** — `WueForm::into_customization`
  uses the same shared core validators; `$USER` is only a prefill (sanitized
  with the same validator, fallback `"User"`). The host tag is captured
  separately into `host_locale_tag` and restored on re-check of the locale box
  without re-reading the environment. `windows_options_summary()` adds one
  `Windows options: …` line to the destructive confirmation. Non-Windows and
  all-default configs serialize to `None` and keep the pre-S37 confirm hash.
  A new `wue_modal_renders_with_contrast` smoke test checks redraw, ≥3 distinct
  colors, ≥40 RGB gap and a bounded card.

### Verification — Slice 5/6

Fmt, clippy, `cargo test -p furus-gui` (115 lib + 20 bin + 1 helper-wire +
6 render-smoke), workspace tests, `ci` (after the sanctioned baseline refresh)
and `qa` pass. `size-baseline.json` refreshed to furus 1,842,952 B unchanged,
furus-helper 2,171,648 B unchanged, furus-gui 12,849,032 B (+39,040).

## Final acceptance gate — exact results (all run from repo root)

All commands ran with `export PATH="$HOME/.cargo/bin:$PATH"`. Logs are in
`/tmp/opencode/s37/` (`fmt.log`, `clippy.log`, `test.log`, `ci.log`, `qa.log`,
`dist.log`, `diff_check.log`). Every gate exited 0.

- `cargo fmt --all -- --check` → **exit 0**, clean (no output).
- `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**, no
  warnings. Final line, verbatim:

  ```text
      Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.26s
  ```
- `cargo test --workspace` → **exit 0**: **2004 passed / 0 failed / 29 ignored
  = 2033** across 30 result lines, e.g.
  `test result: ok. 1360 passed; 0 failed; 6 ignored; 0 measured; 0 filtered out; finished in 31.28s`
  (furus-core lib) and
  `test result: ok. 115 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.76s`
  (furus-gui lib). All WUE tests green — CLI flags, generator, pipeline and
  helper pre-flight, and the GUI modal smoke test.
- `cargo xtask ci` → **exit 0**, ending:
  `advisories ok, bans ok, licenses ok, sources ok`,
  `SKIP (not installed): cargo-audit`, `ci: all gates passed`.
- `cargo xtask qa` → **exit 0**, ending `qa: all suites passed`. All tier1
  suites plus `tier2/bios-smoke`, `tier2/bios-bootloaders` and
  `tier2/uefi-ntfs-ovmf` pass. Pre-existing skips: `tier1/pipeline-loop`
  (loop-device / throughput needs `--privileged`) and one caller-supplied-`grldr`
  QEMU ignore (`grub4dos_boots_to_its_prompt_in_qemu`).
- `cargo xtask dist` (default out-dir only — **not** `./build`) → **exit 0**.
  Verbatim summary:
  `dist: furus: 1842952 bytes (budget 3000000) [OK]`,
  `dist: furus-helper: 2171648 bytes (budget 2500000) [OK]`,
  `dist: furus-gui: 12849032 bytes (budget 14000000) [OK]`,
  `dist: wrote /home/hosi/dev/REA-Rufus/furus/target/dist/x86_64-unknown-linux-gnu/furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz`,
  `skip .deb: dpkg-deb not available`. Only artifact:
  `target/dist/x86_64-unknown-linux-gnu/furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz`
  (**8,283,864 B**), with `SHA256SUMS` entry
  `23652e4b90c4e8042713b0194ec8fe2141d7e2cdc3347c8ff379c4dc9c17aa2a`;
  `sha256sum -c SHA256SUMS` → `OK`.
- `git diff --check` → **exit 0**, clean.

### Size baseline — current committed values

`size-baseline.json` was last written in slice 5 and was **not** touched in
this final slice: furus **1,842,952 / 3,000,000**, furus-helper
**2,171,648 / 2,500,000**, furus-gui **12,849,032 / 14,000,000** (all within
budget; `xtask dist` and `xtask ci` size checks pass). Do **not** run
`cargo xtask size --write-baseline` in this docs-only slice.

### Pre-existing environment skips / warnings (not S37 regressions)

- `cargo-audit` not installed → `ci` prints `SKIP (not installed)`.
- Duplicate `zbus` / `zbus_macros` (and other) `Cargo.lock` warnings from
  cargo-deny, all rooted in Slint's pinned dependency tree.
- `.deb` packaging skipped because `dpkg-deb` is absent.
- No Qt/kwin `xcb-cursor` warning appeared in this run's gates (offscreen
  render-smoke tests use the software renderer).

## Guardrails held across S37

- `unsafe_code = "deny"` at the workspace level and crate-level
  `#![forbid(unsafe_code)]` / `#![deny(unsafe_code)]` (Slint macro expansion
  only) preserved; **zero** new unsafe blocks.
- **Zero new crates** and zero new dependencies; all work reuses existing
  core/proto/helper modules and system tools.
- **Zero new production `.unwrap()` / `.expect()`** — validation and I/O
  failures propagate as `CoreError` / `Fail`.
- **Plan confirm backward compatibility** — the new field is last and skipped
  when `None`; `PLAN_VERSION` stays 6 and stock/non-Windows plan hashes are
  byte-for-byte unchanged.
- **No password storage** — the generated LocalAccount has an empty `<Value>`
  and `<PlainText>true</PlainText>`; no password is prompted or persisted.
- **Palette theme parity** — the new modal uses only `Palette` colors and has
  an RGB-contrast render-smoke test, matching the S33/S36 modal pattern.
- The untracked, user-owned `./build/` directory was never staged, deleted,
  read into docs or otherwise touched; `dist` used only its default
  `target/dist/<triple>` out-dir.

## Gotchas and residual risks

- **Architecture is hardcoded `"amd64"`** in both pipelines: `Plan` carries no
  image architecture, and the generator maps anything but `arm64` to `amd64`.
  If WIM architecture detection is added later, pass `"arm64"` at these two
  call sites.
- **CA 2023 needs firmware support.** `use_ca_2023_bootloaders` / `--win-ca-2023`
  only selects a 2023-signed `_EX` loader from the media; the target firmware
  must already carry the "Windows UEFI CA 2023" Secure Boot DB update or the
  loader will not boot. The flag warns (does not fail) when no `_EX` file is
  present.
- **Real-hardware Windows Setup with the answer file is not verifiable here.**
  There is no display, removable USB device, Polkit session or Windows image in
  this environment; XML correctness, boot and the unattended setup flow need a
  manual live-desktop sign-off.
- **Size baseline current values** are those in the "Size baseline" section
  above; they must not drift from these docs-only changes.

## Manual live-desktop sign-off checklist — maintainer BEFORE Publisher sign-off

Unchecked on purpose; these need a real display, a real removable USB and a
Polkit session. Check each box after testing on the target desktop:

- [ ] For a Windows image, START opens the WUE modal and its defaults match
      Rufus (TPM/NRO/privacy/BitLocker on, CA 2023 off, no local account,
      host locale shown when available).
- [ ] OK with all boxes unchecked builds a stock plan whose confirm hash
      matches a pre-S37 plan; Cancel leaves nothing planned.
- [ ] Invalid username or locale shows the inline `wue-error` and does not
      build a plan; unchecking then re-checking the locale box restores the
      captured host tag.
- [ ] The confirmation screen shows the exact `Windows options: …` summary of
      the choices just made.
- [ ] A written Standard Copy USB boots and Windows Setup consumes
      `/autounattend.xml` (LabConfig bypasses, no Microsoft-account prompt,
      passwordless local account when requested).
- [ ] A Windows To Go drive boots and Setup consumes
      `Windows/Panther/unattend.xml`.
- [ ] With CA 2023 selected, the `_EX` loader is used on firmware carrying the
      2023 Secure Boot DB update, and a media set without `_EX` warns and boots
      with the standard loader.
- [ ] The modal is legible in both dark and light themes.

## Publication stance

No push and no tag. S37 is complete and locally reviewed, but leaves all
publication and tagging to manual maintainer / `Publisher` sign-off. The user
has **not** authorized publishing; do not create, move or force-update
`v0.1.1`, and do not push any local commits, until that explicit permission is
given. The final documentation commit is still pending reviewer. The manual
checklist above is the last gate before Publisher may act. The untracked
`./build/` directory is user-owned and must not be staged, deleted or treated
as a repo release artifact.
