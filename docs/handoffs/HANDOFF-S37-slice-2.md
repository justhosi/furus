# S37 — Windows User Experience — HANDOFF, slice 2/6 complete

Repo: `/home/hosi/dev/REA-Rufus/furus/`, branch `main`, start HEAD
`2decfd2`. Prefix every cargo command with
`export PATH="$HOME/.cargo/bin:$PATH"`. No commit was made; the reviewer
owns commits. No push, no tag, no publish.

## Current state

Slice 2/6 is **complete and verified**. It adds the pure unattend.xml
generator to the existing `wue.rs` module. No pipeline, CLI, GUI or helper
behavior changed. The untracked, user-owned `build/` directory at the repo
root was never staged, deleted or touched.

Guardrails held: workspace `unsafe_code = "deny"`, crate-level
`#![forbid(unsafe_code)]`, zero new crates, zero new `.unwrap()`/`.expect()`
in production code, and `size-baseline.json` was **not** touched: only
slice 1 rewrote it, and `cargo xtask ci` passed its size check against that
existing baseline.

## Completed work (file by file)

| File | Change |
|---|---|
| `crates/furus-core/src/windows/wue.rs` | Extended slice 1's module: private `xml_escape`, `push_line`, `component_open`, `push_synchronous_commands`; public `TargetMode` (`StandardInstall`, `WindowsToGo`, derives `Debug, Clone, Copy, PartialEq, Eq`); public `render_unattend_xml(&WindowsCustomization, TargetMode, &str) -> crate::Result<Option<String>>`. Module doc updated from "generator lands in the next slice" to slice 2. Added 12 unit tests (19 total in the module, including slice 1's 7). |
| `TECHNICAL.md` | New `S37 — Windows User Experience (slice 2/6: unattend.xml generation)` section: emission trigger/no-file rule, `wcm` namespace requirement, pass-by-pass structure, escaping and defence-in-depth rationale, architecture mapping. |
| `docs/handoffs/HANDOFF-S37-slice-2.md` | This file. |

### `render_unattend_xml` behavior

* Revalidates `local_account_username` and `regional_locale` with `?`
  before rendering, so a hand-built plan cannot bypass the helper's gate.
* Returns `Ok(None)` when no pass has content. `use_ca_2023_bootloaders`
  alone is boot-file-only and always yields `Ok(None)`.
* `windowsPE`: standard install + `bypass_tpm_secure_boot_ram` only, three
  LabConfig `reg add` commands with orders 1..3.
* `specialize`: either mode, `BypassNRO` and/or `PreventDeviceEncryption`,
  orders starting at 1.
* `oobeSystem`: either mode, International-Core locale tags, Shell-Setup
  OOBE block (conditional elements per flag), passwordless administrator
  LocalAccount. Shell-Setup is omitted when a locale alone triggered the
  pass.
* Root declares both the default `urn:schemas-microsoft-com:unattend`
  namespace and `xmlns:wcm`; `processorArchitecture` (normalised to
  `amd64` or `arm64`) sits on each `<component>`.

## Gotchas

* Passes are emitted as real `<settings pass="windowsPE">` /
  `pass="specialize"` / `pass="oobeSystem">` elements; the pass name is an
  **attribute value**, not an element name. Tests check
  `contains("pass=\"...\"")` accordingly. This is the form Windows Setup
  actually parses.
* `xml_escape` must replace `&` before the other four characters; the
  test pins exact entity output for `& < > " '` plus a safe string.
* The helper's pre-flight gate (slice 1) stays authoritative for user
  messages; revalidation in the generator is deliberately silent and
  exists only to fail closed on hand-built plans.
* `use_ca_2023_bootloaders` does **not** trigger XML. Slice 3 must wire it
  into boot-file selection separately.
* The password is never stored or prompted: the generated LocalAccount has
  `<Value></Value>` and `<PlainText>true</PlainText>`.
* `cargo xtask ci` skips `cargo-audit` (not installed — pre-existing
  environment limitation).

## Exact next steps — Slice 3/6

Wire the generator into the write pipelines:

1. In the Windows To Go and Standard Copy pipelines, call
   `furus_core::windows::wue::render_unattend_xml` with the plan's
   `options.windows_customization` (or `None` → skip), `TargetMode`
   appropriate to the copy mode, and the image architecture from the
   inspected WIM. Handle `Ok(None)` by placing no file; handle `Err` as a
   pipeline step failure.
2. Place the returned XML at the Windows Setup answer-file location used
   by Rufus (`$OEM$/$$/Panther/unattend.xml` on the target media — confirm
   against the current boot/apply code before writing) using the existing
   host-side file-copy abstractions. No new crate.
3. Separately wire `use_ca_2023_bootloaders` into the `_EX` boot-file
   selection in `boot_files.rs` for both pipelines; this flag never goes
   through `render_unattend_xml`.
4. Extend the pipeline/end-to-end tests for both modes (including the
   "no customization" path writing no answer file) and re-run the full
   gate. Keep the same no-unsafe, no-new-crate, no-`.unwrap()` rules.

## Acceptance criteria

### Closed in slice 2

- `cargo fmt --all -- --check` — pass.
- `cargo clippy --workspace --all-targets -- -D warnings` — pass.
- `cargo test --workspace` — pass (0 failures).
- `cargo xtask ci` — pass.
- `cargo xtask qa` — pass.
- 19 `windows::wue` unit tests pass, including the original 7 validators.

### Still open / to re-run at the final slice

- Slice 3 pipeline wiring and its tests.
- Full gate re-run at the final S37 slice after all wiring changes.
- `cargo xtask dist` at the final slice (packaging of the new release).
- Real-hardware Windows To Go write, boot and setup verification remains a
  manual sign-off item (no display, removable device or Windows image in
  this environment).
- Reviewer sign-off and commit of this uncommitted slice; publication is
  not authorized.
