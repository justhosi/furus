# S37 — Windows User Experience — HANDOFF, slice 1/6 complete

Repo: `/home/hosi/dev/REA-Rufus/furus/`, branch `main`, start HEAD
`4321bf0f2fe15165a42439b96fa22ba29556e05e`. All cargo commands must be
prefixed with `export PATH="$HOME/.cargo/bin:$PATH"`. No commit was made;
the reviewer owns commits. No push, no tag, no publish.

## Current state

Slice 1/6 is **complete and verified**. The code adds the plan schema for
Windows User Experience (WUE) choices, the core-side validators, and the
helper's pre-flight gate. It touches no pipeline, CLI or GUI behavior.
`size-baseline.json` was rewritten as this slice's spec requires; the full
gate was re-run afterwards (see "Acceptance" below).

Work is uncommitted in the working tree. Guardrails held throughout:
workspace `unsafe_code = "deny"`, crate-level `#![forbid(unsafe_code)]`,
zero new crates in any `Cargo.toml`, zero new `.unwrap()`/`.expect()` in
production code.

## Completed work (file by file)

| File | Change |
|---|---|
| `crates/furus-proto/src/lib.rs` | New `WindowsCustomization` (7 fields, `Default`, `is_empty()`), appended `Options.windows_customization` with `#[serde(default, skip_serializing_if = "Option::is_none")]`, crate-doc exception to the version-bump rule, sample literal updated, 4 new unit tests (absent key absent on the wire, all seven fields round-trip, `is_empty`, old-plan confirm bytes unchanged). |
| `crates/furus-core/src/windows/wue.rs` | **New file.** `validate_username`, `validate_locale_tag`, `host_locale_to_windows_tag` with private `parse_host_locale(&str)`, 7 unit tests. `xml_escape`, `TargetMode` and `render_unattend_xml` are intentionally **not** here — they are slice 2. |
| `crates/furus-core/src/windows/mod.rs` | `pub mod wue;` with a short doc comment. |
| `crates/furus-helper/src/validate.rs` | Pre-flight WUE check at the top of `check_steps` with refusal codes `invalid_username` / `invalid_locale`, fixture literal updated, 5 new helper tests (valid, bad name, bad tag, inert/None, bootloader-only tweak). |
| `size-baseline.json` | Rewritten with measured release sizes: furus 1,817,976 B; furus-helper 2,157,840 B; furus-gui 12,809,608 B. |
| `TECHNICAL.md` | New `S37 — Windows User Experience (slice 1/6...)` section: schema placement, no-bump rationale, validator choices, helper codes, size-baseline note. |
| Tool/literal-only edits | `windows_customization: None` added to every `furus_proto::Options` literal in proto events, CLI tests, core planner + pipeline tests + end-to-end tests, helper exec/pipeline/session/dbus_tests, and GUI ipc sites. |

`PLAN_VERSION` remains **6** on purpose. The field is appended last and
skipped on serialization when `None`, so old plans deserialize to `None`
and re-serialize byte-for-byte; their confirm hash is unchanged.

## Gotchas

* The untracked, user-owned `build/` directory at the repo root was
  **never** staged, deleted or touched. It must stay that way.
* `size-baseline.json` was rewritten in this slice. Earlier S36 notes say
  "do not run `--write-baseline`"; S37 explicitly supersedes that.
* `planner::Options` in furus-core and the Linux inspect `Options` are
  different structs with their own `msdos_dir`; do **not** add
  `windows_customization` to them. Only `furus_proto::Options` needs it.
* `validate_username` rejects leading/trailing spaces as well as dots even
  though it trims for the emptiness check — padding is a refusal, not a
  silent rewrite.
* `parse_host_locale` is private and unit-tested with plain strings;
  never mutate process env in parallel tests.
* `cargo xtask ci` skips `cargo-audit` because it is not installed
  (pre-existing environment limitation).

## Exact next steps — Slice 2/6

Implement the unattend XML generator in
`crates/furus-core/src/windows/wue.rs`:

1. `xml_escape` — escape `&`, `<`, `>`, `"`, `'` for XML attribute/text
   contexts; unit-test each character and a mixed string.
2. `TargetMode` — the enum the S37 spec defines for the XML
   `<Url>`/component target context; derive the traits the spec asks for.
3. `render_unattend_xml` — build the offline/passphrase unattend XML from
   `WindowsCustomization`, using the slice-1 validators' invariants and
   `xml_escape` on every interpolated value. Pin the exact output with
   unit tests covering the default and fully-populated cases, plus
   `bypass_tpm_secure_boot_ram`, `bypass_microsoft_account`, locale and
   username combinations.
4. Keep the same no-unsafe, no-new-crate, no-`.unwrap()` rules; wire the
   generator into the pipeline/GUI in later slices only.

Re-run the full gate after each slice and update this handoff and
`TECHNICAL.md` as decisions land.

## Acceptance criteria

### Closed in slice 1

- `cargo check --workspace --all-targets` compiles.
- `cargo fmt --all -- --check` — pass.
- `cargo clippy --workspace --all-targets -- -D warnings` — pass.
- `cargo test --workspace` — pass (0 failures).
- `cargo xtask ci` — pass after the baseline rewrite.
- `cargo xtask qa` — pass.

### Still open / to re-run at the final slice

- Full gate re-run at the final S37 slice (fmt, clippy, workspace tests,
  `ci`, `qa`) after all generator and wiring changes.
- `cargo xtask dist` at the final slice (packaging of the new release).
- Real-hardware Windows To Go write, boot and setup verification remains a
  manual sign-off item (no display, removable device or Windows image in
  this environment).
- Reviewer sign-off and commit of this uncommitted slice; publication is
  not authorized.
