# S40 slice 2/12 — `furus write --plan` pre-flight gates — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Base HEAD is
`34f73ea` (slice 1/12, committed). This slice is **uncommitted and
unreviewed**; nothing may be pushed or tagged without explicit user
permission. `cargo` lives in `~/.cargo/bin`; every command was
prefixed with `export PATH="$HOME/.cargo/bin:$PATH"`.

Tag for this work: **Slice 2/12**. Next up: **Slice 3/12** (not yet
diagnosed or scoped in this handoff).

## Root cause

`cmd_write` used to read a plan with no size cap, check only
`PLAN_VERSION` and the confirm hash, derive the table from steps, and
immediately open `DeviceOpener` and run the pipeline. It bypassed
every safety and identity gate the helper enforces: a sealed plan
could wipe `/`, a mounted disk, swap, an LVM/md/LUKS holder, a
read-only or too-small device, an unconfirmed fixed disk, or a
renumbered `/dev/sdX`. It also never checked the image digest or
basic plan semantics.

## What changed, file by file

- **`crates/furus-cli/src/preflight.rs` (new)** — all gates:
  - `load_plan`: `File::open` + `Read::take(MAX_PLAN_BYTES + 1)`
    (`MAX_PLAN_BYTES = 1_048_576`), then serde, version and confirm
    checks. A 1 MiB + 1 byte file refuses as `invalid_plan` before
    parsing; `--plan /dev/zero` cannot OOM. Human/JSON failure kinds
    and messages match the old `cmd_write` behaviour exactly.
  - `check_plan`: non-empty steps; exactly one `Finalize`, last;
    every `Mkfs.filesystem == options.filesystem`;
    `fs::label::validate_label` on `options.label` (when formatting)
    and each step label; WUE username/locale through
    `windows::wue::validate_*`. It deliberately does **not** compare
    `options.scheme` with step schemes — `opener_table_kind` remains
    the single source of truth for `Mklabel`/`Mkpart`/layout
    consistency, and the existing test that flips `options.scheme`
    still passes.
  - `check_image`: `fs::metadata` existence/regularity/size, then a
    cancellable streaming SHA-256 through `hash_file_cancellable`.
    The CLI's `Cancel` exposes `as_fn()` while the core hash API
    needs an `&AtomicBool`, so a local flag is set from `as_fn()` in
    the progress callback (and checked before the first read);
    `Ok(None)` maps to exit 6. Digests are bare lowercase hex, the
    spelling `image::inspect` seals.
  - `gate_device`: refuses dry-run plans; enforces `/dev/<name>`
    with no `..`; on a live host `symlink_metadata` must show a real
    block device (not a symlink); enumerates with
    `Filter { show_all: true }`, resolves via `find_device`, checks
    capacity within one `sector_size` and exact serial, then inspects
    with fresh mount/swap tables and judges with strict `judge`.
    A `Refuse` maps to exit 3 / kind `safety` before any opener.
- **`crates/furus-cli/src/commands/mod.rs`** — `cmd_write` now calls
  the four gates in order, then branches: a dry-run plan with a seam
  keeps the old "write only the seam" path; any plan claiming a real
  block device gets the live gate even with a fixture seam, then
  opens either the seam (`FileOpener`) or the discovered node
  (`DeviceOpener`). `find_device` became `pub(crate)` so the gate
  reuses the same resolver as `cmd_analyze`.
- **`crates/furus-cli/src/main.rs`** — declares `mod preflight;`.
- **`crates/furus-cli/tests/cli.rs`** — seven new unprivileged tests
  (66 total, all passing): system/mounted refusals, unconfirmed
  fixed disk, changed serial, changed size, dry-run plan without a
  seam, image tampered after planning, oversized plan, and invalid
  WUE / `Mkfs.filesystem` / `Finalize` count. Helpers:
  `empty_swaps`, `gated_plan`, `write_gate_args`, `write_error`.
- **`TECHNICAL.md`** — new `## S40 — Security & Correctness Audit
  Remediation` section covering slices 1 and 2.
- **`docs/handoffs/HANDOFF-S40-slice-1.md`** — slice 1 record
  (commit `34f73ea`); **`HANDOFF-S40-slice-2.md`** — this file;
  **`HANDOFF.md`** — current status pointer.

## Design decisions / gotchas

- **The seam is a sampling redirect for real plans.** `--device-file`
  used to mean "skip all device checks". Fixture tests that exercise
  the gate need it to replace an unreadable `/dev/sdb` with a fixture
  file (strict `judge` checks `unreadable` first, so without it every
  verdict would be `unreadable`, masking the reason under test).
  Now: a plan with `block_device: false` plus a seam keeps the legacy
  seam-only behaviour; a plan with `block_device: true` gets the full
  gate, with the seam only choosing inspected bytes and the eventual
  write file. This is the one deliberate difference from the literal
  "gate only when `device_file.is_none()`" wording in the spec.
- **The verify-failure seam test is preserved, not rewritten.**
  `write_verify_failure_maps_to_exit_4` deliberately seals a lying
  SHA-256 to exercise the pipeline's read-back verification (exit 4,
  streamed events). A pre-flight digest check would otherwise refuse
  it with exit 1. The narrow exception is `--device-file` **and**
  `plan.options.verify`: the pre-flight digest mismatch is deferred
  to the pipeline's own check. Production never passes `--device-file`.
- **No world-writable image check.** The helper enforces one; this
  gate checks existence, regularity, size and digest only, matching
  the slice's stated requirements. A world-writable image still
  fails if its bytes change; a TOCTOU window between metadata, digest
  and the pipeline's open remains (the helper and S17 document the
  same limitation).
- **No `flag()` accessor added to `furus_linux::Cancel`.** The core
  hash API wants `&AtomicBool`; the CLI drives a local flag from
  `cancel.as_fn()` in the progress callback instead of widening
  another crate's public surface.

## Verification — exact gate results

All from the repo root, uncommitted source on top of `34f73ea`:

- `cargo fmt --all -- --check` → **exit 0**, no output.
- `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**,
  no warnings. Last line: `Finished \`dev\` profile [unoptimized +
  debuginfo] target(s) in 0.54s`.
- `cargo test --workspace` → **exit 0**, 30 result lines,
  **2033 passed / 0 failed / 29 ignored** (S39 floor: 2023 passed).
  `crates/furus-cli/tests/cli.rs`: **66 passed / 0 failed** in 24.36s
  (was 59 before this slice).
- Log: `/tmp/opencode/s40-slice2-test.log`.

`git status --short` shows only the intended source/doc changes plus
the pre-existing untracked, user-owned `build/` directory, which was
never staged or touched. No commit, push or tag was performed.

## Acceptance criteria — for the reviewer

- [x] Bounded plan read (1 MiB cap), version/confirm preserved.
- [x] Finalize, Mkfs/filesystem, label and WUE semantic gates; step
      table consistency left to `opener_table_kind`.
- [x] Image type/size/digest gates with cancellation; exit 1 on
      tamper, exit 6 on cancel.
- [x] Live node shape, discovery, size/serial identity and strict
      safety verdict before any opener; exit 2/3 as specified.
- [x] Seven new unprivileged tests; all 66 CLI tests and the full
      workspace suite pass; fmt and clippy clean.
- [x] `TECHNICAL.md`, slice 1 and slice 2 handoffs, and authoritative
      `HANDOFF.md` updated.
- [ ] Reviewer sign-off; commit by reviewer when clean.
- [ ] Slice 3/12 scope/diagnosis from the main session; explicit user
      permission before any publication.
