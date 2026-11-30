# S40 Rufus 4.16 slice 6/9 part c — Syslinux `Replacer` wiring — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`. HEAD at start: `fc1231f`
(slice 6/9 part b, committed). This slice is **implemented and
gate-verified but NOT committed** — the reviewer audits and commits
it. Nothing may be pushed or tagged without explicit user permission.
`cargo` lives in `~/.cargo/bin`; every command was prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`.

## Starting state

`crates/furus-core/src/copy/mod.rs` carried an uncommitted partial
diff from an earlier, interrupted attempt at this slice: `Replacement`
was already converted from a struct (`{bytes, mode}`) to an enum
(`Payload { bytes, mode }` / `Skip`) with accessor helpers, but every
consumer still used struct-field syntax — the crate did not compile.
This slice completed that conversion and added the wiring; it did not
invent the enum.

## Diagnosis (what the investigation pinned)

- **What the Syslinux installer writes whole from bundled payloads:**
  exactly one file, `/ldlinux.sys` — the family's embedded core
  (Resources 401/403), patched over the target volume's sector list
  (`install_payloads`), which **refuses** when the volume already
  carries a stage (`LDLINUX.SYS` root check).
- **What it does NOT write from bundles:** the companions
  (`ldlinux.c32`, `menu.c32`, `vesamenu.c32`, `libutil.c32`) are read
  **from the image tree** by `install_companions`, and no `.c32`
  bytes exist in `assets/`. The obsolete-module table (`Obsolete`)
  therefore has no byte source in the pipeline and **stays unwired —
  a declared gap**, exactly as the bootloader step's module header
  already records. The earlier partial diff's "the pipeline wires
  both" note was wrong; it is corrected in the docs.
- **The failure the skip fixes:** a source tree that ships its own
  `ldlinux.sys` (root or payload directory) either blocks the install
  outright (root — the refusal above) or survives next to the bundled
  stage as a mixed-version set (any other directory).

## What landed

1. **`crates/furus-core/src/copy/mod.rs`** — completed the `Replacement`
   enum conversion: sizing counts `replacement.bytes()` (a `Skip`
   counts zero but is still stored so the copy reuses the same
   decision the capacity check measured); the copy pass matches
   `Some(Replacement::Skip)` → drop the entry entirely (nothing
   written, nothing counted, one
   `copy skips '<path>': the Syslinux install writes the loader stage
   itself` warning naming the source path) vs `Some(payload)` → the
   exact old substitution path via `payload.bytes()/payload.mode()`.
   All test construction sites converted to `Replacement::payload(..)`;
   no struct-field syntax remains anywhere (grep-verified).
2. **`crates/furus-core/src/boot/syslinux/stage.rs`** (new) —
   `StageSkip`, the skip policy: `Replacement::Skip` for a file named
   `ldlinux.sys`, ASCII case-insensitively, name-only matching in any
   directory (same rationale as `Obsolete`'s name-only rule: the
   installer lays the stage at the volume root whatever directory the
   payload sits in). Takes no bytes, no logger. Three tests: the
   decision matrix, the walk-level drop (both stages drop with one
   warning each in traversal order, everything else verbatim), and
   the symlink edge (below).
3. **`crates/furus-core/src/boot/syslinux/mod.rs`** — registered
   `mod stage; pub use stage::StageSkip;` and removed the duplicated
   doc-link lines (pre-existing duplication).
4. **`crates/furus-core/src/pipeline/steps.rs`** — `RunContext`
   gained `pub(crate) bootloader: Option<BootloaderMode>` (import
   `furus_proto::BootloaderMode`), documented as the copy step's skip
   trigger. Same ride-the-context-not-the-signatures pattern as
   `runtime_validation`/`extended_label`/`label`.
5. **`crates/furus-core/src/pipeline/mod.rs`** — `pipeline::run` fills
   it from the plan's `Step::Bootloader` (first match; a plan carries
   at most one; absent reads as `None`).
6. **All other `RunContext` construction sites** — `bootloader: None`
   appended (write.rs ×6 incl. `copy_context`, mkfs.rs ×3,
   bootloader/tests/mod.rs, pipeline/tests.rs ×2), so every
   non-pipeline test compiles unchanged and replaces nothing.
7. **`crates/furus-core/src/pipeline/write.rs`** — the wiring in
   `run_copy_mounted_with`, after the FAT32 split/`copy_source`
   selection:
   - `Some(Syslinux)` → `StageSkip` replacer, unconditional (the plan
     names Syslinux; a Syslinux stage is never wanted from the image).
   - `Some(Auto)` → gated on `boot_syslinux::locate(copy_source)`, the
     same probe the bootloader step runs first: a payload dir found →
     skip; none → verbatim. A listing **I/O error from the probe is
     not swallowed**: `release_after_failure(ctx, mounted, "the
     syslinux stage-skip probe")` then the error is returned — the
     same refusal the bootloader step would raise later.
   - Any other mode (and `bootloader: None`) → `None`, media
     byte-identical to before.
   The stale "No bootloader replacement table yet" comment is replaced;
   the step doc above `run_copy_mounted` describes the new `replacer`.
8. **Tests**:
   - `write.rs` — new `StageSource` fixture + `run_stage_copy` driver
     (mirrors `run_split_copy`): `syslinux_plan_skips_the_image_loader_stage`
     (both stages absent, ordinary file verbatim, both warnings in
     traversal order), `non_syslinux_plan_copies_the_image_loader_stage_verbatim`
     (Grub2/UefiNtfs/None control: verbatim bytes, zero warnings),
     `auto_plan_skips_the_stage_only_over_a_syslinux_tree` (probe
     gate, both sides).
   - `pipeline/bootloader/tests/syslinux.rs` —
     `preplaced_stage_refuses_but_the_skipped_copys_volume_installs_exactly_once`:
     (a) a pre-placed `/ldlinux.sys` (what the un-skipped copy leaves)
     refuses the install naming the file; (b) the clean volume the
     skip produces installs the stage **exactly once**, length
     `core + 1024` and default-ADV tail.
9. **Docs** — `### slice 6/9 part c: Syslinux replacer` appended to
   the slice-6 section of `TECHNICAL.md`; this file.

## Stated limitations and accepted edges (reviewer: please hold us to these)

- **The copy-level test cannot assert the installed bytes on the same
  medium.** The pipeline copy harness mounts a plain host directory
  (`CopyOpener`'s tempdir), not a FAT32 volume, so no copy-level test
  can reach the Syslinux install step. The proof is adjacent-layer:
  copy tests prove *absence* of `ldlinux.sys` on the copied media;
  the bootloader test proves the *write* side on a real formatted
  volume (refusal over a pre-placed stage; exactly-once install).
  The installed stage is the bundled core **patched over the
  volume's sector list**, so a raw byte comparison against the
  embedded resource is not the installed bytes; the length + default
  ADV tail pin the payload here, and the jump/OEM/patch-area pins
  live in the existing `install.rs` and `syslinux_604…` tests.
- **Symlink edges (accepted, documented):**
  - A *symlink named* `ldlinux.sys` is **not** skipped — the
    `Replacer` contract never consults for links, "not even
    dereferenced ones", so it dereferences like any other link and
    lands with its target's bytes. This is proven by a test
    (`walk_never_consults_the_skip_for_a_symlink`), not accidental.
  - A recreated symlink whose *target file* is skipped dangles on the
    destination — accepted as a vanishing edge (a strictly-inside
    symlink targeting `ldlinux.sys` under a Syslinux plan); the
    copy's merge semantics already tolerate orphans, and FAT32 media
    carries no symlinks.
- **`Obsolete` remains unwired** (no byte source in the pipeline);
  a 6.04 ISO's own `.c32` modules and a 4.07 ISO's `menu.c32`/
  `vesamenu.c32` copy verbatim, as before this slice.
- The `Auto` probe runs one extra `locate` (listings only) inside the
  copy step for Auto plans; it is the same deterministic probe the
  bootloader step repeats, so the two steps cannot disagree.

## Gate results — exact tails

1. `cargo fmt --all -- --check` → exit 0, no output (after one
   `cargo fmt --all` pass; the first run listed formatting diffs in
   `stage.rs`, `copy/mod.rs`, `bootloader/tests/syslinux.rs` and
   `pipeline/write.rs`, all mechanical re-wraps of this slice's own
   code).
2. `cargo clippy --workspace --all-targets -- -D warnings` → exit 0,
   `Finished \`dev\` profile [unoptimized + debuginfo] target(s) in
   25.68s` (no warnings).
3. `cargo test -p furus-core` → exit 0. Lib:
   `test result: ok. 1537 passed; 0 failed; 6 ignored; 0 measured;
   0 filtered out; finished in 33.64s`; all other furus-core
   binaries: 12+12+8+0+7+0+7+2+0 passed, 0 failed, each with 1–5
   pre-existing ignores.
4. `cargo test --workspace` → exit 0. Key lines:
   furus-core lib `1537 passed; 0 failed; 6 ignored`,
   furus-cli integration `75 passed; 0 failed`, furus-gui
   `135 passed; 0 failed`, furus-cli `18 passed; 0 failed`,
   contract-style binaries `170 passed; 0 failed` /
   `161 passed; 3 ignored`; every line `ok`, 0 failures anywhere.
5. `cargo xtask assets --check` → exit 0,
   `assets: 86 entries, 86 files verified`.
6. `cargo xtask contract --check` → exit 0,
   `contract: all identifiers match the single source of truth`.

## Next

- **Part d — UDF/ISO bounds:** after part c.
- Reviewer sign-off and commit are pending; no push or tag without
  explicit user permission.
