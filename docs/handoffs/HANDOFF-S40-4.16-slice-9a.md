# S40 4.16 slice 9/9 part a — device export core — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Starting HEAD
was `c959f02` (slice 8/9 committed). This slice is **implemented and
gate-verified but NOT committed** — the reviewer audits and commits it.
Nothing may be pushed or tagged without explicit user permission.
`cargo` lives in `~/.cargo/bin`; every gate below was run with
`export PATH="$HOME/.cargo/bin:$PATH"`.

Tag for this work: **Slice 9/9 part a** (the plan's final slice, first
half). Next up: **Slice 9/9 part b** — the CLI wiring (`save`
command: source open, `open_output` destination, GUID/timestamp
generation, partial-file cleanup on cancel/failure). Do not start it
here; wait for the main session's next single command handoff.

## State

All gates run at the working tree; exact tails:

```
cargo fmt --all -- --check            → exit 0 (clean; `cargo fmt --all`
                                        was run once to normalise the new code)
cargo clippy --workspace --all-targets -- -D warnings
                                      → "Finished `dev` profile [unoptimized +
                                        debuginfo] target(s) in 15.56s", exit 0
cargo test -p furus-core export       → "test result: ok. 15 passed;
                                        0 failed; 0 ignored; 0 measured;
                                        1568 filtered out" (14 export tests
                                        + 1 test whose name matches the
                                        filter); then the integration
                                        binaries: all "ok, 0 passed ... N
                                        filtered out"
cargo test -p furus-core --lib export::
                                      → "test result: ok. 15 passed; 0 failed"
TMPDIR=/var/tmp/furus-test-tmp cargo test --workspace --no-fail-fast
                                      → every target "test result: ok", 0 failed.
                                        furus-core lib: 1577 passed (1561
                                        pre-existing + 16 new: 15 export
                                        + 1 version packing). furus-cli
                                        cli.rs: 75 passed,
                                        0 failed — the 2 GiB fixture test that
                                        fails under /tmp PASSES here, so no
                                        environmental failure this slice.
cargo xtask contract --check          → "contract: all identifiers match the
                                        single source of truth", exit 0
```

`/var/tmp/furus-test-tmp` was created first (`mkdir -p`); `/tmp` is a
small tmpfs and the 2 GiB fixture test fails there (documented in the
slice 8b handoff).

### External cross-check (not a repo test)

A throwaway crate under `/tmp/opencode/vhdprobe/check` (path-dependency
on `furus-core`, nothing in the repo) exported a marker-stamped 4 MiB
payload with `export_to_vhd` and confirmed against the installed
`qemu-img 11.1.2`:

- `qemu-img convert -f vpc -O raw exported.vhd roundtrip.img` succeeds
  (qemu verifies the footer checksum at open) and `cmp` says
  `roundtrip.img` is byte-identical to the module's own `export_to_raw`
  output.
- Footer bytes read back: cookie `conectix`, features `02`,
  version `00010000`, data offset all ones, timestamp as passed,
  creator `frus` / version `00000001` (0.1 from workspace version
  0.1.1) / host OS `Lnux`, both sizes `0x0000000000400000` (exact
  4 MiB), geometry `0078/04/11` = 120/4/17, type 2.
- `qemu-img info exported.vhd` reports "file format: raw" without
  `-f` — qemu's probe only sniffs byte 0 and a fixed disk keeps its
  footer at the end, so qemu's *auto-detection* cannot see it; the
  explicit `-f vpc` open above is the acceptance, and furus's own
  detector probes at size − 512 (pinned by the round-trip test).

## Scope as implemented

furus-core only. New module `crates/furus-core/src/export.rs`,
registered in `lib.rs` (module list + one crate-map bullet), plus one
new function in `version.rs`. Everything else untouched.

- `VHD_FOOTER_LEN: usize = 512` (public const).
- `chs_geometry(virtual_size: u64) -> (u16, u8, u8)` — the VHD spec's
  algorithm as QEMU implements it (block/vpc.c `calculate_geometry`,
  identical master/v11.1.2; fetched and read, not recalled). Sector
  count capped at 65535×16×255; ≥ 65535×16×63 sectors → 16 heads/255
  sectors/track; smaller → 17 sectors/track with fallbacks to 31 then
  63 to keep cylinders < 1024 (heads = div_ceil(cth,1024), floored at
  4). Cross-checked against five real qemu-img footers measured on
  this host (4 MiB/64 MiB/512 MiB/2 GiB/8 GiB fixed VHDs created and
  tail-dumped with `od`): each matches the same algorithm after
  qemu's create-only round-up loop (convert must not truncate).
  `chs_geometry` is the un-rounded function — for a non-CHS-multiple
  size the geometry rounds *down* (the spec's own note) and the
  footer's current size keeps the exact source length.
- `fixed_vhd_footer(virtual_size, disk_guid: [u8;16], timestamp: u32,
  creator_version: u32) -> Result<[u8; 512]>` — every field a
  fixed-length `copy_from_slice`; zero virtual size refuses. GUID and
  timestamp are copied verbatim (callers generate them; `uuid` is a
  workspace dep already, used only in callers/tests, not inside the
  builder).
- `export_to_raw<R: Read + Seek, W: Write>(source, length, dest,
  progress: &mut dyn FnMut(u64, u64), cancelled: &dyn Fn() -> bool) ->
  Result<u64>` — seek to 0, fixed 1 MiB buffer, each chunk read to its
  full size (short source = error naming both counts), one
  `write_all` per chunk, cancellation checked before each chunk
  (bare `CoreError::Cancelled`), progress `(done, total)` per chunk,
  never writes past `length`. I/O errors keep the errno as
  `CoreError::Io` under the pathless placeholders `<export source>` /
  `<export destination>` (the `"<sha256 reader>"` convention).
- `export_to_vhd(...same args..., disk_guid, timestamp) -> Result<u64>`
  = `export_to_raw` then the footer appended; returns `length + 512`;
  progress covers the data chunks only.
- `open_output(path: &Path, overwrite: bool) -> Result<File>` —
  `symlink_metadata` on the target (a symlink refuses under either
  overwrite setting), existing entry refuses without `overwrite` and
  only a regular file is overwritten, fresh path is
  `create_new(true)` mode `0o600`, parent must exist (a bare leaf
  name resolves against `.`). The overwrite arm opens **without**
  `truncate`, then `validate_opened_handle` requires the descriptor's
  `fstat` to be a regular file with the inspected `dev()`/`ino()`,
  and only then `set_len(0)` runs on that handle — see the fix
  section below. Partial-file cleanup after a cancelled/failed export
  is the caller's (part b) decision.
- `version::version_u32()` — the workspace version packed
  major<<16|minor for the footer's creator-version field (the patch
  segment has no slot). Used by `export_to_vhd`; tested in version.rs.

## Blocker fix (review round 1)

The first review refused the slice: `open_output`'s overwrite arm
opened with `truncate(true)`, so a leaf swapped for a symlink between
the `symlink_metadata` inspection and the open would still be followed
(the truncating open re-resolves the path without `O_NOFOLLOW`) and
the link's *target* truncated — a hostile delete through a
user-chosen export path. Fixed as follows:

- The overwrite arm now opens `write(true)` **without** `truncate`,
  `fstat`s the descriptor (`File::metadata`), and calls the new
  `validate_opened_handle(path, inspected, opened)`: it requires
  `opened.is_file()` and equal `dev()`/`ino()` with the metadata
  inspected before the open. Only then does `set_len(0)` truncate —
  through the validated handle, so no path is re-resolved after the
  check. A mismatch refuses naming the path and "the file changed
  while it was being opened" (nothing is truncated in that case).
- The create-new arm is unchanged and still needs none of this:
  `O_CREAT|O_EXCL` fails on an existing entry, symlink leaves
  included, so a swap there can only produce an error.
- The swap race itself cannot be reproduced in-process, so the
  comparison is a separate function tested with metadata captured
  from two distinct files:
  `open_output_validates_the_opened_handle_against_the_inspected_inode`
  (same inode passes; a different inode refuses, names the path, and
  leaves the inspected file untouched). That is the 15th export test.
- Docs corrected to claim only the guarantee that now holds: the
  `open_output` doc comment and its inline comment state the
  untruncated open + dev/ino validation + truncate-through-the-handle
  order (and that the symlink inspection is not by itself proof),
  and `TECHNICAL.md`'s *Destination rules* bullet records the same.
- Nits fixed in the same round: the `FOOTER_FEATURES` comment now
  explains the reserved-bit-1 rule (it previously read as if the
  value were arbitrary); `version_u32_of` is asserted with concrete
  packed values (`4.16.3` → `0x0004_0010`, `0.1.1` → `0x1`, `7` →
  `0x0007_0000`, garbage → `0`) instead of round-tripping the
  implementation against itself; the contradictory `u64::MAX`
  fallback in the byte-count helper was dropped (see decision 5).

## Decisions worth knowing for review

1. **`safety::judge` is deliberately NOT called anywhere here.** It is
   the PLAN §6 *write-target* verdict (wipe semantics, mounts, system
   disk, removable-ness) and export opens no device — sources are
   generic `Read + Seek`, destinations regular files guarded by
   `open_output`. Part b decides what the CLI may open as a source;
   that is where any source-side identity check belongs if the main
   session wants one beyond read-only mode.
2. **Checksum over the first 511 bytes** (field excluded), per the
   mandate. For this builder's always-zero reserved tail that equals
   the full-512-with-field-zeroed sum both the S15 validator and
   QEMU's `vpc_checksum` compute — asserted in the test — so the same
   footer validates under all three readings.
3. **Creator app `frus` is not in QEMU's size-reading table**, so a
   qemu reader of our VHDs uses `current_size` (the Hyper-V/disk2vhd
   reading) — which is exactly the exact-length semantics a save job
   wants. Furus's own reader ignores the creator tag and validates
   fixed size as current_size + 512.
4. **No `uuid` generation inside the builder** (mandate): the builder
   takes `[u8; 16]`; the throwaway cross-check crate generated the
   GUID with `Uuid::new_v4().into_bytes()`.
5. **Only one `.expect()` in a production path, and it is
   provably infallible** — `byte_count` wraps `u64::try_from(usize)`
   for the error text; the conversion cannot fail on any Rust target
   (`usize` is at most 64 bits), and the comment on the helper says
   so. Everything else uses `unwrap_or` (`parse().ok().unwrap_or(0)`
   in the version packing); tests use `.expect(...)` as the rest of
   the crate does. An `as u64` cast would be the same widening
   without the panic-shape, but the crate's cast lints prefer the
   checked conversion; clippy `-D warnings` is clean either way.

## Acceptance status

- All mandated behaviours implemented and unit-tested (footer fields,
  checksum, CHS vectors incl. tiny/cap, raw/VHD byte identity, short
  source, cancellation, progress, `open_output` rules, open_image
  round-trip from a generated footer on a sparse file and from
  `export_to_vhd`'s output).
- External qemu-img cross-check quoted above.
- Nothing driven from a real device or through the CLI — that is
  part b. No privileged operation was performed in this slice.

## Gotchas for the next slice

- `open_output` does NOT fsync and does NOT delete partial files;
  part b must decide both (Rufus deletes the partial image on cancel).
- The progress callback of `export_to_vhd` reports `total = length`
  (data only); the CLI should add the footer to its own final report
  or present `done/length` and let completion speak.
- `export_to_raw` seeks the source to 0 itself — do not pre-seek.
- A zero-length export as VHD is refused by the footer builder
  (virtual size zero); a zero-length raw export succeeds writing
  nothing. The CLI should decide which message to surface.
- If the reviewer wants the geometry to match qemu-img footers
  exactly for CHS-multiple sizes, the round-up loop lives in
  `calculate_rounded_image_size` (create-only in qemu) — not ported;
  the validator never looks at geometry.
