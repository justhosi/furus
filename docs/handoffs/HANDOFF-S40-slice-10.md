# S40 slice 10/12 — O_DIRECT tail, bounce zeroing, aligned buffer and device data ranges — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. `HEAD` is
`9db427f` (slice 9/12); slices 1–9 are committed. This slice is
**implemented and gate-verified but NOT committed** — the reviewer
audits and commits it. Nothing may be pushed or tagged without explicit
user permission. `cargo` lives in `~/.cargo/bin`; every command below
was prefixed with `export PATH="$HOME/.cargo/bin:$PATH"`. The untracked
`build/` directory is the user's and was never staged or touched.

Tag for this work: **Slice 10/12**. Next up: **Slice 11/12** — do not
start it here; wait for the main session's diagnosis and a single
command handoff.

## Root causes

Four independent write-adapter bugs under one invariant: a direct fd
may only see aligned geometry, and the device's declared extent — not
a block rounded up past it — is its last byte.

1. **O_DIRECT final partial block.** `direct_write_all_at`,
   `direct_read_at` and `direct_write_cancellable` delegated any
   request whose end reached the device extent straight to the sink.
   On a 512e disk whose byte size is not a 4096 multiple, the bounce's
   read-modify-write asked for a full 4096-byte block past
   `Sink::size()` and failed; with a sink lacking bounds checks it
   could write past the medium. The tail must be clamped and bounced
   through a sector-aligned window that preserves neighbouring bytes.
2. **`zero_range` ignored the direct rule.** `SinkTarget::zero_range`
   delegated unconditionally. A direct sink's fallback zero writes a
   final piece that need not be a block multiple, which the kernel
   refuses; an arbitrary hole length cannot be handed to O_DIRECT as
   is. Zeroing needs the same aligned bounce, with an exact window.
3. **Unbounded/unaligned I/O buffer.** The writer's 256 KiB chunk had
   no aligned allocation in the adapter; the bounce used a 4096-byte
   buffer, so a bulk chunk was chopped into many small
   read-modify-writes. A direct fd checks the buffer *address* at the
   syscall, so a plain heap `Vec` is refused regardless of geometry.
4. **`DeviceOpener::data_ranges` missing / geometry-vs-image
   confusion.** The device opener had no geometry answer at all (the
   trait default returns `Ok(None)`), and the trait method's meaning
   is narrower than its name suggests: its `path` is the **image
   file**, and `furus_core::pipeline::write::raw::check_ranges`
   validates the answer against `plan.image.size_bytes`. Returning
   device partition windows there would zero wrong bytes or refuse
   valid images. The audit's "exact writable data ranges" concern
   needs a separate inherent method derived from the same planner the
   stamper uses, with MBR/GPT reserved areas, ESP and MSR excluded.

## What changed, file by file

- **`crates/furus-linux/src/block.rs`** — added
  `AlignedBuf::IO_BUFFER_LEN` (256 KiB = 64 × `ALIGN`) and
  `AlignedBuf::io_buffer()`, built from the existing safe
  over-allocated `Vec` (no unsafe). Added `Sink::read_tail_at` /
  `write_tail_at` with delegating defaults, `FileStore` tail bodies
  that keep bounds checks but drop the conservative 4096 gate, and a
  `BlockDevice` override with `check_tail` verifying logical-sector
  alignment. Module docs now spell out the tail exception. Test
  helper `direct_block_device_of_size` builds a direct-sink fixture
  with a non-4096-multiple extent.
- **`crates/furus-linux/src/adapter.rs`** — rewrote
  `bounce_write_range` / `bounce_read_range` to size blocks from the
  bounce window, clamp the final block to `sink.size()` and route it
  through the tail capability; edge blocks read-modify-write so
  neighbours survive. Added `check_bounce`, `as_usize` and
  `bounce_zero_range`; `SinkTarget::zero_range` now bounces on direct
  sinks through the 256 KiB buffer. `direct_write_cancellable` uses
  `AlignedBuf::io_buffer()`. Added `device_data_ranges` (pure helper
  over `data_window` with checked bounds, zero-size empty map,
  zero-length/unplannable refusal) and the inherent
  `DeviceOpener::writable_data_ranges()`. The `Opener::data_ranges`
  impl for `DeviceOpener` now delegates to `data_ranges_of_file(path)`
  with a comment forbidding the device-window "fix". The
  `DirectRamSink` fixture gained tail methods that model the 512e
  exception and a real bounded `zero_range`.
- **`TECHNICAL.md`** — new `### Slice 10/12` section with all four
  fixes, the alignment invariant, why O_DIRECT needs bounce
  buffering, the trait-vs-inherent `data_ranges` conflict and the
  honest test limits.
- **`docs/handoffs/HANDOFF.md`** — §0 records slice 10/12 as current,
  slice 9/12 as previous and slice 11/12 as next.
- **`docs/handoffs/HANDOFF-S40-slice-10.md`** (this file) — the record.

No unsafe site was added, so `crates/furus-linux/Cargo.toml` and
`src/lib.rs` unsafe-site comments are unchanged.

## Design decisions / gotchas

- **Tail = sector alignment, not 4096.** A block device's byte size is
  a multiple of its logical sector size (512 here), not necessarily
  of the conservative 4096 window. The tail capability drops only
  that conservative software gate; the address still comes from an
  `AlignedBuf` window and the length/offset must be sector multiples.
  `BlockDevice::check_tail` and the RAM double enforce that. Nothing
  may grow the device or write past `Sink::size()`.
- **Read-modify-write, not zero-padding alone.** Every partial block
  is read in full (valid bytes only) before caller bytes are
  overlaid, so bytes outside the window are real device data rather
  than an uninitialised remainder of the bounce buffer. Full covered
  blocks copy straight in and use one aligned write.
- **One canonical 256 KiB window.** `direct_write_cancellable` uses
  the 256 KiB aligned buffer, which matches the writer's chunk, so a
  full chunk crosses to the kernel in one aligned syscall. Metadata
  writes keep the 4096 bounce; a large buffer there would amplify a
  512-byte GPT write into a 256 KiB read-modify-write.
- **`data_ranges`: two answers, deliberately.** The inherent
  `writable_data_ranges` is device geometry in bytes (one data
  partition window from `data_window`, so reserved areas/ESP/MSR are
  excluded by the planner). The trait `data_ranges(path)` is the
  image's sparse hole map and must delegate to the file seam's
  `data_ranges_of_file`. Collapsing them breaks real device writes;
  the code comment and both docs say so explicitly.
- **No new unsafe.** Alignment still comes from the existing
  over-allocated `Vec` window, so the crate's two documented unsafe
  sites remain exactly `ioctl.rs` and `signal.rs`.

## Verification — exact gate results

All from the repo root on uncommitted source on top of `9db427f`,
every cargo command prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`:

1. `cargo fmt --all` → **exit 0** (formatting applied before the
   check gate).
2. `cargo check -p furus-linux --all-targets` → **exit 0**,
   `Finished dev profile in 0.87s`, no warnings.
3. `cargo fmt --all -- --check` → **exit 0**, no output.
4. `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**,
   no warnings. Three initial findings were fixed: a `type_complexity`
   table in a test (factored into a `type Case = ...`), a `single_match`
   on the `u64::MAX` geometry (rewritten as `if let`), and an
   `absurd_extreme_comparisons` (`<= u64::MAX` replaced by
   `checked_add(...).is_some()`).
5. `cargo test --workspace` → **exit 0**, 30 result lines,
   **2119 passed / 0 failed / 29 ignored**. The `furus-linux` unit
   binary: **170 passed / 0 failed / 0 ignored** (170 tests). Full
   log: `/tmp/opencode/s40-slice10-test.log`.
6. `git diff --check` → **exit 0**, no output.

## New tests

- `block::tests::io_buffer_is_4096_aligned_and_exactly_256_kib`
- `block::tests::direct_tail_path_writes_only_the_valid_sector_multiple_window`
- `adapter::tests::direct_target_handles_aligned_and_partial_tail_lengths`
- `adapter::tests::direct_target_cancellable_write_preserves_the_partial_tail`
- `adapter::tests::direct_target_zero_range_writes_exactly_the_requested_window`
- `adapter::tests::device_data_ranges_are_exact_planner_windows_for_mbr_and_gpt`
- `adapter::tests::device_data_ranges_refuse_zero_size_and_unplannable_or_overflowing_geometry`
- `adapter::tests::device_opener_writable_ranges_are_device_geometry_but_trait_ranges_are_the_image`

No existing test names were renamed. The `DirectRamSink` fixture was
extended with tail methods and a real `zero_range`; those are fixture
changes, not new or weakened assertions.

## Acceptance criteria — for the reviewer

- [ ] No commit, tag or push was made by coder (HEAD is still `9db427f`).
- [ ] The untracked `build/` directory was neither touched nor staged.
- [ ] Every bounce block is clamped to `sink.size()` and the final
      block uses `read_tail_at`/`write_tail_at`; no whole-block write
      can pass the device end.
- [ ] `zero_range` zeroes exactly the requested window, with no
      uninitialised bounce bytes outside it.
- [ ] The 256 KiB window is 4096-aligned and built without unsafe;
      `direct_write_cancellable` uses it.
- [ ] `DeviceOpener::writable_data_ranges` is inherent and derived
      from `data_window`; the trait `data_ranges` still answers the
      image's hole map with a forbidding comment in place.
- [ ] All six gates above are green with the recorded counts.
- [ ] `TECHNICAL.md` and both handoff docs describe the same slice.

## Risks / residual items for the reviewer

- No privileged device, loop node or root was used: the direct path
  is exercised against a scratch regular file with its `direct` flag
  forced on and against a RAM sink that refuses unaligned geometry.
  That models the conservative 4096 rule and a 512e tail exception;
  it cannot prove a specific driver's O_DIRECT behaviour, that
  `BLKZEROOUT` exists, or that the kernel accepts the tail length on
  every filesystem. A driver that insists on a 4096-multiple even for
  the final block would still need a buffered fallback fd, which this
  slice deliberately does not add.
- The tail capability is a crate-internal `Sink` method that bypasses
  `check_direct`. It is gated by `check_tail` on `BlockDevice`, but a
  future direct sink implementation must gate it too; the trait docs
  say so.
- Sparse `data_ranges` tests accept `None` where `SEEK_DATA`/
  `SEEK_HOLE` is unsupported (tmpfs/overlayfs), so the image-hole
  path is not exercised on every filesystem in CI.
- `device_data_ranges` reflects the geometry recorded at opener
  construction, not a re-read of the live handle. That is the same
  tuple `Mkpart` stamps and a disk cannot change size under an
  exclusive open, but a caller with a stale `Device` model will get a
  stale window (and the existing bound check will still refuse an
  out-of-range one).
- `u64::MAX` GPT geometry legitimately produces a valid in-bounds
  window (the GPT frame ends 33 sectors below the last LBA); the test
  asserts no panic/wrap rather than mandating a refusal.

## Next slice (11/12)

Do **not** start without the main session's diagnosis and a single
command handoff. The remaining audit scope is set by the main session;
nothing from it was begun here.
