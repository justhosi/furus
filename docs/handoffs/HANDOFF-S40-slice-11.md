# S40 slice 11/12 — persistence layout, filesystem sizing, badblocks and cancellable decompression — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. `HEAD` is
`67b103d` (slice 10/12); slices 1–10 are committed. This slice is
**implemented and gate-verified but NOT committed** — the reviewer
audits and commits it. Nothing may be pushed or tagged without
explicit user permission. `cargo` lives in `~/.cargo/bin`; every
cargo command was prefixed with `export PATH="$HOME/.cargo/bin:$PATH"`.
The untracked `build/` directory is the user's and was never staged or
touched.

Tag for this work: **Slice 11/12**. Next up: **Slice 12/12** — do not
start it here; wait for the main session's diagnosis and a single
command handoff.

## Root causes

Four independent audit groups, all in `furus-core`; the two group-D
findings in `fs/tool.rs` and `furus-helper/src/process.rs` required no
change and are recorded explicitly below. The common theme is that a
plan's *options* must reach the bytes on the medium, and a long
operation must stay interruptible at every wait point.

1. **Group A — persistence failed to reach the partition table, and
   impossible combinations were accepted.** `planner::steps` stamped
   `Step::Mkpart.layout` from `BootloaderOpt::layout()` only, so
   `options.persistence` was recorded in `plan.options` for the UI but
   never reserved a tail on disk. Separately,
   `part::plan::plan` pinned **both** `Persistence` partitions to
   `DataType::Linux` (`0x83` / Linux GUID), so a persistence-enabled
   FAT32 data volume would be stamped unreadable to DOS-family
   loaders. Neither the ESP/MSR layouts (`uefi-ntfs`, `windows`) nor
   the FAT32-only DOS bootloaders can honestly carry an ext4 tail;
   accepting those requests silently hid a broken plan.
2. **Group B — explicit filesystem sizes were ignored or unmappable.**
   FAT32's `geometry` always derived the cluster size from the volume
   tier: an explicit `--cluster-bytes` had no native path, while
   exFAT/NTFS/UDF already forwarded their step option. UDF's
   device-logical → `mkudffs` block mapping lived inline in the mkfs
   arm, so it could only be tested by opening a device and an
   unsupported sector size was handled too late. The BPB stores
   `sectors_per_cluster`, never a byte count, so an arbitrary byte
   count cannot be represented without silent rounding.
3. **Group C — bad-blocks compared before the write cache drained and
   double-counted defects.** Each pattern interleaved a write and a
   read of the same window with no `flush` barrier: a stale read
   could report healthy sectors as bad or hide real ones. The report
   appended bytes from every pass, so one bad sector seen under two
   patterns counted as two defects.
4. **Group D — decompression was uninterruptible inside a stdout
   wait.** `ToolStream` pulled stdout with a blocking `read`; the
   cancellation flag was consulted only between chunks. A tool that
   slept without producing a byte could not be cancelled at all and
   left its child alive, even though stderr was already drained on a
   separate thread. Worse, the write loop's `Source::fill` passed no
   flag into the pull, so even a cancellable pull would have been
   unreachable from a real write.

## What changed, file by file

Nine production source files plus the test module
`crates/furus-core/src/pipeline/tests.rs`:

- **`crates/furus-core/src/planner/mod.rs`** — added
  `BootloaderOpt::layout_with_persistence(bool)`: `Persistence` is
  stamped on `Mkpart` only when persistence is requested on a plain
  `Single` layout; `steps` uses it instead of `layout()`. `build` now
  refuses persistence with `UefiNtfs`/`Windows` (they own an ESP/MSR
  tail) and with `Freedos`/`Kolibri`/`MsDos` (FAT32-only, an ext4 tail
  is useless) with `PlanError::Usage`. Option and step docs updated.
- **`crates/furus-core/src/part/plan.rs`** — the `Persistence` data
  partition keeps `req.data_type` (FAT32 → `0x0c`, exFAT → `0x07`,
  Linux → `0x83`) and only the tail is pinned to Linux; module,
  `PlanRequest` and `request` docs follow. The existing
  `persistence_tail_sits_before_the_backup_area` test was tightened
  from "both partitions Linux" to "data follows the request, tail is
  Linux".
- **`crates/furus-core/src/fs/fat32/geometry.rs`** — new
  `geometry_with_cluster_bytes(total, sector, Option<u32>)` with
  `validate_cluster_bytes`: an explicit size must be a power of two
  in `512..=65536` and a whole number of the volume's sectors; the
  tier path (`geometry`) delegates with `None`. All sector-size,
  volume-ceiling and cluster-count checks are shared, so an explicit
  value cannot bypass the FAT32 law; the 4Kn `max(1)` clamp is
  documented as a no-op for valid explicit values.
- **`crates/furus-core/src/fs/fat32/format.rs`** — `format` now
  delegates to `format_with_cluster_bytes(..., None)`; the new
  wrapper validates before any byte is written and calls
  `geometry_with_cluster_bytes`, keeping the existing volume
  cross-check and vol-id refusal.
- **`crates/furus-core/src/fs/udf.rs`** — added pure
  `BlockSize::for_logical_block_size(u32)`: 512 → `Bytes512`,
  2048/4096 → `Bytes2048`, anything else refused naming the value.
- **`crates/furus-core/src/pipeline/mkfs.rs`** — the native FAT32 arm
  calls `format_with_cluster_bytes(..., *cluster_bytes)`; the UDF arm
  calls the new pure mapping instead of its inline `match`. Added a
  `SharedVolume`/`FatOpener` fixture that exposes the BPB byte to a
  test without a real partition node.
- **`crates/furus-core/src/pipeline/badblocks.rs`** — each pattern is
  now a full write pass, an explicit `ctx.device()?.flush()` barrier,
  then a full read/compare pass against a freshly filled expected
  buffer; cancellation is checked at the barrier as well as inside
  both loops.
- **`crates/furus-core/src/pipeline/decompress.rs`** — stdout is
  drained by a named reader thread into a bounded `sync_channel`
  (`READ_CHUNK` 64 KiB, `READ_SLOTS` 2); `read_cancellable` checks
  the flag at entry and before every `recv_timeout(10 ms)`, kills and
  reaps the child on a set flag and returns `CoreError::Cancelled`.
  `read` is now `#[cfg(test)]` and never-cancelled. `cancel`, `finish`
  and `Drop` all drain/join the reader thread so no pipe thread or
  zombie is leaked, and a spawn failure kills and waits the child.
- **`crates/furus-core/src/pipeline/write.rs`** —
  `Source::fill` takes the `cancelled` flag and the pipe arm calls
  `stream.read_cancellable`; `pump` passes the same flag on every
  chunk, so a stdout stall is interruptible from a real write, not
  just a unit test. Comments record the old cadence limitation.
- **`crates/furus-core/src/pipeline/tests.rs`** — added a
  `FlushTarget` that logs `write`/`flush`/`read` and a `FlushOpener`
  that calls `badblocks::run` directly, keeping wipe's own I/O out of
  the log; two new bad-blocks tests.

**No change to `crates/furus-core/src/fs/tool.rs`** (audit item:
trusted tool paths / shell quoting). Every tool family already builds
a `std::process::Command` from a `PathBuf` plus separate argv
(`Command::new(candidate).arg(flag)`): no shell, no `PATH` mutation,
hence no metacharacter surface to quote and no single trusted path to
pin — discovery from `PATH` is the documented design. Adding
constants or quoting would misrepresent the existing seam, so the
finding is recorded here as deliberately closed with no code change.

**No change to `furus-helper/src/process.rs`** (audit item:
cancellability / dead code). It already kills the process group,
waits, drains and joins on every path, so it is cancellable and
zombie-free. Its module-level `#![allow(dead_code)]` is *justified*,
not accidental: the supervised-process seam is complete but is only
wired by the writing executor, and the comment says to remove the
allow when that consumer arrives. Both decisions are documented here
rather than left as silent non-changes.

## Design decisions / gotchas

- **Persistence as a layout, not a flag.** The executor derives the
  data window and partition node from `Mkpart.layout`, so stamping
  `Persistence` there is the only way the 256 MiB ext4 tail exists on
  the medium. `layout_with_persistence` upgrades only `Single`;
  refusing the other combinations is preferable to a table that says
  one thing and `options` says another. The DOS-family refusal keeps
  persistence available for its intended Linux live-media use while
  refusing a request that cannot be honoured honestly.
- **Keep the caller's data type.** The data partition must match what
  `mkfs` writes (`0x0c` for FAT32, `0x83` for ext, `0x07` for
  exFAT); only the ext4 tail is inherently Linux. This was the
  root cause of the mislabelled FAT32 volume, and the planner tests
  pin both MBR and GPT types for all three filesystems.
- **Explicit cluster validation before writes.** A byte count is
  accepted only if it is a power of two in `512..=65536` and a whole
  number of sectors, because the BPB stores sectors-per-cluster.
  Keeping every other check shared with the tier path means an
  explicit value cannot skip the cluster-count law or 2 TiB ceiling;
  validation precedes the first byte written, so an illegal request
  leaves the volume untouched.
- **One pure UDF mapping.** Moving the logical→tool block decision
  out of mkfs lets a test pin 512/2048/4096 and every refusal
  without a device, and makes "no silent rounding" explicit.
- **Flush is a target capability.** The barrier calls
  `Target::flush`, so a real device may use its own cache-flush
  primitive; the fixture counts calls instead. Comparing a write
  before the cache drains is not a valid test of the medium.
- **Unique-byte accounting.** `BadReport::record` merges overlapping
  and adjacent ranges across passes; a defect seen twice is one bad
  sector, not two.
- **Bounded, cancellable stdout.** A blocking pipe read cannot be
  interrupted; a bounded channel with a 10 ms poll makes every wait
  a cancellation point. Both pipes are owned by threads that never
  hold the `Child`, so only the owner kills/reaps. `read()` remains
  only under `#[cfg(test)]` — a never-cancelled production wrapper
  would be dead code and would hide the new capability.
- **No unsafe site added**, so the crate's documented unsafe-site
  list is unchanged.

## Verification — exact gate results

All from the repo root on uncommitted source on top of `67b103d`,
every cargo command prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`. This slice's own earlier
gates (`cargo fmt --all`, `cargo check -p furus-core --all-targets`,
`cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`) were all
green before the two final gates below were run.

1. `cargo fmt --all` → **exit 0** (formatting applied).
2. `cargo check -p furus-core --all-targets` → **exit 0**, no warnings.
3. `cargo fmt --all -- --check` → **exit 0**, no output.
4. `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**,
   no warnings.
5. `cargo test --workspace` → **exit 0**, 30 result lines,
   **2131 passed / 0 failed / 29 ignored**. The `furus_core` unit
   binary (`unittests src/lib.rs`): **1429 passed / 0 failed /
   6 ignored**. All twelve new tests listed below appear as `ok`.
   Full log: `/tmp/opencode/s40-slice11-test.log`.
6. `git diff --check` → **exit 0**, no output.

Gates 1–4 were reported green by the implementing session earlier in
this slice and were not re-run in this final pass; gates 5–6 were run
here, on uncommitted source on top of `67b103d`.

## New tests

- `planner::tests::persistence_reserves_a_tail_partition_and_the_default_does_not`
- `planner::tests::build_refuses_persistence_on_layouts_that_own_the_tail`
- `planner::tests::build_refuses_persistence_with_dos_family_bootloaders`
- `part::plan::tests::persistence_data_type_follows_the_filesystem_and_only_the_tail_is_linux`
- `fs::fat32::geometry::tests::explicit_cluster_bytes_replace_the_tier_and_keep_the_same_law`
- `fs::fat32::geometry::tests::explicit_cluster_bytes_refuse_out_of_range_non_power_of_two_and_partial_sectors`
- `fs::fat32::format::tests::format_with_cluster_bytes_writes_the_requested_cluster_size`
- `fs::udf::tests::logical_block_size_maps_to_the_udf_block_size`
- `pipeline::mkfs::tests::fat32_mkfs_passes_the_cluster_bytes_to_the_formatter`
- `pipeline::tests::badblocks_flush_barrier_sits_between_each_write_and_read_pass`
- `pipeline::tests::badblocks_count_a_defect_seen_in_two_passes_once`
- `pipeline::decompress::tests::stalled_stdout_is_cancelled_from_inside_the_pull`

One existing test was strengthened, not renamed:
`part::plan::tests::persistence_tail_sits_before_the_backup_area`
now asserts the data partition follows the request while the tail
alone is pinned to Linux. The `SharedVolume`/`FatOpener`,
`FlushTarget`/`FlushOpener` and mkfs `Opener` fixtures are test-only
plumbing, not weakened assertions.

## Acceptance criteria — for the reviewer

- [ ] No commit, tag or push was made by coder (HEAD is still `67b103d`).
- [ ] The untracked `build/` directory was neither touched nor staged.
- [ ] `options.persistence` stamps `Layout::Persistence` on `Mkpart`
      and impossible combinations fail closed with `PlanError::Usage`.
- [ ] A persistence data partition keeps its caller `data_type` and
      only the ext4 tail is pinned to Linux, for both MBR and GPT.
- [ ] Explicit FAT32 cluster bytes are validated before any write and
      share every invariant with the tier path; mkfs forwards them.
- [ ] UDF's logical→block mapping is pure and refuses unknown sizes.
- [ ] Each bad-blocks pattern is write → flush → read and a repeated
      defect counts once.
- [ ] A decompressor stalled on stdout is cancelled inside the pull
      with `CoreError::Cancelled` and no orphan, and the real write
      loop passes its flag into the pull.
- [ ] `fs/tool.rs` and `furus-helper/src/process.rs` are unchanged and
      the reasons are recorded above.
- [ ] All gates are green with the recorded counts.
- [ ] `TECHNICAL.md`, `HANDOFF.md` §0 and this file describe the same
      slice.

## Risks / residual items for the reviewer

- No hardware, block device, loop node or root privileges were used.
  The FAT32/UDF/badblocks/persistence proofs are RAM/regular-file
  fixtures and synthetic seams: they pin geometry, partition type
  bytes, BPB values and pass ordering, but cannot prove a real loader
  accepts the partition type or that a real device's write cache
  needs the flush.
- The cancellation test uses a synthetic silent tool under
  `sh -c 'exec sleep 30'`, not a real decompressor stalled on a
  kernel pipe. It proves the 10 ms poll reaches the flag, kills and
  reaps the direct child; a tool that spawns a grandchild holding the
  pipe open would need the helper's process-group treatment, which
  `ToolStream` does not use.
- An explicit FAT32 cluster size is now accepted where the tier was
  previously forced; the representation rules are enforced, but no
  real FAT32 implementation was used to verify the resulting media.
- `for_logical_block_size` maps 4096-byte media to 2048-byte UDF
  blocks (the tool's largest value under the mandate); a device that
  requires 4096-byte UDF blocks is still refused.
- The `#[cfg(test)]`-only `read()` means non-test callers outside
  this crate cannot use the old blocking wrapper; the pipeline uses
  `read_cancellable`, which is the intended surface.

## Next slice (12/12)

Do **not** start without the main session's diagnosis and a single
command handoff. The remaining audit scope is GUI IPC cancellation
(`NameOwnerChanged`), `mount_summary` NVMe/SD/loop naming plus octal
unescape, zenity cancellation, clipboard child reaping, and the final
`TECHNICAL.md` + `HANDOFF-S40.md`. None of it was begun here.
