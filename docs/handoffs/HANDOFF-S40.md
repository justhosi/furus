# HANDOFF — S40 Security & Correctness Audit Remediation (FINAL)

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Final slice
(12/12) implemented and gate-verified; tree left **uncommitted** for the
reviewer (coder never commits). Nothing was pushed, tagged or published —
the user has not authorized publication of any S40 slice. `cargo` lives in
`~/.cargo/bin`; every command in this project is prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`. The untracked user-owned `build/`
directory was never touched.

This is the single final record for the whole remediation. The authoritative
per-slice records are `docs/handoffs/HANDOFF-S40-slice-1.md` …
`HANDOFF-S40-slice-11.md`; the consolidated technical decisions live in
`TECHNICAL.md` under `## S40 — Security & Correctness Audit Remediation`.

## 1. Original audit scope

The original audit produced **25 numbered findings plus 5 minor
observations**, fixed one at a time through the coder → reviewer loop. The
consolidated list below is grouped by the seven audit areas; the explicit
audit IDs that survive in the slice records (#2 and #24, from slice 3) are
called out in place. Every finding was closed either by a code change in one
of the twelve slices below or by a recorded deliberate no-change decision
(the two group-D items in slice 11).

### CLI / harness

1. **Unbounded plan load.** `cmd_write` read `--plan` with no size cap, so
   `--plan /dev/zero` could grow a buffer until OOM. Capped at 1 MiB + 1
   byte in `preflight::load_plan` (slice 2).
2. **No plan semantic validation.** Nothing checked that exactly one
   trailing `Step::Finalize` exists, that every `Mkfs.filesystem` matches
   `options.filesystem`, or that labels / WUE username and locale are
   valid. Added to `preflight::check_plan` (slice 2).
3. **No image verification before a destructive write.** Existence,
   regular-file type, exact size and a cancellable streaming SHA-256
   against the sealed digest were missing. Added to `preflight::check_image`
   (slice 2).
4. **No live-device identity / safety gate.** A sealed plan could wipe `/`,
   a mounted disk, swap, a holder, a read-only or too-small disk, an
   unconfirmed fixed disk or a renumbered `/dev/sdX`. Added bounded
   `/dev/<name>` spelling, real-block-device `lstat`, sysfs discovery with
   exact serial / one-sector capacity, fresh mount+swap tables and strict
   `judge` before `DeviceOpener` exists (slice 2).

### Packaging / CI

5. **(original audit #2) libwim silently unbound in every official build.**
   `wimlib-sys/build.rs` gracefully compiled an unbound facade when
   `libwim` was absent; CI and release workflows never installed
   `libwim-dev`, so WIM/ESD apply and split paths were dead in shipped
   binaries, while deb/rpm/arch manifests declared wimlib as
   `Recommends`/`optdepends` even though it is linked at build time.
   Fixed by installing `libwim-dev` in both workflows, the opt-in
   `WIMLIB_SYS_REQUIRE_LINKED=1` gate, and promoting wimlib to a hard
   `Depends`/`Requires`/`depends` runtime dependency (slice 3).

### Bootloader

6. **BIOS GRUB2 / GRUB4DOS silently corrupted GPT disks.** No
   scheme-vs-bootloader guard existed; both bootloaders stamped post-MBR
   boot code over a GPT. Fixed by a shared `gap_end` MBR-only gate, a
   `PlanError::Usage` in `planner::build` and a matching helper
   `check_steps` refusal (slice 4).
7. **Persistence layout not stamped into the partition table.** The 256 MiB
   ext4 tail existed only in the plan, not on the medium. Fixed by stamping
   `Layout::Persistence` on the `Mkpart` step, keeping the data partition's
   caller `data_type`, and failing closed on impossible combinations
   (ESP/MSR layouts, FAT32-only DOS bootloaders) (slice 11, group A).
8. **Unvalidated explicit filesystem geometry.** An explicit FAT32
   `--cluster-bytes` was not checked before any write, and UDF's
   logical→block mapping was not pure. Fixed with shared validation before
   write, mkfs forwarding and a pure UDF mapping (slice 11, group B).

### Registry / WIM

9. **Registry `ri` subkey lists were not flattened.** Multi-level index
   lists on read and write were mishandled; hostile lists (cycles, deep
   nesting, forged counts, non-list targets) could escape. Fixed by
   flattening on read and write with fail-closed `CoreError::invalid`
   (slice 5).
10. **Registry `lh` lists used the wrong hash.** They reused the `lf`
    first-four-bytes word instead of their own multiply-by-37 hash. Fixed
    (slice 5).
11. **Registry name lookup / sorting were not case-insensitive.** Fixed
    with one shared case-insensitive comparator (slice 5).
12. **(original audit #24) Invalid WIM image index could apply every image.**
    `Wim::extract_image` cast `image: u32` straight to `c_int` (`0` →
    `WIMLIB_NO_IMAGE`, `u32::MAX` → `-1` = `WIMLIB_ALL_IMAGES`). Fixed with
    index validation (slice 3).
13. **WIM split had no intra-partition progress or cancellation.**
    `split_trampoline` ignored `WIMLIB_PROGRESS_MSG_WRITE_STREAMS` (12).
    Fixed with intra-part `done`/`total` progress and abort (slice 3).
14. **Oversized FAT32 `sources/install.wim` broke the copy walk.** Fixed by
    splitting with wimlib before the copy walk (slice 6).
15. **Architecture detection was brittle.** Fixed by detecting from the
    image's EFI loader file name with an explicit amd64 fallback, and
    matching `EFI/Boot` case-insensitively (slice 6).

### Copy

16. **Whole-disk `O_EXCL` handle held across a copy mount (`EBUSY`).**
    `run_copy` mounted while the format step's cached exclusive handle was
    still open. Fixed by `ctx.release_device()?` between source
    construction and the mount, with the ordering pinned by tests (slice 1).
17. **FreeDOS paid for an image tree it never reads.** `BootloaderMode::Freedos`
    went through shared image-tree setup and failed without a readable
    tree. Fixed by short-circuiting to `run_freedos` after the kind/FAT32
    gates (slice 1).
18. **Symlinks failed on FAT32/exFAT.** `symlink(2)` errors were not
    classified; an inside link that could not be recreated left an
    unusable entry. Fixed by raw-errno classification (`EPERM`,
    `EOPNOTSUPP`/`ENOTSUP`, `ENOSYS`) and a dereference-and-copy-as-regular-
    file fallback with an honest warning (slice 7).
19. **Windows destinations followed untrusted symlinks.** The BCD template,
    SYSTEM hive, Panther/unattend, WUE and `_EX` loader destinations were
    not guarded. Fixed with a shared symlink-free ancestor-chain helper
    (slice 6).
20. **Reserved device names accepted as WUE usernames.** `wue::validate_username`
    now rejects the numbered COM/LPT devices and console aliases (slice 6).
21. **Bad-blocks passes merged defects and compared before the write cache
    drained.** Fixed by making each pattern write → flush → read, counting
    duplicate defects once, and merging overlapping/adjacent ranges across
    passes (slice 11, group C).
22. **Decompression was uncancellable inside a blocking stdout wait.** A
    stalled tool could not be interrupted and left a child alive. Fixed by
    a bounded channel reader and `read_cancellable` checked before every
    `recv_timeout(10 ms)`, with the real `pump` flag wired into every
    `Source::fill` pull (slice 11, group D).

### Linux I/O

23. **Linux mount / watch / wipe correctness (eight related bugs).** Raw
    mountpoint identity for unmount syscalls; `/proc/thread-self/mountinfo`
    with a narrow fallback; one shared deepest-first `unmount_order`
    (stacked mounts deduped); fail-closed Btrfs/by-uuid source resolution;
    unpredictable `0o700` copy-mount directories; a bounded cancellable
    wait for `/dev/<part>`; `p<N>` partition numbers on NVMe/mmc/loop; and
    `NETLINK_KOBJECT_UEVENT` uevents replacing inotify on sysfs with a pure
    parse seam and a 2 s poll fallback (slice 8).
24. **O_DIRECT and buffer alignment defects (four related bugs).** The
    final partial block was clamped to the device extent and bounced
    through a sector-aligned tail window; `zero_range` bounces through the
    same aligned window; the bulk buffer became a safe over-allocated
    4096-aligned 256 KiB `AlignedBuf`; and `DeviceOpener` gained exact
    planner-derived `writable_data_ranges()` while its `Opener::data_ranges`
    trait impl keeps answering the *image file's* hole map (slice 10).

### Helper / IPC

25. **Helper and GUI IPC hardening (five related bugs in slice 9 plus five
    in slice 12).** Slice 9: race-free single-session `flock` on one
    persistent fd (no unlink/recreate of a live lock inode); image
    `O_NOFOLLOW` open with the digest hashing that fd plus additive
    `msdos_dir` path-shape rules; helper-side `Mkfs.filesystem`
    consistency as defence in depth; a 1 MiB D-Bus plan cap before
    parse/claim with synchronous `Claim` release on `Opening::Failed`; and
    removal of the dead `RunArgs` payload on `Action::Serve`. Slice 12:
    pkexec early cancellation while `start` waits on polkit; D-Bus
    `NameOwnerChanged` fail-closed session ownership; `mount_summary`
    partition naming and kernel-escape decoding; zenity/kdialog Cancel
    classification; and clipboard child reaping (see §4 below).

### Minor observations (5)

- **M1 — trusted tool paths / shell quoting (`fs/tool.rs`).** No change:
  every tool family already builds a `std::process::Command` from a
  `PathBuf` plus separate argv — no shell, no `PATH` mutation, hence no
  metacharacter surface and no single trusted path to pin. Recorded as
  deliberately closed (slice 11).
- **M2 — cancellability / dead code (`furus-helper/src/process.rs`).** No
  change: it already kills the process group, waits, drains and joins on
  every path, and its `#![allow(dead_code)]` is *justified* (the supervised
  seam is complete but only wired by the writing executor). Recorded, not
  silently skipped (slice 11).
- **M3 — Btrfs/by-uuid alias resolution ambiguity.** A `0:N` anonymous
  superblock minor cannot be proven from a synthetic table; a coincidental
  minor collision could still resolve an alias (slice 8 residual).
- **M4 — misleading picker status note.** The legacy fallback reported a
  user-dismissed zenity/kdialog Cancel as "no picker found"; fixed by a
  pure `classify_legacy_output(exit_code, stdout)` seam (slice 12).
- **M5 — control characters in the mount summary.** Kernel-escaped `\040`
  and `\134` fields were shown raw; fixed by `unescape_mount_field`, while
  `\011`/`\012` and unknown escapes stay verbatim so a one-line UI status
  never receives control characters (slice 12).

## 2. Slices and commits

| # | Commit | Scope |
|---|--------|-------|
| 1/12 | `34f73ea` | Whole-disk release before copy mount (`EBUSY`); FreeDOS short-circuit before image-tree setup. |
| 2/12 | `fbde481` | Fail-closed `furus write --plan` pre-flight gates: size, semantics, digest, live device identity, safety verdict. |
| 3/12 | `52904e5` | Require libwim in CI/packages; validate image index; report intra-partition split progress. |
| 4/12 | `4feda95` | Refuse BIOS GRUB2/GRUB4DOS on GPT disks (MBR-only gate). |
| 5/12 | `d112ff1` | Registry `ri` subkey lists, `lh` hashes and case-insensitive key names. |
| 6/12 | `610059d` | Windows path hardening via a symlink-free ancestor chain; split oversized FAT32 WIMs; detect image architecture; reject reserved device names in usernames. |
| 7/12 | `9fc7445` | Fall back to copying symlinks as files on filesystems without symlink support, with an honest warning. |
| 8/12 | `39e2ee3` | Linux mount identity, one shared deepest-first unmount order, fail-closed source resolution, unpredictable copy-mount modes, bounded partition wait, `p<N>` partition numbers, uevent watch. |
| 9/12 | `9db427f` | Helper single-session `flock`, `O_NOFOLLOW` image open with digest, helper-side filesystem consistency, 1 MiB plan cap and claim cleanup. |
| 10/12 | `67b103d` | Clamp the O_DIRECT tail to the device extent, zero through an aligned bounce window, use a 4096-aligned `AlignedBuf`, expose planner-derived writable data ranges. |
| 11/12 | `1d766c5` | Stamp persistence into the partition table and refuse impossible layouts; validate explicit cluster/UDF block sizes; separate bad-blocks passes and merge defects; make decompression cancellable inside stdout waits. |
| 12/12 | **uncommitted** | pkexec early cancellation, D-Bus `NameOwnerChanged`, `mount_summary` partition naming/octal decoding, zenity Cancel classification, clipboard child reaping; final docs and gates. Awaits reviewer commit. |

## 3. Final verification

Run on the final Slice 12 tree with `export PATH="$HOME/.cargo/bin:$PATH"`;
all four gates exited 0:

- `cargo fmt --all -- --check` — exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings` — exit 0.
- `cargo test --workspace` — exit 0: **2141 passed / 0 failed / 29
  ignored** across 30 result lines.
- `git diff --check` — exit 0.

No unsafe site was added in Slice 12; `furus-gui` keeps
`#![forbid(unsafe_code)]`. The IPC proofs use stub executables and a fake
D-Bus signal, not a real polkit prompt or a bus-activated helper; the mount
facts test a synthetic mount table, not this host's live `/proc`. No device,
root, display or network was used.

## 4. Slice 12 fix 3 — handover discrepancy resolved

`mount_summary` partition naming and octal unescaping (`crates/furus-gui/src/
main.rs`) was reported in earlier handoffs as already landed. Inspection of
the tree during Slice 12 showed the original digit-only, unescaped
implementation still present. It was implemented in **this** slice so the
slice is complete: `mount_source_matches` now accepts `p<N>` suffixes
(`nvme0n1p1`, `mmcblk0p1`, `loop0p1`) as well as plain digits (`sdb1`) and
refuses a bare-digit match when the disk name already ends in a digit so
`nvme0n2` is not mistaken for a partition of `nvme0n1`;
`unescape_mount_field` decodes `\040` and `\134` while leaving `\011`,
`\012` and unknown escapes verbatim. The pure `mount_summary_from_table`
seam is what the tests drive; the public function still reads
`/proc/self/mounts` and reports "mount state unknown" when the read fails.

## 5. Residual risks across the project

- **No real block device, root or hardware tests.** All proofs use fixtures
  and RAM sinks, so they pin geometry, type bytes and pass ordering but
  cannot prove a real loader accepts a partition type or that a real
  device's write cache needs a flush.
- **TOCTOU window between digest and write.** The image and device node are
  reopened by the pipeline after the CLI/helper gates; a swap between the
  digest check and the open is not eliminated.
- **Seam-injected errno / netlink / datagram coverage.** Symlink errno
  classification, uevent parsing and legacy picker exit codes are tested
  through injected seams, not a real failing filesystem, a live netlink
  socket or an actual dialog.
- **Model quota / fallback churn during remediation.** Provider rate limits
  forced model fallback switches, so review depth varied across slices;
  every slice still passed the coder → reviewer loop and the full gates.
- **Timing tests on CI.** Cancellation polling, bounded partition waits and
  uevent fallbacks use short real delays; they are deterministic here but
  may be flaky on a heavily loaded CI runner.

## 6. Status / next step

Slice 12 is **complete, implemented and gate-verified**, and the S40
remediation is **complete pending the final reviewer review and commit of
the uncommitted Slice 12 tree**. Do **not** push, tag or invoke `publisher`:
the user has not authorized publication of any S40 slice. The next action
belongs to the reviewer: audit the Slice 12 diff, commit it, then update
`docs/handoffs/HANDOFF.md` §0 from "awaiting commit" to committed once the
hash exists. There is no Slice 13.
