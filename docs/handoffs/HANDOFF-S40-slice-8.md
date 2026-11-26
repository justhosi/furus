# S40 slice 8/12 — Linux mount/watch/wipe correctness fixes — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. `HEAD` is
`9fc7445` (slice 7/12); slices 1–7 are committed. This slice is
**implemented and gate-verified but NOT committed** — the reviewer
audits and commits it. Nothing may be pushed or tagged without explicit
user permission. `cargo` lives in `~/.cargo/bin`; every command below
was prefixed with `export PATH="$HOME/.cargo/bin:$PATH"`. The untracked
`build/` directory is the user's and was never staged or touched.

Tag for this work: **Slice 8/12**. Next up: **Slice 9/12** — helper
`flock` race, image TOCTOU / `msdos_dir`, mkfs/filesystem mismatch,
D-Bus plan cap + claim release, and unused `RunArgs`. Do not start it
here; wait for the main session's diagnosis and a single command
handoff.

## Root causes

Eight related platform bugs found in the S40 audit. They share one
theme: a syscall identity must be the *kernel's* value, never a
display-sanitised copy, a different thread's view, or a guessed
spelling — and every wait must be bounded and cancellable.

1. **Display-sanitised strings used as syscall targets.** `MountEntry`
   had one `mountpoint` field that was octal-unescaped *and* passed
   through `device_text` for report safety. Every host-unmount path then
   fed that sanitised string to `umount2`. For bind/stacked mounts and
   mountpoints containing characters the sanitiser rewrites, the syscall
   named a *different inode* (or none), so the mount stayed behind.
2. **Wrong-namespace mount table.** Unmount paths read
   `/proc/self/mountinfo`, which resolves to the thread-group *leader*.
   The privileged helper runs its workers on their own threads; a thread
   that unshared its mount namespace could therefore list and release
   mounts from the leader's namespace instead of its own.
3. **No release order, stacked mounts swept twice.** Each unmount site
   walked the table in file order. A parent listed before its child
   stayed busy, and a path mounted twice was attempted twice. The helper
   and the two in-crate sites each carried their own copy of the
   deepest-first sort, so the policy could drift.
4. **Mount `source` trusted as a device identity.** The adapter's
   stale-mount sweep string-matched the mount source against
   `/dev/<disk>`. Btrfs' anonymous-superblock `0:N` spelling and
   `/dev/disk/by-*` aliases were missed, while a hostile `LABEL=…` or
   nested path could be mistaken for a device node — a wrong guess here
   unmounts an unrelated filesystem.
5. **Predictable mount directory.** The copy-mount directory was
   `furus-mount-<pid>-<counter>`: a local attacker could pre-create or
   symlink the *next* name, and `mount` would land on the attacker's
   directory. The directory was also created with the process umask, so
   other users could get inside it.
6. **Race between sysfs and `/dev`.** After a partition-table rewrite,
   sysfs advertises the partition before udev has created `/dev/<part>`.
   The adapter returned `/dev/<name>` unconditionally, so an external
   formatter or mount could race a missing node.
7. **`p<N>` partitions carried no number.** `sysfs::partition_number`
   deliberately returned `None` for the `p`-suffixed kernel spellings
   (`nvme0n1p1`, `mmcblk0p1`, `loop0p1`) because the split looked
   ambiguous. Real partition targeting on NVMe/mmc/loop devices was
   broken; the ambiguity is not real when the disk name is known.
8. **inotify on sysfs for hotplug.** `DeviceWatcher` attached inotify
   watches to `<sysfs>/class/block` and every device directory. sysfs is
   generated, so attribute rewrites arrived as CREATE/ATTRIB/MODIFY
   noise; inotify is not recursive, so the watch set needed a re-attach
   on every scan. Hotplug was inferred from filesystem churn instead of
   the kernel's own event.

## What changed, file by file

- **`crates/furus-linux/src/mounts.rs`** — `MountEntry` gained
  `mountpoint_raw`: the kernel path with only the four documented octal
  escapes (`\040`, `\011`, `\012`, `\134`) decoded and no `device_text`
  rewriting, plus `unmount_path()` returning it as a `Path`. `mountpoint`
  stays the sanitised, log-only twin. Added
  `MountTable::read_thread_mountinfo(thread_path, fallback_path)`: reads
  `/proc/thread-self/mountinfo` first, falls back to `/proc/self/mountinfo`
  only when the thread path is `NotFound`/`NotADirectory`; an existing
  but corrupt thread table is never hidden. Added the shared
  `unmount_order<I: IntoIterator<Item = String>>` and private
  `path_depth` (boundary-aware component count): dedupe by exact kernel
  path, then depth descending, byte length descending, lexicographic.
- **`crates/furus-helper/src/unmount.rs`** — `collect_mountpoints` now
  calls `furus_linux::mounts::unmount_order` over `mountpoint_raw` and
  dropped its private `BTreeSet` + `path_depth`. Protection checks and
  every log/error line go through `device_text` on a `reported` twin;
  the syscall still names the raw path.
- **`crates/furus-linux/src/adapter.rs`** — new fail-closed
  `kernel_device_name` resolves `/dev/<plain>`, `/dev/disk/by-*`
  (canonicalised and confined under an injectable `/dev` root) and
  btrfs' `0:N` through `/dev/block/<major>:N` to one plain device
  name; `source_belongs_to_disk` and `stale_mounts_for` use it and return
  raw mountpoints ordered by `unmount_order`. `release_stale_mounts`
  unmounts the raw path and sanitises only the error. For `0:N` the
  mount's own `(0, N)` devnum cannot name an alias, so the busy-open path
  reads the target disk's real devnum from sysfs and threads it through
  `stale_mounts_for`: the real major plus the source's minor select the
  alias. Added injectable
  `stale_mount_table`, `Backend::File`'s `dev_root`, and
  `DeviceOpener::new_in`; `partition()` and `esp()` now call
  `wait_for_partition_device` on the target and ESP nodes before
  returning their paths.
- **`crates/furus-linux/src/mount/partition.rs`** — `fresh_mount_dir_in`
  (the seam behind `fresh_mount_dir`) creates
  `furus-mount-<pid>-<v4-uuid>-<counter>` via
  `DirBuilder::new().mode(0o700).create` — `create`, never
  `create_dir_all` — retrying `AlreadyExists` within
  `MAX_MOUNT_DIR_ATTEMPTS`. `release_existing_mounts` uses
  `MountEntry::unmount_path()` and `unmount_order`, sanitising only error
  reports. `mount_with_mountinfo` (behind `mount`) reads the thread-self
  table with the documented fallback.
- **`crates/furus-linux/src/wipe.rs`** — added public
  `wait_for_partition_device(dev_root, name, timeout, interval,
  cancelled)`: rejects non-plain names, checks before the first sleep,
  probes cancellation each iteration (`CoreError::Cancelled`), and
  returns a clear `CoreError::InvalidInput` naming the node and budget
  on timeout.
- **`crates/furus-linux/src/sysfs.rs`** — `partition_number` parses both
  plain digits and `p`-prefixed digits into `Some(Some(n))`; junk,
  overflow and non-partition suffix names still return `None`.
  `p_suffixed_partitions_are_listed_with_numbers` replaces the old
  "without numbers" test.
- **`crates/furus-linux/src/watch.rs`** — replaced inotify with one
  `NETLINK_KOBJECT_UEVENT` datagram socket opened and bound through
  rustix (`socket_with`, `bind`, `SocketAddrNetlink`, `CLOEXEC |
  NONBLOCK`, group 1) — no `libc` shim, no unsafe site. Added the pure
  `parse_uevent` seam: NUL-terminated datagram, `add`/`remove`/`change`
  header, `SUBSYSTEM=block`, `None` for other subsystems, bad UTF-8,
  missing terminators, empty devpath or a buffer-filling datagram.
  `drain` calls `recv` with `RecvFlags::TRUNC` so `wire_len` is the real
  datagram length and only `received < wire_len` means clipping; a
  regression test feeds bytes through a `UnixDatagram` pair into `drain`.
  `wait`/`wait_with` are bounded by the caller's timeout, slice the
  poll at `POLL_SLICE`, probe cancellation between slices, drain at most
  `MAX_DATAGRAMS` per readable burst, and fail closed on unexpected
  poll/recv/discovery errors. A 2 s snapshot poll remains for hosts that
  deny the socket (`uses_poll_fallback()` reports that state).
- **`crates/furus-linux/src/signal.rs`** — added pure `sigint_cancelled()`
  atomic-bit probe so the bounded device wait can be cancelled without
  installing a handler.
- **`crates/furus-linux/src/lib.rs`** — module/unsafe-policy docs updated
  for the netlink watcher (still two documented unsafe sites; netlink
  adds none).
- **`crates/furus-linux/Cargo.toml` / `Cargo.lock`** — rustix `net`
  feature and the workspace `uuid` dependency added to `furus-linux`.
- **`TECHNICAL.md`** — new `### Slice 8/12` section with the eight root
  causes, the shared-contract decisions and the honest test limits.
- **`docs/handoffs/HANDOFF.md`** — §0 now records slice 8/12 as current,
  slice 7/12 as previous (`9fc7445`) and slice 9/12 as next.
- **`docs/handoffs/HANDOFF-S40-slice-8.md`** (this file) — the record.

## Design decisions / gotchas

- **One shared `unmount_order` contract.** Dedupe by the exact kernel
  path, then depth descending (boundary aware: `/media/a/b` is deeper
  than `/media/ab`), byte length descending, lexicographic. The helper,
  the adapter's stale-mount release and the copy-mount pre-release all
  call the same function in `furus-linux`, so stacked mounts are
  released once and a child always precedes its parent. A single test in
  `mounts.rs` pins the order for all three callers.
- **Raw mountpoint identity.** `mountpoint_raw` is the untrusted syscall
  target (only the four documented octal escapes decoded); `mountpoint`
  is the sanitised log twin. No production log prints a raw path. The
  helper checks the protected-prefix list on both the raw and reported
  spellings so an escaped `..`-style path cannot slip past protection.
- **Thread-self mountinfo with a narrow fallback.** `/proc/thread-self`
  is authoritative; `/proc/self` is used only when the thread-specific
  file is entirely absent (`NotFound`/`NotADirectory`). An existing but
  corrupt thread table is an error, never a reason to fall back — doing
  so could hide a namespace mismatch. Both paths are injectable.
- **Netlink instead of inotify.** The kernel's uevent multicast is the
  authoritative "a block device changed" signal: one socket, no watch
  set to maintain, no sysfs-inotify semantics to second-guess. A pure
  `parse_uevent` seam keeps untrusted kernel bytes out of the decision;
  hosts that deny the socket degrade to the 2 s snapshot poll, never to
  a broken watcher.
- **`p<N>` partition numbers.** The `p` is a separator when the disk
  name ends in a digit, not part of the number. Parsing both spellings
  into `Some(Some(n))` fixes NVMe/mmc/loop targeting; overflow and junk
  still return `None` rather than inventing a number.
- **Bounded device wait.** The first `/dev/<part>` check precedes any
  sleep; cancellation is observed before each check; timeout is exact
  and names the missing node. `name` must be one plain path component,
  so a hostile kernel name cannot escape the injected `/dev` root.
- **Unpredictable `0o700` mount dir.** The v4 uuid suffix is the
  security boundary (unpredictable name); `0o700` keeps other users out
  even if a crashed run left a directory behind. `create` (not
  `create_dir_all`) keeps a missing temp root an error instead of
  rebuilding it; the pid/counter remain only as diagnostics.
- **Fail closed on source resolution.** `kernel_device_name` returns
  `None` for `LABEL=…`, nested paths, escaping symlinks and anything that
  is not exactly one plain component under `/dev`. Leaving an unknown
  mount alone is safer than guessing and unmounting an unrelated FS.
- **The two clippy fixes.** `watch.rs` collapsed
  `if woke { if let Some(fresh) = … }` into a let-chain
  (`if woke && let Some(fresh) = self.rescan()?`), preserving
  short-circuit (no rescan when not woken); the `mounts.rs` test dropped
  the explicit `.into_iter()` on the array passed to `unmount_order`.
  `cargo clippy --workspace --all-targets -- -D warnings` is clean.

## Verification — exact gate results

All from the repo root on top of committed slices 1–7 (`9fc7445`).
`PATH` was prefixed as above for every cargo command.

1. `cargo check -p furus-linux --all-targets` → **exit 0**;
   `Finished \`dev\` profile [unoptimized + debuginfo] target(s) in 1.08s`.
2. `cargo check -p furus-helper` → **exit 0**;
   `Finished \`dev\` profile [unoptimized + debuginfo] target(s) in 1.50s`.
3. `cargo fmt --all -- --check` → **exit 0**, no output (`cargo fmt
   --all` was applied first and re-applied after the two clippy edits).
4. `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**,
   no warnings; `Finished \`dev\` profile [unoptimized + debuginfo]
   target(s) in 3.78s`.
5. `cargo test --workspace` → **exit 0**, 30 result lines, **2101
   passed / 0 failed / 29 ignored** (slice-7 floor: 2085 passed; net +16
   = 22 new test functions minus 6 renamed/removed). Relevant crates:
   `furus_core` 1417 passed / 0 failed / 6 ignored; `furus_linux` lib
   **160 passed / 0 failed / 0 ignored**; `furus_helper` main **148
   passed / 0 failed / 3 ignored**; `furus_gui` lib 117 passed / 0
   failed; all integration/doc-test suites green.
6. `git diff --check` → **exit 0**, no output.

All six gates were run at the end for one consistent result set.
Development-only targeted runs also passed: `cargo test -p furus-helper`
(148 passed / 0 failed / 3 ignored) and `cargo test -p furus-linux --lib`
(160 passed / 0 failed).

New test functions (22 added in the original slice, plus 2 in the
review round below; the 6 removed names were renamed/merged, hence the
net +18 in the workspace total):

- `unmount::tests::shared_ordering_decodes_octal_path_dedupes_stacks_and_sanitises_logs`
  (replaces `path_depth_counts_boundary_aware_components`)
- `adapter::tests::stale_mount_table_prefers_the_thread_namespace`
- `adapter::tests::stale_mounts_unmount_the_raw_path_deepest_first`
- `adapter::tests::btrfs_anonymous_superblock_resolves_through_the_block_alias`
  (pure resolver seam; production wiring is pinned by the next test)
- `adapter::tests::btrfs_mount_uses_the_disks_real_devnum_in_production`
- `adapter::tests::by_uuid_symlinks_resolve_to_one_component_under_dev`
- `adapter::tests::unknown_mount_source_spellings_fail_closed`
- `mount::partition::tests::fresh_mount_dir_in_retries_a_collision_and_sets_0700`
- `mount::partition::tests::fresh_mount_dir_in_gives_up_after_the_attempt_budget`
- `mount::partition::tests::mount_uses_the_thread_table_and_falls_back_only_when_it_is_absent`
- `mount::partition::tests::pre_mount_release_uses_the_raw_mountpoint_and_deepest_first_order`
- `mounts::tests::thread_self_mountinfo_is_preferred_and_falls_back_only_when_absent`
- `mounts::tests::unmount_order_deduplicates_and_orders_children_before_parents`
- `sysfs::tests::partition_number_parses_both_kernel_spellings`
- `sysfs::tests::p_suffixed_partitions_are_listed_with_numbers` (replaces
  `p_suffixed_partitions_are_listed_without_numbers`)
- `watch::tests::uevent_datagrams_yield_add_remove_and_change`
- `watch::tests::uevents_from_other_subsystems_are_ignored`
- `watch::tests::malformed_uevent_datagrams_fail_closed`
- `watch::tests::drain_reports_uevents_received_from_a_datagram_socket`
- `watch::tests::wait_cancels_before_and_during_a_block`
- `wipe::tests::a_preseeded_device_node_answers_without_sleeping`
- `wipe::tests::a_missing_device_node_times_out_with_a_clear_error`
- `wipe::tests::device_node_wait_honours_cancellation_without_sleeping`
- `wipe::tests::device_node_wait_refuses_names_that_escape_the_dev_root`

`git status --short` showed the twelve intended modified files
(`Cargo.lock`, `TECHNICAL.md`, `crates/furus-helper/src/unmount.rs`,
`crates/furus-linux/Cargo.toml` and the eight `crates/furus-linux/src/`
files) plus the new handoff document and the updated `HANDOFF.md`,
alongside the pre-existing untracked, user-owned `build/` directory. No
commit, push or tag was performed.

## Acceptance criteria — for the reviewer

- [x] Syscall targets use `mountpoint_raw` (octal escapes decoded, no
      `device_text` rewriting) while every log/error uses the sanitised
      twin; a `\011` tab test proves both at once.
- [x] All three host-unmount paths (helper, adapter stale release,
      copy-mount pre-release) read the thread-self mount table with the
      narrow fallback and share one `unmount_order` policy.
- [x] A corrupt thread table is never masked by the fallback; stacked
      mounts are deduped and children are released before parents.
- [x] Btrfs `0:N` and `/dev/disk/by-*` sources resolve to one confined
      plain device name; `LABEL=…`, nested paths and escaping symlinks
      fail closed.
- [x] Copy-mount dirs are unpredictable (v4 uuid) and created `0o700`
      with `create`, bounded retries on collision.
- [x] The adapter waits for `/dev/<part>` and `/dev/<esp>` with a bounded,
      cancellable poll and a clear timeout error; unsafe names are
      refused.
- [x] `p<N>` partitions carry their real numbers on NVMe/mmc/loop.
- [x] The watcher subscribes to uevents via rustix netlink, parses
      datagrams in a pure tested seam, is bounded/cancellable and fails
      closed; a denied socket degrades to the 2 s poll.
- [x] `TECHNICAL.md` and both handoff documents updated; all six gates
      green; no unsafe site or `libc` shim added for netlink.
- [ ] Reviewer sign-off; commit by reviewer when clean.
- [ ] Slice 9/12 scope/diagnosis from the main session; explicit user
      permission before any publication.

## Risks / residual items for the reviewer

- **No real netlink socket, block device or root in tests.** Datagrams,
  mount tables, sysfs trees and `/dev` nodes are injected fixtures. Real
  bytes now go through `recv` into `drain` via a `UnixDatagram` pair
  (`drain_reports_uevents_received_from_a_datagram_socket`), so the
  `RecvFlags::TRUNC` truncation regression is covered; the pure seam
  tests alone were not. The netlink socket open/bind and live multicast
  reception are *still* not exercised: `wait_cancels_before_and_during_a_block`
  uses a `UnixStream` stand-in for the fd. On a host where
  `NETLINK_KOBJECT_UEVENT` requires privileges, the watcher silently
  uses the 2 s poll fallback (`uses_poll_fallback()` reports it) — that
  behaviour is tested, but the fast path on real hardware is not.
- **Btrfs `0:N` is verified with fixtures, not real hardware.** The
  production path now reads the disk's sysfs `dev` attribute and uses its
  major with the source's minor to find a `/dev/block/<major>:N` alias.
  The wiring test uses a scratch sysfs tree and a symlink alias. A
  multi-device btrfs, or a `0:N` whose minor is an anonymous superblock
  number rather than a real block-device minor, cannot be proven from
  the mount table and is left in place when no alias exists; a
  coincidental minor collision can still resolve an alias and unmount
  it. If the anonymous superblock number `N` happens to equal a real
  partition minor on the target disk, `/dev/block/<real major>:N`
  exists and `kernel_device_name` resolves it, so the mount is
  unmounted even though the `0:N` was not a real device.
- **Runtime may need privileges.** The mount unmounts, namespace
  isolation and loop-device integration tests are `#[ignore]`d (they
  need root/CAP_SYS_ADMIN and a loop device); production unmount and
  mount still require the helper's privileges. Reviewer should confirm
  the raw-path syscall change against a real stacked/bind mount if a
  privileged environment is available.
- **Bounded drain.** `DeviceWatcher::wait` drains at most
  `MAX_DATAGRAMS` (256) datagrams per readable burst; the remainder stay
  queued for the next `wait`. This is deliberate — a flood cannot starve
  cancellation — but an event burst larger than 256 may delay a rescan
  by one extra wait cycle.
- **Timing-based tests.** `wait_cancels_before_and_during_a_block` and
  the device-wait tests use short sleeps (25–50 ms) and generous outer
  bounds; they passed here but could flake on a heavily loaded CI host.
  The generous bounds were chosen to keep that risk low.
- **`device_text` on the helper's protection check.** Checking both the
  raw and reported spellings can only widen protection, but the reviewer
  should confirm no protected-prefix bypass exists for an escaped path
  that decodes differently.

## Review round-1 fixes (still uncommitted, same slice)

- **BLOCKER — netlink `drain` discarded every datagram.** `recv` used
  `RecvFlags::empty()`, for which rustix reports
  `(min(buffer, wire), wire)` with both values equal for every datagram.
  The `received >= wire_len` guard therefore skipped all uevents, so
  `poll_netlink` always returned false and a block hotplug never woke
  `wait`. Fixed by passing `RecvFlags::TRUNC` (rustix then returns the
  real datagram length as the second value) and inverting the guard to
  `received < wire_len || received >= buffer.len()`. Added
  `drain_reports_uevents_received_from_a_datagram_socket`, which sends
  bytes through a `UnixDatagram` pair and asserts `drain` sees an
  interesting block uevent but not a `usb` one.
- **SHOULD-FIX — btrfs `0:N` resolver was unreachable in production.**
  `stale_mounts_for` supplied the mount's own `(0, N)` devnum, which
  resolves `block/0:N` and never finds an alias. Fixed by reading the
  target disk's real devnum from its sysfs `dev` attribute in the
  busy-open path and threading it through `release_stale_mounts` /
  `stale_mounts_for` into `kernel_device_name`, which now builds the
  alias from that real major and the minor in the `0:N` source. A
  missing sysfs devnum leaves the mount alone. Added
  `btrfs_mount_uses_the_disks_real_devnum_in_production`, which drives
  the production seam with a mount devnum of `(0, 33)` and proves only
  the entry with a real `/dev/block/8:33` alias is released. The old
  `btrfs_anonymous_superblock_resolves_through_the_block_alias` is
  now explicitly labelled a pure resolver-seam test.

`TECHNICAL.md` (items 4 and 8, plus the honest-limits paragraph) and
this handoff were updated so neither claims the netlink fast path or the
btrfs wiring was hardware-verified.

Review-round gate results (all with `export PATH="$HOME/.cargo/bin:$PATH"`,
from the repo root, exit 0 unless noted):

1. `cargo check -p furus-linux --all-targets` → exit 0.
2. `cargo check -p furus-helper` → exit 0.
3. `cargo fmt --all -- --check` → exit 0 after the three formatting
   fixes; the first run reported three diffs and exit 1.
4. `cargo clippy --workspace --all-targets -- -D warnings` → exit 0,
   no warnings.
5. `cargo test --workspace` → exit 0, 30 result lines, **2103 passed /
   0 failed / 29 ignored** (`furus_linux` lib **162 passed**,
   `furus_helper` main 148 passed / 3 ignored).
6. `git diff --check` → exit 0, no output.

A non-tautology check temporarily restored the old `RecvFlags::empty()`
and `received >= wire_len` guard: the new `drain` regression test then
FAILED (exit 101), and `watch.rs` was restored
byte-exact (sha256 `b191c44944316e0460f50beace09eea19de7b9c8756ece076670b84233ada322` before and after). The first version of that test
hung because `UnixDatagram::pair()` is blocking by default; the fixture
now calls `set_nonblocking(true)` to match production's `NONBLOCK`
socket. No commit, tag or push; `build/` untouched.

## Next slice (9/12)

Do **not** start without the main session's diagnosis and a single
command handoff. Planned scope: helper `flock` race, image TOCTOU /
`msdos_dir`, mkfs/filesystem mismatch, D-Bus plan cap + claim release,
and unused `RunArgs`.
