# S40 slice 7/12 — graceful symlink fallback on filesystems without symlink support — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. `HEAD` is
`610059d` (slice 6/12); slices 1–6 are committed. This slice is
**implemented and gate-verified but NOT committed** — the reviewer
audits and commits it. Nothing may be pushed or tagged without explicit
user permission. `cargo` lives in `~/.cargo/bin`; every command below
was prefixed with `export PATH="$HOME/.cargo/bin:$PATH"`. The untracked
`build/` directory is the user's and was never staged or touched.

Tag for this work: **Slice 7/12**. Next up: **Slice 8/12** — Linux
mount/watch/wipe fixes (raw mountpoint and `/proc/thread-self/mountinfo`,
Btrfs subvolume matching and deepest-first unmount, stacked mountpoints,
`NETLINK_KOBJECT_UEVENT` instead of sysfs inotify, unpredictable `0o700`
mount dir, wait for `/dev/<part>`, and `partition_number` for
nvme/mmc/loop). Do not start it here; wait for the main session's
diagnosis and a single command handoff.

## Root cause

`DestDir::replace_symlink` (`crates/furus-core/src/copy/dest.rs`) removed
any file already in the slot and called
`std::os::unix::fs::symlink(target, path)`, mapping every failure to
`CoreError::io`. The copy walk
(`crates/furus-core/src/copy/mod.rs`, the `strict_link_inside` arm)
treated a link whose target resolves strictly inside the tree as
recreated unconditionally and propagated any failure. FAT32 and exFAT
have no representation for a symlink, so `symlink(2)` fails there with
`EPERM` (the usual case), `EOPNOTSUPP`/`ENOTSUP`, or `ENOSYS` depending
on the driver and kernel. A single in-tree link therefore aborted the
whole copy with a raw I/O error on exactly the filesystems furus most
often writes to (ESP/FAT32, Windows install media on exFAT).

The copier already had the right behaviour for links it cannot
recreate: the outside/dangling-but-resolvable arm dereferences the
target and copies its bytes as a regular file under the link's own
name, with the link's own metadata. The fix reuses that path instead
of inventing a new one.

## What changed, file by file

- **`crates/furus-core/src/copy/dest.rs`** — added three `pub(crate)`
  Linux errno constants (`EPERM = 1`, `EOPNOTSUPP = 95`, the same value
  as `ENOTSUP`, and `ENOSYS = 38`) and `pub(crate) fn
  symlink_unsupported(&std::io::Error) -> bool`, which classifies by
  `raw_os_error()` and leaves every other error alone. Named local
  `i32` constants follow the crate's existing no-`libc` discipline
  (`pipeline/write.rs`'s `EIO`/`ENOSPC`): `furus-core` does not depend
  on `libc`. `replace_symlink`'s `Result<()>` contract is unchanged —
  it still removes an existing file/symlink before the syscall and
  maps failures to `CoreError::io`. The only production-visible change
  under `#[cfg(test)]` is a call to the test seam before `symlink()`.
- **`crates/furus-core/src/copy/mod.rs`** — the `strict_link_inside`
  arm now inspects a failed `replace_symlink`: only a `CoreError::Io`
  whose source is classified as unsupported takes the fallback. It
  warns once naming the link, then calls the new private
  `Copier::copy_link_as_file` helper; all other errors return
  unchanged. The outside/dangling arm calls the same helper, so the
  dereference-and-copy body (replacement, streaming, file/byte counts,
  best-effort link metadata, and the skip warning when no file
  resolves) exists in one place and cannot drift. Added a fixture and
  four walk-level tests. The test-only `MemSource` now applies a mode
  override to link entries too (default still `None`, so existing
  tests are unchanged), letting a test pin the metadata a
  dereferenced link must carry.
- **`TECHNICAL.md`** — new `### Slice 7/12` section: root cause, why
  those three errno values are the classification, the reuse of the
  dereference path, what still fails closed, the test seam, and the
  honest sizing/progress limitation.
- **`docs/handoffs/HANDOFF.md`** — §0 now records slice 7/12 as current
  and slice 8/12 as next.
- **`docs/handoffs/HANDOFF-S40-slice-7.md`** (this file) — the record.

## Design decisions / gotchas

- **Classify the error, not the filesystem.** There is no `statvfs`
  type probe in `std`; the only honest signal is the errno from the
  refused `symlink(2)`. `EPERM`/`EOPNOTSUPP`/`ENOSYS` cover the
  observed kernel/driver responses for "this filesystem cannot store
  a link". An error without a raw code is never classified.
- **Keep `replace_symlink`'s contract.** No new error variant or
  public type: the caller pattern-matches `CoreError::Io { source, .. }`
  and asks the crate-private classifier. Genuine failures (a
  directory in the way, unrelated `EACCES`, a full disk) keep their
  original error and still fail the walk closed.
- **One helper, two callers.** The fallback must not duplicate the
  outside/dangling body: both call `copy_link_as_file`. On the
  unsupported-filesystem path this means the summary counts one file
  and the resolved target's bytes (e.g. `FILE.TXT` 10 bytes plus the
  dereferenced `LINK` 10 bytes gives `bytes: 20`), exactly as an
  outside link would.
- **The warning is explicit and honest.** It names the link, says the
  target filesystem cannot store symlinks, and says it was copied as
  a regular file — so an operator can see the shape change in the log.
  Unlike the "skips link" warning, the fallback still lands an entry.
- **No partial destination state.** `replace_symlink` removes an
  existing file/symlink *before* `symlink()` fails; the helper's
  `replace_file` then finds an empty slot and creates exactly one
  regular file under the link's own name. A test plants a stale file
  in that slot and checks the target bytes plus the absence of a
  second entry.
- **Test seam at the syscall, not in the struct.** A `#[cfg(test)]`
  thread-local (`test_seam::with_symlink_error`) injects the chosen
  raw errno and restores the real syscall on scope exit, including a
  panic (Drop guard). `walk` opens its own `DestDir` unchanged, so
  production code gains no field, parameter or walk signature change;
  each Rust test thread gets its own value.
- **`MemSource` link mode override.** Link entries previously always
  carried `mode: None`; reusing the file/dir `modes` map for links
  (only when a test sets one) makes metadata application testable
  without changing the default behaviour of any existing test.

## Verification — exact gate results

All from the repo root on top of committed slices 1–6 (`610059d`):

1. `cargo fmt --all -- --check` → **exit 0**, no output. `cargo fmt
   --all` was applied first (it normalised the new test closures).
2. `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**.
   Final line: `Finished \`dev\` profile [unoptimized + debuginfo]
   target(s) in 0.77s`.
3. `cargo test --workspace` → **exit 0**, 30 result lines, **2085
   passed / 0 failed / 29 ignored** (slice-6 floor: 2078 passed;
   +7 new tests, no new ignores). `cargo test -p furus-core copy::`
   was also run during development: 65 passed / 0 failed.
4. `git diff --check` → **exit 0**, no output.

All four gates were re-run at the end for one consistent result set.

New tests:

- `copy::dest::tests::symlink_unsupported_classifies_only_the_three_errnos`
- `copy::dest::tests::replace_symlink_reports_an_injected_error_and_removes_the_old_file`
- `copy::dest::tests::replace_symlink_recreates_a_link_when_the_filesystem_supports_them`
- `copy::tests::inside_link_on_a_symlinkless_filesystem_is_copied_as_a_regular_file`
- `copy::tests::all_unsupported_symlink_errnos_fall_back`
- `copy::tests::unsupported_symlink_replaces_a_preexisting_file_with_one_regular_file`
- `copy::tests::genuine_symlink_failure_still_fails_closed`

`git status --short` showed the three intended modified files
(`TECHNICAL.md`, `copy/dest.rs`, `copy/mod.rs`) plus the two new/updated
handoff documents, alongside the pre-existing untracked, user-owned
`build/` directory. No commit, push or tag was performed.

## Acceptance criteria — for the reviewer

- [x] FAT32/exFAT-style `EPERM`, `EOPNOTSUPP` and `ENOSYS` from
      `symlink(2)` are recognised by raw errno; other errors are not.
- [x] An inside link whose symlink cannot be recreated is copied as a
      regular file with the resolved target's bytes, the link's own
      name and the link's own metadata, with one honest warning.
- [x] The dereference/copy body is a single private helper shared with
      the outside/dangling branch, so the two cannot drift.
- [x] A pre-existing file at the link's path is replaced by exactly
      one regular file, with no leftover or duplicate entry.
- [x] Genuine failures still fail closed with the original error, no
      substituted file and no fallback warning.
- [x] Symlink-supporting filesystems keep the original recreation
      behaviour (`dest.rs` unit test plus the existing walk test).
- [x] `TECHNICAL.md` and both handoff documents updated; all four
      gates green.
- [ ] Reviewer sign-off; commit by reviewer when clean.
- [ ] Slice 8/12 scope/diagnosis from the main session; explicit user
      permission before any publication.

## Risks / residual items for the reviewer

- **Sizing vs. meter mismatch.** The sizing pass measures an inside
  link as costing zero bytes because it expects to recreate it. On a
  filesystem without symlinks the fallback writes the target's bytes
  anyway, so the meter's `done` can finish above its pre-computed
  `total` (the `Summary` counts both files correctly). Progress
  consumers that render `done/total` as a percentage may briefly show
  more than 100%. Fixing this would need a second sizing pass or a
  filesystem-capability input the copier does not have; it was left
  out of this slice deliberately and is documented in `TECHNICAL.md`.
- **No real FAT32/exFAT mount.** Errno coverage is injected through
  the test seam; no physical or loop-mounted FAT32/exFAT target was
  used. A real end-to-end run with an in-tree link remains unverified.
- **`with_symlink_error` is test-only and thread-local.** It cannot
  affect production code (`#[cfg(test)]`), but a test that spawns a
  thread which calls `symlink()` would not see the injected errno. No
  current test does.
- **Links to a directory or the tree root.** `strict_link_inside`
  accepts those as recreated links; when recreation fails,
  `dereference_file` finds no file and the shared helper takes the
  existing "skips link" warning path, leaving nothing behind. This
  is covered by the helper's no-file branch, not by a dedicated test.

## Next slice (8/12)

Do **not** start without the main session's diagnosis and a single
command handoff. Planned scope: Linux mount/watch/wipe fixes — raw
mountpoint and `/proc/thread-self/mountinfo`, Btrfs subvolume matching
and deepest-first unmount, stacked mountpoints,
`NETLINK_KOBJECT_UEVENT` instead of sysfs inotify, unpredictable
`0o700` mount dir, waiting for `/dev/<part>`, and `partition_number`
for nvme/mmc/loop.
