# S40 slice 9/12 — helper session, image, plan and claim hardening — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. `HEAD` is
`39e2ee3` (slice 8/12); slices 1–8 are committed. This slice is
**implemented and gate-verified but NOT committed** — the reviewer
audits and commits it. Nothing may be pushed or tagged without explicit
user permission. `cargo` lives in `~/.cargo/bin`; every command below
was prefixed with `export PATH="$HOME/.cargo/bin:$PATH"`. The untracked
`build/` directory is the user's and was never staged or touched.

Tag for this work: **Slice 9/12**. Next up: **Slice 10/12** — O_DIRECT
tail partial block, bounce `zero_range`, 4096-aligned 256 KiB buffer,
`DeviceOpener::data_ranges` in `crates/furus-linux/src/adapter.rs`. Do
not start it here; wait for the main session's diagnosis and a single
command handoff.

## Root causes

Five independent helper-side bugs; the shared theme is that a
privileged helper must decide on the *kernel object it will use*, never
on a pathname or pid text it merely inspected earlier.

1. **Unlink/recreate race in the single-session lock.** `claim_lock`
   used `create_new` on root/`.lock`, read the pid text and, when that
   pid looked dead, unlinked the path and retried. A second helper
   could unlink the inode a live run still held a lock on and create a
   fresh inode of its own; both helpers then believed they owned the
   lock and could drive the box at once. `sweep` carried the same
   pid-based unlink hazard.
2. **Image check-then-open TOCTOU.** `check_image` used
   `fs::metadata`, which follows symlinks, and the digest phase
   reopened the path separately. A symlink swapped between the plan
   and either open could redirect the privileged read to another file
   that happened to have the right size. The MS-DOS directory name in
   a hand-built plan was likewise unchecked as a path shape, although
   the executor reads system files from it as root.
3. **Mkfs/filesystem mismatch bypass.** The CLI pre-flight refuses a
   step that formats a filesystem different from
   `plan.options.filesystem`, but the helper did not repeat the check:
   a hand-built plan could format one filesystem while the rest of
   the plan (and every other step rule) described another.
4. **Unbounded D-Bus plan + delayed Claim release.** The bus object
   receives an owned `String` before any helper code runs and parsed
   it without the 1 MiB cap the CLI applies to `--plan`. Separately,
   `Opening::Failed` was only cleared by the worker's `ClaimGuard`,
   which runs at an arbitrary time after `execute` received the error;
   a caller arriving in between saw `Busy` for a run that never
   started, and a worker that failed to drop its guard would wedge the
   service permanently.
5. **Dead payload on `Action::Serve`.** `serve()` takes no arguments
   and `main` ignored the value, but `parse` built a bogus empty
   `RunArgs { plan: "", progress: false }` just to satisfy the enum
   variant.

## What changed, file by file

- **`crates/furus-helper/src/session.rs`** — `claim_lock` now opens the
  lock path once with `O_WRONLY|O_CREAT|O_CLOEXEC|O_NOFOLLOW` (mode
  0600) via rustix, takes `flock(LOCK_EX|LOCK_NB)` on that single fd,
  and returns a `SessionLock` whose fd the `Session` owns for the
  whole run. `write_claim` truncates and rewrites the pid in place;
  `Busy` is decided by the flock, with the pid text only naming the
  holder in the message. No code path unlinks `.lock`: `sweep`'s
  `clean_stale_lock` was removed, `Session::drop` only removes the
  session directory, and closing the fd releases the flock. Module
  docs rewritten for the new protocol.
- **`crates/furus-helper/src/validate.rs`** — new `open_image`
  (`O_RDONLY|O_NOFOLLOW|O_CLOEXEC`) used by `check_image` (facts from
  `fstat`) and `verify_image_digest` (hashes the fd through the new
  cancellable `ProgressReader` over `furus_core::hash::hash_reader`,
  keeping the sign-of-life log, percent throttling and cancellation
  semantics). New `check_msdos_dir` *extends* the existing pairing
  rules in `check_steps`: absolute path, no `..`, no symlink in any
  existing ancestor (checked with `symlink_metadata`, never
  canonicalised). `Step::Mkfs` now refuses a filesystem different
  from `plan.options.filesystem` with `invalid_step`, naming both.
- **`crates/furus-helper/src/dbus.rs`** — new `check_plan_size`
  (reusing `validate::MAX_PLAN_BYTES`, 1,048,576 bytes) runs before
  the busy claim and before `serde_json::from_str`; `validated_plan`
  repeats it as defence in depth. `Opening::Failed` and the
  disconnected-channel branch explicitly `release_claim()` before
  `execute` returns, so no caller can observe a stale `Busy`.
- **`crates/furus-helper/src/main.rs`** — `Action::Serve` is a unit
  variant; the synthetic `RunArgs` construction and the `_` pattern in
  `main` were removed. `RunArgs` stays as the real payload of
  `Action::Run` and `run(&RunArgs)`.
- **`crates/furus-helper/src/dbus_tests.rs`** — two new tests (plan
  cap, failed-open wedge) plus three session-cleanup assertions
  updated for the persistent, now-unheld `.lock` inode.
- **`TECHNICAL.md`** — new `### Slice 9/12` section with all five root
  causes, the decisions/trade-offs and the honest test limits.
- **`docs/handoffs/HANDOFF.md`** — §0 records slice 9/12 as current,
  slice 8/12 as previous (`39e2ee3`) and slice 10/12 as next.
- **`docs/handoffs/HANDOFF-S40-slice-9.md`** (this file) — the record.

## Design decisions / gotchas

- **One fd, one lock, no unlink.** Linux `flock` is associated with the
  open file description and is released when the last fd is closed,
  even if the process dies. Unlinking the path while a holder lives
  would let a new `open(O_CREAT)` create a second inode nobody else is
  locking — the original race. Keeping the path stable and rewriting
  the pid in place makes stale PID text harmless and removes every
  unlink/recreate window. The lock file persisting after a run is a
  deliberate, documented artifact; the session directory is still
  removed.
- **`O_NOFOLLOW` on both opens of the image.** A plain
  `symlink_metadata` + `open` pair would still have a window; asking
  the kernel to refuse links at open time is the only race-free
  option. Hashing the already-open fd also means the digest and the
  fast checks see the same inode. A pre-cancelled digest still emits
  only the sign-of-life log (the reader returns EOF and the flag is
  checked after hashing).
- **MS-DOS path rules are additive.** The existing "needs a directory
  / only with `--bootloader msdos`" rules stay in `check_steps`; the
  new shape check is called from that same block, so there is one
  gate, one code (`invalid_step`) and no duplicate validation path.
  A relative `msdos_dir` is now refused even though a caller might
  resolve it against the helper's working directory — fail closed is
  correct for a root reader.
- **Cap before parse, release before reply.** The D-Bus string already
  exists when the helper sees it, so the cap cannot undo the
  transport's allocation; it does prevent the large `Plan` parse and
  any claim on oversized input. Releasing the claim in `execute` on
  `Opening::Failed` makes the idle transition synchronous with the
  error reply rather than dependent on worker scheduling; the worker's
  `ClaimGuard` remains as unwind protection.
- **Dead payload removal, not a wider refactor.** `RunArgs` is used by
  `Action::Run` and `run(&RunArgs)`; only the `Serve` carrier was dead.
- **Test fixtures updated, not weakened.** Two pre-existing
  bootloader-pairing tests mutated `options.filesystem` without
  mutating the `Mkfs` step; they now keep both consistent so their
  own rule remains isolated. Three D-Bus tests now expect the single
  persistent `.lock` entry instead of an empty sessions root.

## Verification — exact gate results

All from the repo root on uncommitted source on top of `39e2ee3`,
every cargo command prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`:

1. `cargo check -p furus-helper --all-targets` → **exit 0**,
   `Finished dev profile in 1.39s`, no warnings.
2. `cargo fmt --all -- --check` → **exit 0**, no output (formatting
   applied once with `cargo fmt --all` first).
3. `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**,
   no warnings. One warning (`clippy::useless_format`) in the new D-Bus
   cap message was fixed by using `.to_string()`.
4. `cargo test --workspace` → **exit 0**, 30 result lines,
   **2111 passed / 0 failed / 29 ignored**. The helper unit binary:
   **156 passed / 0 failed / 3 ignored** (159 tests). Full log:
   `/tmp/opencode/s40-slice9-test.log`.
5. `git diff --check` → **exit 0**, no output.

## New tests

- `session::tests::claim_lock_serializes_two_acquisitions_on_one_inode`
- `session::tests::a_held_lock_with_stale_pid_text_is_never_unlinked_or_reclaimed`
- `session::tests::a_symlinked_lock_path_is_refused_without_touching_the_target`
- `session::tests::drop_removes_the_session_dir_but_keeps_the_lock_inode`
- `validate::tests::symlinked_image_is_refused_at_open_by_both_phases`
- `validate::tests::hostile_msdos_dir_paths_are_refused`
- `validate::tests::mkfs_filesystem_must_match_plan_options`
- `dbus::tests::an_oversized_dbus_plan_is_refused_without_claiming_the_service`
- `dbus::tests::a_failed_session_open_releases_the_claim_without_wedging`

Renamed: `session::tests::sweep_removes_dead_pid_sessions_but_never_the_lock`
(was `sweep_removes_dead_pid_sessions_and_stale_locks`). Existing tests
updated for new semantics/ordering:
`validate::tests::uefi_ntfs_layout_with_ntfs_or_exfat_is_accepted`,
`validate::tests::freedos_kolibri_and_msdos_bootloaders_need_fat32`,
`dbus::tests::a_finalize_only_plan_runs_ok_and_cleans_the_session`,
`dbus::tests::a_changed_image_fails_before_unmount_with_one_done_and_a_reclaimed_session`,
`dbus::tests::a_failing_unmount_ends_the_run_with_one_done_and_the_right_outcome`.

## Acceptance criteria — for the reviewer

- [ ] No commit, tag or push was made by coder (HEAD is still `39e2ee3`).
- [ ] The untracked `build/` directory was neither touched nor staged.
- [ ] `flock` is taken once on the single fd and held for the whole
      session; no `remove_file` on `.lock` remains in `session.rs`.
- [ ] Both image phases refuse a symlink at open time and digest the
      fd; `msdos_dir` rules live in the existing `check_steps` gate.
- [ ] Mkfs/filesystem mismatch refuses helper-side with `invalid_step`.
- [ ] D-Bus caps plan input before parsing and releases the claim on
      `Opening::Failed` before returning the error.
- [ ] `Action::Serve` carries no payload; `RunArgs` is still used by
      `Action::Run`.
- [ ] All five gates above are green with the recorded counts.
- [ ] `TECHNICAL.md` and both handoff docs describe the same slice.

## Risks / residual items for the reviewer

- The `flock` serialization tests call `claim_lock` twice from *one*
  process on a scratch inode. That is deterministic and proves
  serialization (Linux flock contends between distinct open file
  descriptions even within one process) and in-place reclaim, but it
  does not exercise cross-process contention or crash cleanup of a
  real `/run/furus-linux`.
- The persistent `.lock` file changes the on-disk lifecycle: session
  cleanup tests now see one leftover entry. The lock inode is inert
  once the fd is closed, but any packaging or monitoring that assumed
  an empty sessions root after a run may need a note.
- `O_NOFOLLOW` blocks symlink swaps, but a regular file's *bytes* can
  still change between digest verification and S17's write. Passing
  the image as an open fd remains the outstanding PLAN §6 obligation;
  this slice narrows the window, it does not close that one.
- The D-Bus cap is applied after zbus materialises the `String`; it
  bounds helper-side parsing and claim state, not the transport's own
  buffering. No live system bus or polkit daemon was exercised.
- `check_msdos_dir` rejects relative paths; if a future caller relies
  on cwd-relative system files it will need to make the path absolute.
- No privileged device, real block node or root-owned session root was
  used in tests; all facts come from injected fixtures.

## Next slice (10/12)

Do **not** start without the main session's diagnosis and a single
command handoff. Planned scope: O_DIRECT tail partial block, bounce
`zero_range`, 4096-aligned 256 KiB buffer, and
`DeviceOpener::data_ranges` in `crates/furus-linux/src/adapter.rs`.
