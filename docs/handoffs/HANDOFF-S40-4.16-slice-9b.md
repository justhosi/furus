# HANDOFF — S40 4.16 slice 9/9 part b: helper and CLI export

Status: **complete, gates green, nothing committed or pushed.**
Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main` (working tree;
HEAD was `644a834` at slice start). Companion note:
`TECHNICAL.md → "### slice 9/9 part b: helper and CLI export"`
(appendix at the end of that file).

## What this slice is

The read-only device export (Rufus 4.16 "Save drive to image") wired
through the privileged D-Bus helper and the CLI. Slice 9a built
`furus_core::export` (streaming copy, Fixed-VHD footer, `open_output`
rules); this slice moves the privileged half onto the helper and the
unprivileged half into `furus save`.

## Current state — what landed, file by file

- `crates/furus-proto/src/service.rs` — new single-sourced consts:
  `POLKIT_SAVE_ACTION = "org.furuslinux.read-device"`,
  `ERROR_INVALID_SAVE = "org.furuslinux.Error.InvalidSave"`.
- `crates/furus-proto/src/save.rs` (new) — `SaveFormat { Raw, Vhd }`
  with `as_str`/`parse` (ASCII case-insensitive) + tests; re-exported
  from `lib.rs` alongside the service consts.
- `crates/furus-helper/src/save.rs` (new) — `SaveRequest::parse`
  (blank device / unknown format / zero length refusals, all ASCII via
  `device_text`), `open_source` (`O_RDONLY|O_NOFOLLOW|O_CLOEXEC`,
  symlink refusal, node-kind check on the opened handle, actual
  length from fstat or `furus_linux::probe_device`), `run_save`
  (advisory-length re-check naming both counts, `furus_core::export`
  streaming, per-chunk `Progress` on step op `"save"`, shared-cancel
  probing, "partial destination is left as is" in every failure /
  the cancellation warn log, fresh VHD GUID + clamped timestamp),
  `SAVE_STEP`, 9 unit/integration tests.
- `crates/furus-helper/src/dbus.rs` — const aliases for the two new
  identifiers; `ServiceError::invalid_save`; `PolkitAuthorizer`
  gained `for_action` (write action stays `new`'s default);
  `Registry` gained `read_authorization` (default = the write gate,
  fail-closed) + `with_read_authorization`; `Registry::start_save`
  mirrors `execute` (authorize → one-lock claim → parse →
  `furus-save` worker → reply session id) sharing
  `Claim`/`Opening`/`finish_run`/`SignalSink`; `SaveWorker` runs
  `create → publish → (pause) → run_save → exactly one Done`;
  `Helper1::start_save(device, format, length, zbus::OwnedFd) →
  session id` on the same `Handoff`/`catch_unwind` shape as
  `Execute`; thread-name consts `furus-save`, `furus-save-accept`.
- `crates/furus-helper/src/session.rs` — `Session::create` now takes
  `Option<&Plan>`; a save session claims the same single-session
  flock and 0700 directory with **no plan copy**. All call sites
  (helper `main`, dbus worker, this module's tests) pass `Some`.
- `crates/furus-helper/src/main.rs` — `mod save`; `serve()` wires the
  read action through
  `PolkitAuthorizer::for_action(furus_proto::POLKIT_SAVE_ACTION, …)`
  (the `Registry::new` default would have reused the write gate).
- `crates/furus-helper/Cargo.toml` — `uuid` (workspace dep, for the
  VHD GUID). Not a new crate.
- `crates/furus-helper/src/dbus_tests.rs` — wire pins for the two new
  identifiers; denied-save naming `org.furuslinux.read-device`;
  malformed-request refusals releasing the claim; busy cross-claim
  both directions (parked write ↔ save); owner-scoped cancel of a
  parked save (foreign caller refused; partial destination left);
  end-to-end `Registry::start_save` with a real opened fd
  (byte-identical output, exact progress stream pinned).
- `crates/furus-cli/Cargo.toml` — `zbus` (workspace dep). Not a new
  crate.
- `crates/furus-cli/src/cli.rs` — `Save` subcommand (`--device`,
  `--output`, `--format raw|vhd` via `parse_save_format`,
  `--overwrite`); global `--json` already exists.
- `crates/furus-cli/src/save.rs` (new) — `cmd_save` (format default
  from a `.vhd` extension else raw; advisory length from
  `probe_device`/fstat, device-class exit 2; destination via
  `furus_core::export::open_output`, so an existing file without
  `--overwrite` exits 1 with the "pass overwrite to replace it"
  sentence and a symlink refuses outright; SIGINT flag → exactly one
  `Cancel`, `UnknownSession` ignorable); the bus client mirrors
  `furus-gui/src/ipc/dbus.rs` (both signal streams subscribed before
  the call, `NameOwnerChanged` owner watch fails closed, reply
  sender recorded as owner); `--json` = one `Event` JSON object per
  stdout line, failures to stderr in both modes; human mode =
  HumanReporter-shaped 1 Hz progress + one stdout outcome line;
  exit table 0/3/4/6 via `exit_of_outcome`; pure-signal decoding
  tests (`zbus::Message` builders), owner-watch tests, error-class
  tests, format/source-length tests.
- `crates/furus-cli/src/main.rs` — `mod save`, dispatch arm, and the
  stderr-on-failure rule extended from `Write` to `Write | Save`.
- `packaging/polkit/org.furuslinux.policy` — the
  `org.furuslinux.read-device` action added (description "Read a disk
  device and save it to an image file", `auth_admin_keep`, same
  defaults as the write action); header comment now "the two
  privileged actions". `xtask contract --check` stays green (it only
  asserts the write action's id).

## Acceptance criteria — met

- `StartSave` takes the destination as an already-open fd; the helper
  never opens an output path string (only the fd, converted once).
- Source opened `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`; symlinks and
  non-file/non-block sources refuse; actual length re-checked against
  the advisory one, naming both on mismatch. `safety::judge`
  deliberately not called — rationale documented in
  `save.rs`'s module docs and the TECHNICAL appendix.
- Streaming via `furus_core::export`; progress on the `"save"` step;
  cancellation via the shared `exec::Cancel`; on error/cancellation
  the partial destination is left as is and the message says so; the
  helper never deletes a caller-owned file.
- Separate read-only Polkit action; `xtask contract --check` green.
- CLI `save` with extension-defaulted format, `--overwrite` required
  for replacement (enforced by `open_output` itself), `--json` event
  lines, Ctrl-C → one `Cancel`, exit table consistent with `write`.

## Gate tails (last full green run)

```
cargo fmt --all -- --check                      → clean (exit 0)
cargo clippy --workspace --all-targets -- -D warnings
                                                → Finished dev profile (0 warnings)
cargo test -p furus-helper                      → 181 passed; 0 failed; 3 ignored
                                                + 11 passed (tests/cli.rs)
cargo test -p furus-cli                         → 36 passed; 0 failed
                                                + 75 passed (tests/cli.rs)
TMPDIR=/var/tmp/furus-test-tmp cargo test --workspace --no-fail-fast
                                                → 30 × "test result: ok", 0 failures
cargo xtask contract --check                    → all PASS lines; "contract:
                                                  all identifiers match the single
                                                  source of truth"
```

**No code changed after that run** — the only later edits are this
handoff, the TECHNICAL.md appendix, and the throwaway probe below,
none of which is inside the crate tree (re-run
`cargo fmt --all -- --check` and `cargo xtask contract --check` after
the docs: both must stay green, and did).

Environment note: one pre-existing CLI integration test
(`write_win_image_index_overrides_a_saved_plan`) fails with
`Disk quota exceeded (os error 122)` when `/tmp` is full and passes
under the gate's `TMPDIR=/var/tmp/furus-test-tmp`. Not a code issue.

## fd-over-a-real-bus round trip — what is proven and what is not

- **Not exercised in-repo**: this environment has **no system bus and
  no polkit**, so no test can drive the live helper over a real bus.
  The in-repo proof of the fd plumbing is the direct-call harness:
  `save::tests` and the `dbus::tests` e2e pass **real opened
  descriptors** into `run_save` / `Registry::start_save`, and the
  export writes through them (byte-identical results asserted).
- **Throwaway probe (outside the repo)**:
  `/tmp/opencode/fdprobe` (zbus `=6.2.0`, **default features** —
  `block_on` lives behind `default-rt`; with `default-features =
  false` it does not exist), server + client over the **session bus**
  at `DBUS_SESSION_BUS_ADDRESS`
  (`unix:path=/run/user/1000/bus`), one method taking
  `zbus::OwnedFd` plus a 64-byte payload and writing through the
  received descriptor; the client opened its own file
  (`create_new`) and passed it as `zbus::OwnedFd`. Exact output:

  ```
  REPLY wrote
  FD_ROUND_TRIP_OK 64 bytes through the fd
  ```

  Probe notes for whoever reruns it: the server connection must
  outlive the setup future (a `Connection` local to the async block
  drops with it and the name vanishes — the helper `serve()` shape of
  separate `block_on` calls plus a keep-alive loop is what works),
  and the helper `serve()` shape is the same one this probe used.
- **Still only documented, not measured**: the *system* bus and
  polkit were not part of the probe (no system bus here). System-bus
  fd forwarding depends on dbus-daemon's fd negotiation on the target
  system; that link is stated, not demonstrated.

## Gotchas for the next context

- `zbus::OwnedFd` (not `zbus::zvariant::OwnedFd`): zvariant is merged
  into zbus 6; the `zvariant::` path is deprecated.
- A save occupies the **same single busy claim** as a plan write —
  GUI-side code must treat save and write as mutually exclusive jobs.
- `Session::create` is now `Option<&Plan>`; new call sites must wrap
  plan-bearing sessions in `Some`.
- Tests that call `start_save` twice in one fixture must use distinct
  destination names: a refused save leaves its (caller-owned)
  destination file behind — by design.
- The save request is *not* a `Plan`; there is no confirm hash to
  re-check. Everything the helper trusts is re-derived on its side
  (node kind, actual length) — do not "optimize" that away.

## Review findings (reviewer, slice 9/9b)

- **The read grant is wider than its name** (should-fix, not a
  boundary crossing under the shipped `auth_admin_keep` policy):
  `open_source` checks the source's node kind and identity but never
  matches the named path against a fresh device enumeration the way
  `validate::resolve_device` does for a plan. Any block device (the
  internal disk and LVs included) and any regular file root can read
  streams to the caller's fd, so `org.furuslinux.read-device` must not
  be delegated to a group that would not be trusted with root-level
  *reads*. Tracked in `TECHNICAL.md` as "the read grant's real scope".
  Follow-up: restrict block sources to enumerated devices and let the
  CLI copy regular-file sources itself.
- **A FIFO source hangs `open`** (should-fix) — **fixed in the
  slice 9/9b follow-up commit**: the kind check ran on the opened
  handle, and `O_RDONLY` without `O_NONBLOCK` blocks on a FIFO, so a
  direct `StartSave` caller could hold the busy claim forever
  (`Cancel` cannot interrupt `open`). Unreachable from `furus save`
  (the CLI pre-checks the source kind, exit 2). The fix refused from
  the `symlink_metadata` already read, added `O_NONBLOCK` to the open
  (no effect on regular files and block devices) and kept the fstat
  kind check as belt and braces; `save::tests::
  a_fifo_source_refuses_instead_of_parking_the_open` creates a real
  FIFO and pins the refusal.
- **No test for the two-grant split** (should-fix) — **fixed in the
  slice 9/9b follow-up commit**: `with_read_authorization` was only
  used by `serve()`, so nothing pinned that a caller denied the read
  action is refused the save even when it holds the write action, or
  that the write grant buys nothing on `start_save`.
  `dbus::tests::start_save_consults_only_the_read_grant` now wires the
  two gates to independent fakes and asserts both directions (write
  denied + read allowed → the save runs and the output is
  byte-identical; read denied + write allowed → `ERROR_NOT_AUTHORIZED`
  naming `org.furuslinux.read-device`, service idle).
- **Nits**: `crates/furus-cli/src/save.rs` uses
  `let Some(Event::Done(done)) = Some(&event) else { unreachable!() }`
  where an `if let` on the Done branch would do; `--overwrite`
  truncates the destination before the bus call, so a polkit denial
  leaves a 0-byte file where the caller's data was (the caller's own
  file, `open_output`'s documented contract);
  `packaging/dbus/org.furuslinux.Helper1.conf`'s comment still names
  only `write-device`/`Execute`; the README's `furus-cli` line does
  not list `save` yet (Publisher's README pass).

## Open items / follow-ups (not blockers)

- A partition path (`/dev/sdb1`) refuses with the size sentence; a
  friendlier "whole disk" message could be a one-line follow-up.
- The CLI cannot cancel if a bus call hangs (same exposure the GUI
  transport has; both rely on the connection's own timeouts).
- No fsync before `Done` (matches the write pipeline's stance).
