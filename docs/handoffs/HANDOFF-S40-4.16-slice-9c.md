# HANDOFF — S40 4.16 slice 9/9 part c: GUI save action

Status: **complete, gates green, nothing committed or pushed.**
Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main` (working tree;
HEAD was `0c6d332` at slice start). Companion note:
`TECHNICAL.md → "### slice 9/9 part c: GUI save action"` (appended at
the end of that file). Companion slices: 9a (`furus_core::export`),
9b (helper + CLI), this slice (GUI).

## What this slice is

The GUI "Save drive to image" action: a SAVE button beside the drive
selector that opens a save dialog, opens the destination with the
export rules and streams the helper's `StartSave` events through the
GUI's existing run machinery (progress, log drawer, Cancel, terminal
status). The write path's UI logic is reused, not forked.

## Current state — what landed, file by file

- `crates/furus-gui/src/save.rs` (new) — the pure decisions:
  `format_from_extension` (`.vhd` → VHD, else raw), the suggested
  name `default_save_filename` (`<basename>-<YYYYMMDD>.vhd`,
  sanitised stem, empty/all-underscore stem → `device`), the UTC
  `current_date_compact()` (reusing
  `furus_core::log::format_timestamp`), the enablement matrix
  `save_button_enabled`/`save_disabled_reason` (device ∧ no run ∧ not
  busy), and `overwrite_policy(confirmed, path)` (replace only on the
  dialog's own replacement confirmation; `symlink_metadata` probe
  matching `open_output`). 10 tests.
- `crates/furus-gui/src/ipc/mod.rs` — `SaveRequest { device, format,
  length }`; `HelperTransport::start_save` with a default
  `Unavailable` impl (the pkexec transport inherits it);
  `TransportChoice::start_save` dispatches to D-Bus and refuses on the
  pkexec arm ("no save channel"); manual `Debug` for `Started`; a test
  pins the pkexec refusal (scratch fd created and unlinked).
- `crates/furus-gui/src/ipc/dbus.rs` — the post-open event loop of
  `run_session` factored into the generic `stream_events(signals,
  owner_signals, owner, session, lines)` (`SignalStream` yields plain
  `Message`, the generated owner stream yields typed
  `NameOwnerChanged` — both `Unpin`); `run_save_session` opens,
  subscribes **before** `StartSave`, calls
  `StartSave(device, format, length, zbus::OwnedFd)`, records the
  reply's sender as the watched owner; `DbusTransport::start_save`
  spawns the client thread (it owns the fd and the polkit wait) and
  returns the same `Started` shape as a plan run.
- `crates/furus-gui/src/picker.rs` — `portal_open` refactored into
  shared `portal_file_dialog(title, suggested_name, directory,
  filters)`; `pick_save_path(default_name, vhd_only_hint)` runs the
  portal save mode (`SaveFile` + `current_name` + `save_filters`
  extension hint) with the usual chain rules, falls back to
  `zenity --file-selection --save --confirm-overwrite --filename=…`
  then `kdialog --getsavefilename`, and `checked_save_outcome` refuses
  non-absolute results; `legacy_pick` now takes owned `Vec<String>`
  args (both existing chains converted, behavior unchanged).
- `crates/furus-gui/src/run.rs` — `StepLabel::Save` (op tag `save`),
  `Run::begin_save()` (Idle → `Running`, no plan, no confirm gate;
  documented: polkit authorizes on the helper's read action).
- `crates/furus-gui/src/main.rs` — `Session.save_busy:
  Arc<AtomicBool>`; `RunMessage::SaveStarted { output }` /
  `SaveAbandoned { note }` dispatcher arms (busy cleared in both);
  `Session::save_request()` (path, `DeviceSelection.size_bytes`, the
  suggested name; refuses without a device) and `Session::begin_save`
  (run into save shape, destination in the note);
  `save_worker` (dialog → overwrite policy → `open_output` →
  `open_helper(prefer_system_bus).start_save` → `bridge.install` →
  `SaveStarted` → event pump; every pre-session failure publishes
  `SaveAbandoned`, so only an accepted save locks the form);
  `ui.on_save_clicked` (busy swap, Finished → `new_run()` before the
  bridge clone, worker thread `furus-save`, spawn-failure and
  refusal paths reset busy); START guarded against an open save
  dialog; `render` sets `save-enabled` and appends
  `save_disabled_reason` to the status line.
- `crates/furus-gui/ui/main.slint` — `in property <bool>
  save-enabled`, `callback save-clicked()`, and a `"SAVE"` `Button`
  (caption style like the neighbouring `"CHECKSUM"`) beside the device
  selector; presentation only, all rules in Rust.
- `crates/furus-gui/src/main_tests.rs` — six session-level tests:
  `save_request` facts (path/size/`sdz-…​.vhd`), the no-device
  refusal, an accepted save end-to-end through the run channel
  (`Running` with `StepLabel::Save`, 50 % from `Progress::new`,
  `Done` → `Finished(Ok)`, form re-unlocked), cancel mid-save through
  the footer path (`run.cancel()` + `bridge.request()` → the bridge
  action runs once → `Finished(Cancelled)`, no post-terminal
  movement), the abandoned-save path (run stays `Idle`, busy released,
  note carried or kept), and the enablement facts read off the
  session state.

## What is honestly NOT verified here

- **No file dialog ran.** Every dialog path (portal `SaveFile`,
  zenity, kdialog) is unexercised; the picker's save code follows the
  chain rules of the tested open/directory pickers and adds the
  save-specific surface only (`current_name`, `--save`,
  `--getsavefilename`, the absolute-path refusal).
- **No system bus and no polkit ran.** No helper round trip was
  exercised from the GUI; the fd plumbing is pinned by slice 9b's
  helper-side direct-call harness and the transport/pump tests here
  (`stream_events` is the same loop `Execute` used, now shared).
- **Cancel during the authorization wait is not wired for save.** The
  D-Bus transport has no early-cancel seam (that is the pkexec path's
  `authorization_cancel`), so `Cancel` fires only once the session id
  exists, via `bridge.install` after `start_save` returns. While
  `start_save` blocks on polkit the form stays unlocked and the busy
  flag keeps SAVE/START consistent; a user wanting out during that
  window must wait for the prompt (or deny it there).
- The overwrite policy is the **dialog's own replacement
  confirmation**; there is no second GUI confirmation of our own, and
  `overwrite_policy(false, existing)` exists only as the tested
  refusal shape for a backend that would not confirm.
- The suggested filename's date is **UTC** (std has no local
  timezone database); at most it is one day off a local today.
- A save is **D-Bus only**: on a bus-less system the note reads
  "helper unavailable: saving a drive needs the system-bus helper…"
  (no pkexec fallback exists for `StartSave`).

## Gotchas

- `Run` is shared by write and save: a save in flight locks the form
  (`configuration_locked`), disables SAVE, and START is additionally
  guarded by `save_busy`; `Session::begin_save` must never call
  `new_run()` (the worker already installed its `Cancel` into the
  bridge cloned by the click handler — the handler is where a finished
  run is retired).
- `RunMessage::Event(Err)` after a cancelled save still sets a note
  (pre-existing dispatcher behavior, harmless: the run is already
  `Finished(Cancelled)`).
- zbus 6 stream items: `SignalStream: Stream<Item = Message>`,
  generated signal streams: `Stream<Item = TypedSignal>` (not
  `Result`); `stream_events`' bounds encode exactly that.

## Gates (exact tails)

```
cargo fmt --all -- --check
→ clean (no output; FMT_OK echoed after `cargo fmt --all` applied it)

cargo clippy --workspace --all-targets -- -D warnings
→ "Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.17s"
  (one fix during the run: clippy::err_expect in a save.rs test →
  expect_err)

cargo test -p furus-gui
→ test result: ok. 160 passed; 0 failed; 0 ignored (lib)
→ test result: ok. 44 passed; 0 failed (main bin tests)
→ test result: ok. 1 passed; 0 failed
→ test result: ok. 7 passed; 0 failed
→ test result: ok. 0 passed; 0 failed

TMPDIR=/var/tmp/furus-test-tmp cargo test --workspace --no-fail-fast
→ 30 suites, every "test result" line ok, 0 failures (largest:
  75 passed in 50.46s helper integration, 181+11 helper total,
  36+75 CLI, 34 core)

cargo xtask contract --check
→ 9 PASS lines; "contract: all identifiers match the single source of truth"
```

Nothing was committed or pushed.
