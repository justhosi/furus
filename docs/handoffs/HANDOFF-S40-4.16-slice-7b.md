# S40 4.16 slice 7/9 part b — GUI "show all devices" and typed-serial confirmation — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Starting HEAD
was `3aa0d0e` (slice 7/9 part a); this slice is **implemented and
gate-verified but NOT committed** — the reviewer audits and commits
it. Nothing may be pushed or tagged without explicit user permission.
`cargo` lives in `~/.cargo/bin`; every command below was prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`. The working tree contains only
this slice's five modified files (see below); nothing was staged.

Tag for this work: **Slice 7/9 part b**. The remaining slice 7/9 work
(part c/beyond) is owned by the main session; do not start it here.

## Scope

The GUI started its discovery/watcher with `Filter { show_all: false }`
and hardcoded `show_all: false, confirmed_serial: None` in
`build_plan_inner`, so a fixed/internal disk was unreachable from the
form although the CLI has `--show-all` / `--confirm-serial`, the proto
already carries both fields, and `furus_core::safety::judge` rule 11
enforces show-all + exact typed serial at write time. Slice 7b exposes
both in the GUI by **mirroring existing owners** (the filter from
`sysfs::filter` via `devices::discover_candidates`, the serial gate
from `furus_core::safety::removable_confirmed`, the warning from
`devices::INTERNAL_DISK_WARNING`). No proto change, no planner change,
no CLI change, no new crates.

## What changed, file by file

- **`crates/furus-gui/src/state.rs`**
  - `DeviceSelection` gained `pub removable: bool` (the discovery
    removable bit — the one fact needed to tell a fixed disk from a
    stick). `GuiState` gained `pub show_all: bool`,
    `pub confirmed_serial: Option<String>` and
    `pub serial_confirmation: String` (the typed field), all defaulted.
    `show_all` is a per-run choice; the config's top-level `show_all`
    key is CLI-owned and deliberately not read or written by the GUI.
  - `select_device` fills `removable` and resets the typed/confirmed
    serial only when the selection *identity* changed (a hotplug
    refresh of the same device keeps the typing); `clear_device`
    resets both.
  - New `pub fn GuiState::confirm_serial(show_all, typed, device)` —
    the single gate, mirroring the CLI exactly: trimmed once, non-
    empty, exact case-sensitive match against the device's own
    `Device.serial` (the same field `furus-core`'s `Target::serial`
    and the helper compare). `Err` messages always name the serial
    field; a serial-less fixed device can never be confirmed;
    without show-all it refuses before comparing.
  - New `pub fn serial_confirmation_required()`; `start_enabled()`
    pre-satisfies the gate *on a clone* so START stays clickable and
    can open the modal (planning itself stays fail-closed);
    `build_plan_inner` now takes `&mut self`, derives
    `self.confirmed_serial` fresh on every build, and passes
    `show_all: self.show_all` / `confirmed_serial:
    self.confirmed_serial.clone()` (the hardcoded values are gone).
    A removable device never carries a confirmed serial; the refusal
    is the new `GuiError::SerialConfirmation(String)` variant.
- **`crates/furus-gui/src/main.rs`**
  - The startup discovery and the live watcher now carry the **raw**
    candidate list (`discover_candidates(found, true)` and
    `start_live_watcher(true, …)`); `Session::with_prefs` re-filters
    it with the current `show_all` (off at startup) via the same
    `discover_candidates` the CLI's filter flows through, keeping a
    discovery-failure warning via `.or()`. `Session` remembers
    `raw_devices` and re-filters every accepted update in
    `push_devices`; every accepted update is renumbered with a
    session-owned `device_sequence` counter (the worker's counter
    only orders its own publications; the toggle interleaves
    re-filters). A rejected update returns the counter.
  - `Session::set_show_all` re-filters the last raw snapshot
    immediately; a selection the stricter filter removes is cleared
    through the device list's own rules plus
    `sync_selected_device`/`GuiState::clear_device`, and the note
    "'Show all devices' is off: the selected device is no longer
    listed and was deselected." explains the reset (never silent).
    A surviving removable selection (and its typed field) is
    untouched.
  - `on_start_clicked` routes through `serial_confirmation_required()`
    first and opens the new serial modal; the WUE prefill was
    extracted unchanged into `open_wue_modal`, and on serial OK
    `continue_start` resumes the exact START flow (Windows image →
    WUE form, otherwise `Session::start()`). The modal OK validates
    through `GuiState::confirm_serial` (wrong serial: modal stays
    open with an inline error, nothing planned; previous typing is
    prefilled on reopen). Cancel hides the modal and changes no
    planning state. `render` mirrors `show-all-checked` only.
- **`crates/furus-gui/ui/main.slint`** — "Show all devices"
  `CheckBox` in the device section (`show-all-checked`,
  `show-all-toggled()`), plus the typed-serial confirmation modal
  copying the confirm/checksum/WUE scrim+card pattern (`serial-*`
  properties and `serial-cancel-clicked()`/`serial-ok-clicked()`
  callbacks). The card shows the consequence text
  (`INTERNAL_DISK_WARNING`), the device path + serial to retype, a
  `LineEdit` and an inline error field. **No colours added**
  (`Palette.*` only); English literals like the slice-7a rows.
- **`crates/furus-gui/src/main_tests.rs`** — `fixed_fixture_device`
  fixture plus the three new tests listed below.
- **`crates/furus-gui/tests/helper_wire.rs`** — the fixture
  `DeviceSelection` literal gained `removable: true` (no behaviour
  change; the fixture device is a stick).

## Tests (what is actually verified)

All tests are **headless state/Session tests plus the offscreen render
smoke**; there is **no live UI click-through** of the checkbox, the
serial modal or the START flow (see Limitation).

- `state::tests::fixed_device_refuses_until_the_serial_is_typed_exactly`
  — show-all off fails closed; empty and case-shifted typed serials
  refuse with `GuiError::SerialConfirmation`, the message naming the
  serial field and the case-sensitive rule; `" ABC123 "` is trimmed,
  succeeds, and the plan carries `confirmed_serial == Some("ABC123")`
  with `options.show_all == true`.
- `state::tests::removable_device_never_carries_a_confirmed_serial`
  — a removable device plans with the typed field filled and show-all
  on; `confirmed_serial` stays `None` in both on and off states.
- `state::tests::selecting_a_different_device_resets_the_typed_confirmation`
  — same-identity hotplug refresh keeps the typing; a different
  identity starts clean.
- `state::tests::serial_confirmation_required_tracks_the_gate` — the
  modal-open predicate: removable never requires it; fixed requires
  it until show-all + exact typed serial.
- `state::tests::start_enabled_stays_actionable_only_while_the_modal_can_supply_the_serial`
  — START stays enabled for an unconfirmed fixed disk that reports a
  serial (so the modal can open) while `build_plan` still refuses; a
  serial-less fixed disk is never enabled.
- `main_tests::show_all_toggle_reveals_and_hides_fixed_disks_and_never_keeps_a_hidden_selection`
  — startup hides the fixed disk present in the raw snapshot; the
  toggle reveals it with `INTERNAL_DISK_WARNING`; the revealed disk
  is selectable as a fixed device; toggling off clears both the
  device-list identity and the planning selection, with the
  explanatory note asserted.
- `main_tests::show_all_toggle_off_keeps_a_surviving_removable_selection`
  — a removable selection and its typed field survive both toggle
  directions with no note.
- `main_tests::start_refuses_a_fixed_device_until_the_serial_is_confirmed`
  — START on an unconfirmed fixed device refuses with a note naming
  the serial field and never opens the destructive confirmation gate;
  after the typed serial is stored, START plans and the plan carries
  `confirmed_serial == Some("serial-sda")` and `show_all == true`.
- The offscreen render smoke (`tests/render_smoke.rs`, 7 tests) still
  compiles and renders the window with the new checkbox present but
  unexercised. **The serial modal's rendering is proven only by
  compilation** — the smoke does not open it.
- What is proven **only by state-level tests**: the exact trim +
  case-sensitive comparison semantics, the derived
  `confirmed_serial` reaching the sealed plan, the START-button
  actionability rule, and the identity-change reset of the typed
  field. The Slint layer is compile-checked plus mirrored from Rust
  (`render`), not behaviourally driven.

## Gates (all six, exact tails)

Every command run as
`export PATH="$HOME/.cargo/bin:$PATH"; cargo …` in the repo root.

1. `cargo fmt --all -- --check` — clean (after `cargo fmt --all`
   fixed four new-code formatting diffs found by the initial check;
   the re-check produced no output).
2. `cargo clippy --workspace --all-targets -- -D warnings` —
   ```
   Finished `dev` profile [unoptimized + debuginfo] target(s) in 8.72s
   ```
   No lint fired; **no `#[allow]` was added anywhere**. The one
   `clippy::double_must_use` hit was fixed by removing a redundant
   `#[must_use]` from `confirm_serial` (its `Result` is already
   `must_use`), not by allowing.
3. `cargo test -p furus-gui` —
   ```
   test result: ok. 143 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.83s
   test result: ok. 35 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
   test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.06s
   test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.15s
   test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   ```
   (143 lib incl. the five new state tests; 35 bin incl. the three
   new main_tests; 1 helper-wire; 7 render smoke.)
4. `cargo test -p furus-cli` —
   ```
   test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
   test result: ok. 75 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.06s
   ```
5. `cargo test --workspace` — exit 0; every suite line
   `test result: ok.` (largest: 1545 passed / 6 ignored furus-core,
   170 furus-linux, 161 / 3 ignored CLI; no failures anywhere).
6. `cargo xtask contract --check` —
   ```
   contract: all identifiers match the single source of truth
   ```
   (exit 0).

## Limitations and risks

- **No live UI click test.** The environment has no interactive
  display budget for driving the real window: the checkbox, the
  serial modal and the START routing are verified headlessly
  (`GuiState`/`Session` tests + `render` mirroring + handler gates);
  the render smoke only proves the window still builds and paints
  with the new controls present, and the serial modal itself is
  compile-checked only. The reviewer should not assume a human
  click-through happened.
- **The GUI gate is a front-end pre-check, not the safety verdict.**
  `build_plan`'s typed-serial gate mirrors `safety::judge` rule 11
  but does not replace it: the helper still re-judges
  `allow_fixed` (= `options.show_all`) and `confirmed_serial` from
  the sealed plan at write time. A plan is therefore never less
  guarded than the CLI's; the GUI is only stricter at plan time
  (the CLI does not compare the serial until the helper runs).
- **Device hotplug during an open modal** is not specially guarded:
  the modal shows the path/serial it was opened with, and a watcher
  tick re-selecting the same identity preserves the typed serial.
  If the device is unplugged while the modal is open, the modal
  stays visible until Cancel/OK; OK then re-validates against the
  (absent or changed) selection and refuses or proceeds through the
  same gate — no plan can be built for a device that is not
  selected. This corner is untested headlessly (no async UI test
  exists for modal + hotplug interplay).
- **Watcher restart semantics**: the watcher now enumerates with
  show-all on, so it publishes fixed-disk snapshots and the session
  re-filters each one. Attribute noise on internal disks may
  produce extra publications; they are re-filtered and applied
  through the same epoch/sequence guard (tests cover the toggle
  path, not every hotplug shape).
- **Config key deliberately unused**: the top-level `show_all` key in
  `furus.toml` is CLI-owned; the GUI checkbox always starts off and
  is never persisted. Nothing in this slice changes the config
  schema.

## Next steps for the reviewer

1. Review the diff (no commit exists yet); run any subset of the
   gates above if desired.
2. Commit on `main` with the slice tag in the message. Never push.
3. Hand the next slice (7/9 part c or the main session's next
   command) back to the orchestrator.
