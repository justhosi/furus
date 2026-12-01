# S40 4.16 slice 8/9 part b — USB link diagnostics — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Starting HEAD
was `35f0a12` (slice 8/9 part a committed). This slice is
**implemented and gate-verified but NOT committed** — the reviewer
audits and commits it. Nothing may be pushed or tagged without
explicit user permission. `cargo` lives in `~/.cargo/bin`; every gate
below was run with `export PATH="$HOME/.cargo/bin:$PATH"`.

Tag for this work: **Slice 8/9 part b**. Next up: **Slice 9/9** — save
drive to raw/Fixed-VHD image (S40.9). Do not start it here; wait for
the main session's diagnosis and a single command handoff.

## State

All gates run at the working tree; exact tails:

```
cargo fmt --all -- --check            → exit 0 (clean; `cargo fmt --all`
                                        was run once to normalise the new code)
cargo clippy --workspace --all-targets -- -D warnings
                                      → "Finished `dev` profile [unoptimized +
                                        debuginfo] target(s) in 9.09s", exit 0
cargo test -p furus-linux             → 177 passed; 0 failed (lib) — plus the
                                        integration binaries: 0+0+5 passed,
                                        5 ignored total, all "ok"
cargo test -p furus-cli               → 26 passed; 0 failed (bin tests) — and
                                        the `cli` integration binary: 74 passed,
                                        1 failed (see "Environmental failure")
cargo test -p furus-gui               → 148 passed; 0 failed (lib), 38 passed;
                                        0 failed (bin), 1 passed; 0 failed
                                        (render_smoke), 7 passed; 0 failed
                                        (helper_wire), 0/0 (xtask-style empty)
cargo test --workspace --no-fail-fast → 30 targets "ok" totalling 2284 passed;
                                        0 failed, plus one FAILED target
                                        (`furus-cli` `cli`: 74 passed;
                                        1 failed — see below). Grand total:
                                        2358 passed, 1 environmental failure.
cargo xtask contract --check          → "contract: all identifiers match the
                                        single source of truth", exit 0
```

### Environmental failure (pre-existing, proven, NOT weakened)

`write_win_image_index_overrides_a_saved_plan`
(`crates/furus-cli/tests/cli.rs`) fails while writing its 2 GiB fixture
image into `/tmp` — a 3.9 GiB tmpfs — with
`{"error":"io","message":"step 'mkfs': I/O error at
'/tmp/.tmp…/big.img': Disk quota exceeded (os error 122)"}`. Proven
pre-existing: with this slice's changes fully `git stash`ed away, the
same single test at clean HEAD `35f0a12` fails identically
(`test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured;
74 filtered out; finished in 0.75s`), then `git stash pop` restored the
work tree. It is a disk-space/quota limit of this machine's tmpfs, not
a regression; the test was not modified or weakened. Free space at the
time: `/tmp` 3.9 G total, 2.4 G avail; `/home` 174 G, 41 G avail.

## Scope as implemented

Read the sysfs USB link facts (`speed`, `version`) during discovery and
surface them — human text only; nothing feeds the safety verdict, the
planner or any write path. No new crates; `furus-proto` and
`PLAN_VERSION` untouched.

1. **`furus_linux::model::Device`** — two new **last** fields, both
   `#[serde(default, skip_serializing_if = "Option::is_none")]`:
   - `usb_version: Option<String>` — the raw sysfs `version` spelling
     (the device's `bcdUSB`, e.g. `"2.00"`, `"3.20"`).
   - `usb_speed_mbps: Option<u32>` — integral negotiated Mbps. The
     fractional low-speed value `1.5` **cannot be carried in an integer
     field and reads as `None`** (documented on the field and in the
     TECHNICAL.md section); the Rufus wording `1.5 Mbps` is still
     pinned by `usb_speed_text`, which classifies on the raw sysfs
     spelling.
   `--json` changes only for devices whose link was actually read; note
   that `serde_json`'s map is alphabetical, so the wire keys appear as
   `usb_speed_mbps` then `usb_version` — the skip attributes pin
   *presence*, not order (pinned by
   `list_json_carries_usb_link_fields_only_when_present`).
2. **Reading** (`crates/furus-linux/src/sysfs.rs`) — `usb_link_of`
   walks the *resolved* device path upward (the transport chain) until
   one sysfs node carries **both** `speed` and `version` — the USB
   device node, the same level `vid_pid_of` finds
   `idVendor`/`idProduct` on — then reads both. Both attributes go
   through the existing `attr_text` boundary (`device_text`), so a
   hostile `version` can never fake a generation (`"3.20\x1b"` parses
   as nothing). The walk is gated on `device.usb` (final, after the
   udev `ID_BUS` merge), so a non-USB device is never walked and reads
   `None` even with same-named decoy attributes in its chain (pinned by
   `non_usb_chain_never_reads_link_facts`). Missing attributes / no
   such node ⇒ `(None, None)` — never an error, like every other
   discovery read.
3. **Pure formatting** (`model.rs`, shared by CLI and GUI; every
   device-derived string passes `furus_core::text::device_text`):
   - `usb_speed_text(speed: &str)` — Rufus 4.16 `usb_speed[]` wording
     keyed on the raw sysfs spelling: `"1.5"`→`"1.5 Mbps"`, `"12"`→
     `"12 Mbps"`, `"480"`→`"480 Mbps"`, `"5000"`→`"5 Gbps"`, `"10000"`→
     `"10 Gbps"`, `"20000"`→`"20 Gbps"`, `"40000"`→`"40 Gbps"`,
     `"80000"`→`"80 Gbps"`; unknown ⇒ `None` (no `"???"` placeholder).
   - `usb_generation_text(version: &str)` + private
     `parse_usb_version` — bcdUSB-aware: the minor's **tens digit**
     carries the generation step (`3.20` = USB 3.2, `2.01` folds into
     USB 2.0 — the same folding Rufus's `version_to_speed` applies);
     `4.1` already carries it; junk (`2.0x`, `x.00`, `3.`, `5.00`)
     ⇒ `None`. Mapping below, with the evidenced/inferred split.
   - `usb_link_text(version, speed_mbps)` — `USB 3.2 (10 Gbps)`;
     part-alone when only one fact is known; `None` with neither. The
     `version` is sanitised again here (defence in depth).
   - `usb_speed_warning(version, speed_mbps)` — the non-fatal
     downgrade note, firing **only** when a *known* 3.x/4.x version
     runs at ≤ 480 Mbps and both facts are readable:
     `USB 3.2 device running at USB 2.0 speed (480 Mbps); check the
     cable/port`. Never at 2.x, never at 3.x on 5 Gbps, never with a
     fact missing, never for an unknown future major (no label, no
     guess); a speed the wording table does not know still warns with a
     plain `N Mbps` rendering (test-pinned at 100 Mbps).
4. **CLI** (`furus list`) — the seven-column human line keeps its
   exact shape; the link info is appended (`  USB 3.2 (10 Gbps)`, Rufus
   casing — the scope's lowercase `usb 3.2 (10 Gbps)` was an
   illustrative shape; the "matching Rufus 4.16 wording" rule won) only
   when read, via `commands::list_device_line` (pure, unit-tested —
   `cmd_list` prints via `println!`). The downgrade note prints right
   after its device's line in the established `warning:  ` style via
   `commands::usb_warning_line`.
5. **GUI** — the device row label (`device_label`) and the info line
   both append the link text only when read; `DeviceSelection`
   (`state.rs`) carries `usb_version`/`usb_speed_mbps` so rendering
   needs no second lookup. The downgrade note rides the existing
   transient note (status line) at the moment it matters — user
   selection (`Session::select_device`) — replacing that path's
   unconditional `note = None`; a healthy link keeps the note cleared.
   No new colours, text only; the text building lives in the shared
   `model.rs` helpers plus `GuiState`'s selection copy (tested
   headless in `main_tests.rs`).

## Evidence: which mappings are backed, which inferred

Read directly from the Rufus 4.16 source
(`/tmp/opencode/rufus-4.16`, fetched from
`https://codeload.github.com/pbatard/rufus/tar.gz/refs/tags/v4.16`);
the same tables are visible in the local decompile
(`~/.gemini/antigravity/brain/dd40b066-6def-4edd-958c-610bfb8bf2bb/scratch/rufus-4.16/decompiled/functions/0x140057e50.c`)
and in the binary's strings (only `USB 2.1` exists as a 2.x display
string — no `USB 2.0` literal anywhere in the unpacked exe):

```c
const char* usb_version[USB_SPEED_MAX] = {
    "USB", "USB 1.0", "USB 1.1", "USB 2.1", "USB 3.0", "USB 3.1",
    "USB 3.2", "USB 4.0", "USB 4.1"
};  // See, USB Forum, it *REALLY* isn't that hard!!!
const char* usb_speed[USB_SPEED_MAX] = {
    "???", "1.5 Mbps", "12 Mbps", "480 Mbps", "5 Gbps", "10 Gbps",
    "20 Gbps", "40 Gbps", "80 Gbps"
};
```

`dev.h`: `USB_SPEED_LOW_1_5M // USB 1.0`, `USB_SPEED_FULL_12M //
USB 1.1`, `USB_SPEED_HIGH_480M // USB 2.0`, `USB_SPEED_SUPER_5G //
USB 3.0`, `USB_SPEED_SUPER_10G // USB 3.1`, `USB_SPEED_SUPER_20G //
USB 3.2`, `USB_SPEED_SUPER_40G // USB 4.0`, `USB_SPEED_SUPER_80G //
USB 4.1`. `dev.c` labels a device with
`usb_version[props.current_speed]` — **Rufus keys the generation label
off the negotiated speed, not the device's `bcdUSB`** — and
`version_to_speed(bcdUSB)` folds `0x0200`, `0x0201` and `0x0210` into
`USB_SPEED_HIGH_480M`, feeding only the `max_speed` downgrade note
(`NOTE: This a %s (%s) device operating at %s speed (%s)...`).

Therefore:

- **Evidence-backed (speed-index display table)**: `1.5 Mbps` →
  `USB 1.0`, `12 Mbps` → `USB 1.1`, `480 Mbps` → **`USB 2.1`** (that is
  what Rufus *displays* for every high-speed device), `5 Gbps` →
  `USB 3.0`, `10 Gbps` → `USB 3.1`, `20 Gbps` → `USB 3.2`,
  `40 Gbps` → `USB 4.0`, `80 Gbps` → `USB 4.1`; version rungs
  `1.10`, `3.00`, `3.10`, `3.20`, `4.00`, `4.10`, `2.10` inherit their
  labels through that same table (`2.10` → `USB 2.1` is the one 2.x
  mapping the display string pins).
- **Inferred (documented as such, never guessed in code)**:
  `2.00` → `USB 2.0` comes from the `dev.h` comment plus bcdUSB
  semantics, **not** from a Rufus display string — inside Rufus the
  evidence is genuinely ambiguous, because its display table would show
  `USB 2.1` for a `bcdUSB 2.00` device (speed-keyed label) while its
  own `dev.h` calls that speed `USB 2.0`. Furus resolves the conflict
  by deriving the label from the version the device itself reports and
  never from the speed; the speed is only ever used for the Mbps/Gbps
  text. Doc comments on `usb_generation_text` state exactly this.
- `2.01` folds into `USB 2.0` (mirrors `version_to_speed`'s
  `0x0201` arm — evidenced folding, label inferred as above).
- Unknown versions (`5.00`, junk, sanitiser-mangled) map to `None`
  everywhere — no invented label.

## Files changed

- `crates/furus-linux/src/model.rs` — two `Device` fields; four pure
  helpers + `parse_usb_version`; five new tests; `sample()` updated.
- `crates/furus-linux/src/sysfs.rs` — `usb_link_of` + `usb_speed_mbps`
  walk; `device_from_dir` fill (gated on `usb`); reference fixture
  seeds `speed=5000`/`version=3.00`; three new tests + fixture helper
  `seed_usb_stick_with_link` + field assertions.
- Mechanical `Device`/`DeviceSelection` literal updates (two new
  `None` fields): `furus-linux` `adapter.rs` (×7), `inspect.rs`;
  `furus-gui` `main_tests.rs`, `devices.rs`, `state.rs` (also the
  `DeviceSelection` struct + `select_device` copy), `analyzer.rs`,
  `run.rs`, `tests/helper_wire.rs`; `furus-helper` `unmount.rs`,
  `exec.rs`.
- `crates/furus-cli/src/commands/mod.rs` — `list_device_line` +
  `usb_warning_line` helpers, `cmd_list` prints both, doc comment.
- `crates/furus-cli/src/commands/tests.rs` — three new tests +
  `list_device` builder.
- `crates/furus-gui/src/main.rs` — imports; `device_label` link
  suffix; `device_info` link suffix; `Session::select_device` note.
- `crates/furus-gui/src/main_tests.rs` — two new tests.
- `TECHNICAL.md` — `### slice 8/9 part b: USB link diagnostics`.
- This handoff.

## Design decisions worth review attention

1. **u32 speed field vs the 1.5 Mbps case.** The scope pins
   `usb_speed_mbps: Option<u32>` but also demands a `1.5` fixture and
   `1.5 Mbps` in the formatting table. Resolution: the field carries
   integral Mbps only (`1.5` → `None`, documented on the field); the
   formatting helper classifies on the **raw sysfs spelling** (the
   same decimal string an integral u32 renders to), so `1.5 Mbps`
   stays testable and no value is rounded, truncated or faked. Real
   storage devices do not negotiate at 1.5 Mbps.
2. **Generation from `version`, never from speed** (scope rule) — even
   though Rufus itself speed-keys the label. This keeps the label
   truthful to the device and sidesteps the Rufus-internal 2.x
   contradiction; documented in both doc comment and TECHNICAL.md.
3. **Walk stop rule: one node carrying both attributes.** Scope
   wording ("until a node carries `speed` and `version`; read both").
   A node with only one of the two does not stop the walk. On real
   sysfs both live on the USB device node (one level above the hub's
   children), so this never splits the facts in practice.
4. **CLI casing** `USB 3.2 (10 Gbps)` — Rufus wording as the scope's
   "matching Rufus 4.16 wording" requires; the scope's lowercase
   example was read as shape, not casing (pinned by tests).
5. **GUI note placement** — only on user selection, not on every
   hotplug re-filter, so the status line does not flicker warnings over
   unrelated updates; the note mechanism is reused verbatim.

## Open items / not done

- Slice 9/9 (S40.9 save-to-image/VHD) untouched, as instructed.
- The environmental `write_win_image_index_overrides_a_saved_plan`
  failure will resolve on a machine whose tmpfs can hold the 2 GiB
  fixture; no code change was made for it.
- `git status` at handoff time: 14 modified files (list above), no new
  files except this handoff; `build/` (untracked) is the user's and was
  never staged or touched.
