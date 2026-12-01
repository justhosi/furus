# Technical Notes: furus

This document explains the architecture, design choices, data flow, dependencies, and trade-offs of the `furus` codebase, with a specific focus on the S21 Windows To Go implementation.

---

## 1. Overall System Architecture & Principles

`furus` is a clean, from-scratch implementation of the original Windows utility written in Rust for Linux. It reproduces its on-disk layouts, bootloader installation logic, and partition schemes without copying code from the upstream C codebase.

### Workspace Crate Architecture

The repository is organised as a Cargo workspace with strict privilege and responsibility separation:

* **`furus-proto`**: Shared wire contract between the CLI, GUI, and the privileged daemon. Defines versioned `Plan`, `Confirm`, and structured event streaming schemas, plus the reader for the helper's JSONL event wire (`events::from_jsonl_line`, `LineError`). Serialises deterministically to JSON.
* **`furus-core`**: Unprivileged foundational library. Contains:
  * In-memory filesystem writers (native FAT32, native exFAT) and external tool drivers (NTFS, ext2/3/4, UDF).
  * Partition table parsers and generators (MBR, GPT).
  * Read-only image decoders: ISO9660 with Joliet/Rock Ridge, UDF reader, and container readers (VHD, VHDX, qcow2, FFU).
  * Superblock probing, safety checks, and target classification.
  * Dependency-light by design: `#![forbid(unsafe_code)]`, no async runtimes, no logging frameworks.
* **`wimlib-sys`**: Minimal, safe FFI bindings over `libwim` for inspecting and extracting WIM/ESD/SWM archives without dragging Windows binaries or Wine into the Linux environment.
* **`furus-linux`**: Linux-specific platform adapter. Interacts with `/sys`, `/proc`, `/run/udev`, and block device nodes. Handles mounting, disk discovery, partition enumeration, and block ioctls.
* **`furus-helper`**: Privileged daemon executed via Polkit/D-Bus or run directly as root. Confirms plan cryptographic digests and executes pipeline steps within isolated namespaces where needed.
* **`furus-cli`**: CLI binary (`furus`) exposing inspection, analysis, planning, and writing capabilities.
* **`furus-gui`**: Slint-based graphical user interface front-end (S24): an unprivileged Slint 1.19.0 window over a headless `GuiState`, plus the client half of the helper IPC seam (`ipc`: transport trait, pkexec transport, session-scoped event stream, sticky cancel); it never runs as root and never writes to a device.
* **`xtask`**: Repository maintenance automation (binary size enforcement, parity ledger validation against the upstream 4.15 utility, asset integrity verification).

---

## 2. S21: Windows To Go Architecture & Design

Slice 21 (S21) implements full support for Windows images, focusing on the Windows To Go deployment flow: converting a Windows installation ISO (or raw WIM) into a bootable Windows environment on a removable target.

### 2.1 Partition Layout (`LayoutKind::WindowsToGo`)

Windows To Go requires a multi-partition layout on a GPT disk:
1. **Partition 1: EFI System Partition (ESP)**
   * Size: 100 MiB (204,800 sectors at 512-byte LBA).
   * Filesystem: FAT32.
   * Type GUID: `c12a7328-f81f-11d2-ba4b-00a0c93ec93b`.
   * Label: `EFI System Partition` / `ESP`.
2. **Partition 2: Microsoft Reserved Partition (MSR)**
   * Size: 16 MiB (32,768 sectors).
   * Filesystem: Unformatted raw space.
   * Type GUID: `e3c9e310-0b45-43a6-a86b-e8e642d14f00`.
3. **Partition 3: Windows OS Data Partition**
   * Size: Remaining capacity of the disk.
   * Filesystem: NTFS.
   * Type GUID: `ebd0a0a2-b9e5-4433-87c0-68b6b72699c7` (Basic Data).
   * Label: `Windows`.

### 2.2 Execution Pipeline

A Windows To Go installation runs through the standard pipeline steps with a critical distinction: **no separate `Write` step is executed**.
- Standard ISO writes copy or stream the raw image directly onto a volume.
- In contrast, `--bootloader windows` handles image extraction and system provisioning directly inside the `bootloader` step:
  1. `Wipe`: Clears partition signatures and initial/trailing sectors.
  2. `Mklabel`: Writes the GPT table.
  3. `Mkpart`: Creates ESP, MSR, and Data partitions according to the WindowsToGo layout.
  4. `Mkfs`: Formats the Data partition as NTFS using the system's `mkntfs` tool.
  5. `Bootloader` (`BootloaderMode::Windows`):
     - Formats the 100 MiB ESP partition as FAT32 natively via `furus-core` (without mounting or invoking external utilities).
     - Applies the selected image index from `install.wim` (or `install.esd`) onto the mounted NTFS partition via `wimlib-sys`.
     - Builds the Boot Configuration Data (BCD) stores for both UEFI and BIOS firmwares.
     - Places boot managers (`bootmgfw.efi`, `bootmgr`), font support files, and memory diagnostics.
     - Edits the target's offline registry hives to configure SAN policy and disable WinRE recovery.
  6. `Finalize`: Flushes filesystem caches, syncs block devices, and clears temporary mounts.

---

## 3. Key Technical Decisions & Innovations

### 3.1 BCD Store Generation (Registry Hive Manipulation in Pure Rust)

Windows requires binary BCD stores formatted as Windows Registry hives (`regf` format). Historically, creating BCD on Linux required invoking `bcdboot.exe` under Wine or pulling in complex dependencies.

**Decision**: Implement a pure-Rust BCD engine using `BCD-Template` extraction.
- Windows installation media carries a template hive at `\Windows\System32\config\BCD-Template` inside `install.wim`.
- `furus-core` parses this `regf` hive and, the way Microsoft `bcdboot` does, CLONES fresh OS-loader and resume objects from `BCD-Template` rather than patching the template objects in place. On UEFI the fresh loader is `{3796cdc8-e33b-11f1-b950-525400123456}` and its resume object is `{3796cdc7-e33b-11f1-b950-525400123456}` (BIOS variants end in `...123457`). The template objects to clone are resolved by fixed GUID first; for custom templates where that GUID is absent, a bounded scan of `Objects/*` matches the `Description\Type` REG_DWORD bitmask (`0x10200003` OS loader, `0x10200004` resume), with an `accept` predicate that skips unusable candidates so one malformed or unsuitable object cannot break store construction. It then:
  - repoints `{bootmgr}` at the fresh loader (`23000003`, `24000001`) and resume object (`23000006`), and gives `{bootmgr}` its own `11000001` device pointing at the ESP (system/data partition on BIOS);
  - writes the loader's `12000004` description derived from the applied WIM image name (for the eval image: `Windows 11 Enterprise Evaluation`). **This element is REQUIRED**: without a non-empty loader `12000004`, bootmgr rejects the store and the boot lands in Recovery with `0xc0000001`. The caller (`run_windows`) therefore always supplies a non-empty description (WIM image name, then description, then a `Windows` fallback), guarded by a regression test that reads the on-disk BCD.
  - writes the resolved locale to `12000005` and the 8-byte `REG_BINARY` encodings that `bcdboot` uses (`25000020`, `250000c2`, `25000008`) at all four locale sites, and sets `{memdiag}`'s device to the ESP. Locale precedence is: a locale supplied from the applied tree → the BCD-Template's own `12000005` → `en-us`. `to_go::install()` discovers the locale via `boot_files::locale_from_tree()` (case-insensitive `.mui` entries under `Windows/Boot/EFI/<locale>/`, symlinks skipped), falling back to `bcd::locale_in_template()`. A supplied locale is validated before any parse/mutation and is written verbatim (e.g. `de-DE` stays `de-DE`; there is no normalization), with `en-us` when the template carries no valid locale.
- **Verification**: A known-good reference BCD was regenerated by running real `bcdboot` inside WinPE on the written image, then A/B boot-tested. Our output has 18 objects (the 16 template objects plus the fresh loader/resume; the two superseded template loaders are retained but inactive). Every ACTIVE object matches the `bcdboot` reference element-for-element (modulo per-disk GUIDs), with valid header checksums. The A/B test proved the loader `12000004` description is load-bearing: a known-good BCD with that single element removed fails with `0xc0000001`, while ours with it added boots past bootmgr.

### 3.2 Registry Tweaks for Portable USB Operation

Running Windows from a USB drive requires modifying target offline registry settings before first boot:
1. **SAN Policy 4 (Offline Internal Disks)**:
   - Sets `Storage\Policies\SanPolicy = 4` in `SYSTEM\ControlSet001\Services\partmgr\Parameters`.
   - Prevents Windows To Go from mounting or altering internal hard drives of host machines it boots on.
2. **WinRE Disabled**:
   - Removes or disables recovery redirects to avoid boot failure loops if recovery partitions are absent on portable media.

### 3.3 Hardware Concurrency and Kernel Mount Races

During real hardware validation against real USB devices and loop images, several subtle Linux kernel block-layer and automount interactions were diagnosed and resolved:

1. **Partition Node Naming by Kernel Rule (`3dab9ff`)**:
   - The Linux kernel appends `p` to partition numbers only when the parent disk node ends in an ASCII digit (`/dev/loop1` -> `/dev/loop1p3`, `/dev/nvme0n1` -> `/dev/nvme0n1p3`), but appends directly for letter-ending devices (`/dev/sdb` -> `/dev/sdb3`). `furus` now strictly models this kernel rule, ensuring synthetic and unpopulated disks resolve partition paths correctly.
2. **Pre-mount Release of Existing Mounts (`0171dcb`)**:
   - Desktop environments run automounters (such as `udisks2` / `udiskie`) that automatically mount partitions when `mkfs` finishes. The Linux `ntfs3` driver refuses secondary mounts with differing mount flags (`EBUSY`). The mounting logic explicitly inspects `/proc/self/mountinfo` and releases existing claims on the target partition node before issuing `mount(2)`.
3. **Releasing Whole-Disk Handle Before Partition Mount (`7cc42d4`)**:
   - The whole disk was held open with `O_RDWR | O_EXCL` for raw partition table and BCD identity inspection. The Linux kernel rejects mounting any individual partition (`Can't open blockdev`, `EBUSY`) while an exclusive handle on the parent disk is alive. `run_windows` explicitly releases the disk handle after reading geometry and raw identifiers, prior to mounting ESP and data partitions.
   - Nothing on the post-release path may reopen the disk either. `DeviceOpener::partition()` re-opens the parent disk `O_RDWR | O_EXCL` and caches that handle, so reading the data partition's capacity through it (as `run_windows` once did, to pass `apply_ntfs` its pre-flight `capacity`) re-created the very claim the release had dropped, and the following data mount failed with `EBUSY`. The capacity now comes from the stamped plan geometry (`data_window(LayoutKind::WindowsToGo, TableKind::Gpt, sector_size, size)`), the same window the BCD identity and the opener's partition window use, so the released disk stays closed until a mount needs it. Opening the partition volume is the only such reopen on this path; `partition_path()` just names the node.
4. **Stale Mount Eviction for Exclusive Open (`4bfa5b0`)**:
   - Reopening the disk exclusively when automounters immediately claim new partitions failed with `EBUSY`. `DeviceOpener::open` checks the mount table on busy errors, tears down any stale automounts matching the disk or its partitions, and executes a controlled retry.

### 3.4 NTFS Post-Format VBR `HiddenSectors` Guarantee

Windows recognises an NTFS partition as the system volume only when the VBR's `HiddenSectors` field (u32 LE at byte offset `0x1C`) holds the partition's start LBA. The NTFS formatter passes that geometry to the external `mkntfs` as `-p <start> -H 255 -S 63` (hidden sectors, heads, sectors per track) alongside `-f [-L <label>] -c <cluster>`, using the same large-disk CHS values the FAT32 side's BPB carries.

Older `mkntfs` builds and cross-distro packages may silently ignore `-p` and leave `HiddenSectors` as zero, so the geometry flags alone are not trusted. After `mkntfs` completes and the VBR has been verified, `fs::ntfs::patch_hidden_sectors` reads the four-byte field, writes the requested partition start LBA when it differs, and re-reads it to confirm the write persisted. The operation is a single 4-byte `write_all_at` on a read+write handle the function opens itself, so it cannot corrupt the rest of the VBR; it is a no-op when geometry was not requested or the field is already correct. Unit tests cover the patch directly and pin its call site inside `format_with` (after a format through a stub formatter, the field equals the partition start LBA).

The backup / alternate boot sector is intentionally out of scope: this guarantee covers the primary VBR only, which is the one Windows reads for the boot path.

### 3.5 WIM Apply Pre-Flight and Optional Strict Linking

**NTFS overhead reserve.** WIM apply refuses a target whose free space cannot cover the decoded payload *plus* a conservative NTFS overhead reserve. `required_with_ntfs_overhead(required)` computes `required + max(64 MiB, required / 50)` with saturating arithmetic (a 64 MiB floor or 2% slack, whichever is larger). Both pre-flight paths enforce it: `apply()` against `mounted.free_bytes()` and `apply_ntfs()` against `capacity`, each rejecting with `CoreError::InvalidInput` before any write begins. The reserve is deliberately generous — exact NTFS metadata/compression overhead cannot be predicted from the WIM alone — so a target that would technically fit can be rejected.

**Opt-in strict linking (`wimlib-sys`).** By default `wimlib-sys` builds gracefully without a system `libwim`: `build.rs` probes for the library and, when absent, still compiles an unbound stub (`linked() == false`) rather than failing the build. The opt-in `strict-link` Cargo feature turns a missing library into a compile-time `compile_error!` (it also trips under `WIMLIB_SYS_FORCE_UNLINKED=1`). Default builds are unchanged and the feature adds no dependency.

**Deterministic regf mutation property test.** `regf.rs` carries a test-only, seeded (xorshift64*, no dependency, fixed seed) property test that runs 500 sequences × 20 randomized mutation operations — 10,000 verified steps — against a `BTreeSet`/`BTreeMap` shadow model. After every step it re-serializes the hive, re-parses it, recomputes/validates the header checksum and calls `check_bins()`, then compares `find_child` / `find_value` / `read_value` / `element_value` and the exact child/value sets on the reparsed hive against the shadow, catching silent corruption. Operations cover root and nested key adds (with and without a model), element/value writes and overwrites, removals, explicit `append_hbin()`, and churn drain/refill. Documented deviation: this editor's `alloc()` caps a single cell at `HBIN_USABLE` (4064 B) and cells cannot span `hbin` pages (there is no `db` big-data path), so the test uses 4–4056 B payloads and forces cross-bin growth through many near-page-size values plus `append_hbin()`, rather than a single 16 KiB value. No production fix was required; four alternate seeds also passed.

### 3.6 S23: Shared Plan Builder, Bootloader Submodules & Bad-Blocks Reconciliation

**Shared provisional plan builder (`crates/furus-core/src/planner/`).** The plan construction that lived in `crates/furus-cli/src/plan.rs` (1,162 lines) moved into `furus-core` so the CLI and the S24 Slint GUI call the same rules instead of a copy. The module exports:

* `BootloaderOpt` — the `--bootloader` selector with `mode()` (plan's `furus_proto::BootloaderMode`) and `layout()` (`Single`, `UefiNtfs` or `WindowsToGo`). `crates/furus-cli/src/plan.rs` keeps only a `clap::ValueEnum` twin of the same shape plus a `From` conversion (85 lines), so the flag spelling stays part of the CLI contract and `clap` never enters `furus-core`.
* `Options` — `scheme`, `target`, `filesystem`, `label`, `cluster_bytes`, `quick_format`, `iso_mode`, `bootloader`, `msdos_dir`, `bad_blocks`, `verify`, `persistence`, `show_all`, `confirmed_serial` (the same fields the CLI flags filled before).
* `write_mode()` — the transfer mode: content wins over the extension (`Iso`/`Raw` and the compressed kinds stream by `Dd`, containers by `Copy`), the extension is only a tiebreaker for `Unknown` content, and `iso_mode` flips tree-walkable images to `Copy`.
* `steps()` — `Wipe` → `Mklabel` → `Mkpart` → `Mkfs` → [`Write`] → `Bootloader` → `Finalize`. `msdos` and `windows` plan no `Write` step (the former must place `IO.SYS` first on the fresh volume, the latter applies the WIM in the bootloader step); `windows` also overrides `--filesystem` to NTFS in both the options and the mkfs step; `uefi-ntfs` forces `Copy`.
* `build()` — refuses the mode/filesystem pairings (`uefi-ntfs` needs NTFS or exFAT, `freedos`/`kolibri`/`msdos` need FAT32, `msdos` needs a non-empty `msdos_dir` and `--msdos-dir` is refused with any other mode), then seals the `Plan` and recomputes its confirm SHA-256.
* `DeviceProbe` / `DeviceFacts` — the platform boundary. `furus-core` only *grades* the facts: without `--dry-run` a missing path is a device refusal and an existing non-block path a safety refusal, with `--dry-run` both are planned with `block_device: false`; when `facts` is present the mapper fields (`size_bytes`, `serial`, `model`, `sysfs`) ride into the plan and `block_device` is forced true, because a discoverable device is a block device on its root. The refusal messages are the pre-extraction ones, verbatim. `furus-linux` fills the probe: `probe_device(path, sysfs)` (`std::fs::metadata` + sysfs discovery) and `plan_device_ref(&Device)` for an already-selected device model. `crates/furus-core/Cargo.toml` still lists no `furus-linux`, so the S23 hard constraint holds.
* `PlanError { Device, Safety, Usage, Confirm }` replaces `furus_cli::Fail` inside the builder; `main.rs::fail_from_plan` maps it back to exit 2 (`device`), 3 (`safety`), 1 (`usage`) and 4 (`json`, the confirm-hash case). CLI flags, `PLAN_VERSION` 6 JSON, and exit codes 0–7 are unchanged.
* The image inspection preamble moved to `furus_core::image::{inspect, file_size, detect_file}` (`ImageInfo`: path, size, SHA-256, magic-only kind — field for field `furus_proto::ImageRef`). `crates/furus-cli/src/image.rs` is a 9-line re-export surface that keeps the historical `image_size` spelling for `checksum`.

**Bootloader submodules (`crates/furus-core/src/pipeline/bootloader/`).** The 7,602-line `bootloader.rs` became:

| File | Lines | Contents |
|---|---|---|
| `mod.rs` | 735 | shared dispatch (`install_tree`, `run`), the `Installed` report vocabulary, `DiskView`/`gap_end` and the post-MBR-gap bound the BIOS arms share |
| `syslinux.rs` | 94 | Syslinux 4.07/6.04 (VBR graft, stage file, companions, `syslinux.cfg`) |
| `grub2.rs` | 94 | GRUB2 BIOS record + `core.img` + UEFI payload |
| `grub4dos.rs` | 72 | GRUB4DOS record + `grldr` |
| `dos_kolibri.rs` | 243 | FreeDOS, KolibriOS, MS-DOS and their `run_msdos` arm |
| `uefi_ntfs.rs` | 129 | UEFI:NTFS shim + ESP window |
| `windows.rs` | 561 | Windows To Go arm: identity, BCD, apply, boot files |
| `tests/` (`mod`, `dos`, `grub`, `run`, `syslinux`, `uefi`, `windows`) | 3,553 | the 52 unit tests, fixtures and test doubles |
| `end_to_end/` (`mod`, `qemu`, `qemu_boot`) | 2,225 | the 9 end-to-end tests, the QEMU VGA capture harness and the 4 QEMU boot tests |

No public item changed: the arms and the submodules stay private (`pub(super)`), `Installed`, `install_tree` and `run` keep their `pub(crate)` signatures, and `end_to_end` stays a `#[cfg(test)] pub(crate) mod` with `seed_exe_assets` still reachable as `pipeline::bootloader::end_to_end::seed_exe_assets`. Every file is under 1,800 lines (largest: `end_to_end/mod.rs`, 1,646).

One observable side effect: the four QEMU boot tests are now at `pipeline::bootloader::end_to_end::qemu_boot::*` instead of `...::end_to_end::*`. That is a module-path rename only — the test bodies are unchanged (their token stream is identical to the pre-split file), all 61 `#[test]`s still exist, three of the QEMU tests execute (they gate on `qemu-system-x86_64 --version`) and `grub4dos_boots_to_its_prompt_in_qemu` keeps its pre-existing `#[ignore]` behind `FURUS_TEST_GRLDR`. Nothing in the tree, docs or CI filtered those names. The release binary grew 1,184 bytes from the reshuffle, so `size-baseline.json` was refreshed to 1,810,200 (budget 3 MB, measured by `cargo xtask size`).

**Bad-blocks reconciliation.** `mkfs.rs` still claimed the surface scan "arrives in slice 9", but `pipeline::badblocks` has ridden in the wipe since S09. The module docs now say what the code does: a full format (`quick == false`) only zeroes the partition (one `Message`, no `Progress` samples, framed by `StepStarted`/`StepFinished`), and the destructive surface scan is a separate opt-in pass — `pipeline::badblocks`, invoked at the end of `wipe::run` when `RunOptions::badblocks` is set — that reports through the event-level `"badblocks"` pseudo-step (its own `Progress` samples plus pass/summary `Message` lines) and finishes before `Mklabel`/`Mkpart`/`Mkfs` start. The two knobs are independent; with both on, the scan comes first and the format's zero pass overwrites the pattern writes. No behaviour changed — only the documentation and the test that pins the order.

---

### 3.7 S24: Slint shell, dependency pin and the GUI-never-root split

**Shape of the crate.** `furus-gui` is one library (`src/lib.rs` → `state.rs`, plus the Slint-free `devices.rs` and `analyzer.rs` added in C3 and C4) plus one binary (`src/main.rs`). `GuiState` (C1) is the whole form as pure data: selected device, boot image, image option, scheme, target, filesystem, cluster size, labels, quick format, bad-blocks passes, plus `image_option_enabled()` / `filesystem_enabled()` / `status_text()` / `start_enabled()` / `build_plan()`. It owns no UI types and is tested headless. `ui/main.slint` (250 lines) is presentation only: every model, selection, enabled and `visible` flag is an `in`/`in-out` property and every interaction is a `callback`, so the `.slint` file contains no lists, no defaults and no scheme/target/filesystem rule.

**Data flow.** One direction only. A callback mutates `GuiState`, then `render()` pushes the whole state back out (combo models are `ModelRc<SharedString>` built in Rust from the label tables in `main.rs`; selections are the wire enum reformatted as text). Nothing is read back out of the UI except the two `checked` toggles, which are read from the two-way-bound property the click already updated. START only *describes* a plan (`describe_plan`); no write path exists in this crate. Because C2 had no worker threads, every state change happened on the event loop; C3 and C4 add the two worker paths (below), where `slint::invoke_from_event_loop` is the only legal way in.

**Hotplug path (C3).** `devices.rs` owns discovery (`sysfs::enumerate` + `sysfs::filter`, with the internal-disk warning), a `DeviceWatcher` worker on a `std::thread`, an injectable publish seam and the `DeviceListState` reducer; it has no Slint import, so it is tested headless against fake snapshots. `main.rs` keeps everything Slint: the worker sends `DeviceUpdate` snapshots over `std::sync::mpsc` to a dispatcher thread whose only job is `slint::invoke_from_event_loop`, so every `GuiState` and model mutation, and every `render()`, runs on the event loop — the session is an `Arc<Mutex<…>>` whose lock exists only to make the handle `Send`/`Sync`. The watcher is bounded by a 100 ms wait, so a CLOSE (or the window manager closing the only window) ends `ui.run()` and is followed by a joined worker and a joined dispatcher (the closed channel ends the dispatcher). Selection stability is by stable identity (`Device::identity`), never by index: an accepted snapshot keeps the selected device while it is still present and clears it — through `GuiState::clear_device`, so the plan and START follow — when it is gone. A snapshot is discarded when its epoch differs from the current selection epoch or its sequence is not newer than the last accepted; the worker tags a snapshot with the epoch it reads when the wait completes, so work that began before a user choice but finished after it still lands (with the choice preserved), while a publication already queued before the choice cannot overwrite it. A *rejected* snapshot is dropped rather than requeued, so the list can lag until the next real device change; the window is one epoch load wide and the watcher only publishes changes.

**Image analyzer (C4).** `analyzer.rs` is Slint-free: `AnalyzerWorker` is a `std::thread` fed by `std::sync::mpsc`, and the production seam (`spawn_production`) is two-phase since S33.7: phase 1 runs `furus_core::image::inspect_metadata` — file size and magic-only container kind, no hashing — plus `furus_core::report::analyze_file` for the Windows-ness, BIOS/UEFI boot paths, distro, labels and WIM editions, published as `AnalysisPhase::MetadataReady` so the form populates in <50 ms; phase 2 is a cancellable streaming SHA-256 via `furus_core::hash::hash_file_cancellable` on the same worker, emitting throttled `DigestProgress` updates and then `DigestReady`, stored on `BootSelection.sha256: Option<String>`. `GuiState::build_plan` refuses a missing or non-64-lowercase-hex digest so no placeholder hash is ever sealed, and re-selecting an ISO cancels the in-flight hash. The worker drains queued selections and analyses only the newest one, so a burst of clicks cannot queue unbounded work behind a long hash. `AnalysisCoordinator` owns a monotonically increasing request id that is assigned at selection, *before* the selection reaches the worker, together with the selected path; a published `AnalysisResult` is applied only when both the id and the path still match the latest pending request, and is otherwise discarded without mutating anything at all — not the facts, status text, progress, enabled flags or the provisional plan (a re-selection of the same file is told apart by the id alone, a mis-routed result by the path alone). An accepted phase clears the pending request and applies it through `GuiState::apply_image_metadata` (then `apply_image_digest` when `DigestReady` arrives) or a named failure through `GuiState::fail_image_analysis`, so a later selection always starts from a clean pending slot. The analyzer supplies facts only: `GuiState` still owns every default and enabled flag and `planner::build` still owns every compatibility rule. CHECKSUM displays the digest the analysis already computed — it never re-reads the file and touches no network. `main.rs` keeps the Slint half: the worker publishes into a channel drained by a dispatcher thread that only calls `slint::invoke_from_event_loop`; START is gated by `GuiState::start_enabled()` and pressing it reports the plan or the planner's refusal (it writes nothing); if pressed while the digest is still pending it sets `start_pending_digest` and the confirmation dialog opens automatically once `DigestReady` arrives, never sealing a placeholder. `AnalyzerWorker::shutdown` sends `Stop` and joins after a 2 s bounded wait, so a worker still inside one analysis is detached rather than joined unbounded, and a closed publish channel ends the worker without a panic.

**Dependency pin (A7).** `slint = "=1.19.0"` with `default-features = false` and exactly `std`, `compat-1-2`, `backend-winit`, `renderer-software`; `slint-build = "=1.19.0"` compiles `ui/main.slint` from `build.rs`; `rustix = "=1.1.6"` (`std` + `process`) supplies `geteuid` because `std` cannot report the effective uid without `unsafe`. Verified feature set at build time: `slint v1.19.0 backend-winit,compat-1-18,compat-1-2,renderer-software,std` — no femtovg/skia renderer, no Qt, no GTK, no webview. Cost of that pin, all of it transitively forced: the lock grows 102 → 567 packages and duplicates a few crates that cannot be unified across majors (`zbus` 5.19.0 for Slint's portal support next to `zbus` 6.2.0 for `furus-helper`; `rustix` 0.38.44/1.1.6, `thiserror` 1/2, `toml` 0.8/1.x), and the winit backend pulls async plumbing (`zbus`'s `async-io`) that this crate never calls — there is no `tokio`, no `async-std` and no `async` code in `furus-gui`.

**Licence policy.** Dependencies are `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0`. `deny.toml` accepts **only** the GPL-3.0-only branch, as per-crate `[[licenses.exceptions]]` pinned to `@=1.19.0`, so a Slint bump re-opens the list for review; the proprietary branches are never accepted. `BSL-1.0` (MIT-equivalent) is allowed for `clipboard-win`/`error-code`, which are Windows-only and verified absent from the Linux graph (`cargo tree -i` finds no path). Six RUSTSEC advisories are scoped-ignored; all six are `informational = "unmaintained"` with `patched = []` (chrono, ttf-parser, zvariant, zbus_names, zvariant_derive, pin-utils), so none masks a vulnerability and none has an available fix.

**Unsafe enforcement (contract 0.4.4).** `src/lib.rs` keeps `#![forbid(unsafe_code)]`, so every business-rule line in the crate is under the hard lint. The binary target uses `#![deny(unsafe_code)]` instead: `slint::include_modules!()` expands to vtables that hardcode `#[allow(unsafe_code)]`, and an `allow` under a crate-level `forbid` is a hard error (E0453, 24 occurrences — try it). There is no `unsafe` block and no `#[allow(unsafe_code)]` anywhere in hand-written `furus-gui` source, and the workspace `[workspace.lints.rust] unsafe_code = "deny"` would reject one, so hand-written code is still gated. Isolating `include_modules!()` in a second internal crate would restore the literal `forbid` on `furus-gui` without removing one line of generated unsafe — it moves the exception out of the audited crate and adds a workspace member — so it was rejected as bookkeeping.

**Startup policy (A9, contract 0.4.6).** `--version`, `--help` and `-h` are matched on `argv[1]` and return from `main` before any Slint call, before the display is touched and before the euid check, which is why they work with both `DISPLAY` and `WAYLAND_DISPLAY` unset. Otherwise `startup_refusal(process::geteuid().as_raw())` decides: a pure `fn(u32) -> Option<String>` that returns the refusal text for euid 0 and `None` for anything else, so the rule is unit-testable on a normal desktop. The text names both halves of the split (unprivileged GUI, `furus-helper` for privileged work) and states there is no override flag; no environment variable or argument can bypass it.

**Device access (contract 0.4.5).** Reads only: `sysfs::enumerate`/`sysfs::filter` for the startup device list and a read-only `inotify`/poll watch on `/sys/class/block` through `furus_linux::DeviceWatcher` (C3; the crate's only `/sys` literal is `SysfsRoot::new("/sys")` in `start_live_watcher`), `/proc/self/mounts` for the mount summary, and, on the selected image, `furus_core::image::inspect_metadata` plus `furus_core::report::analyze_file` in a fast phase-1 pass followed by a cancellable `furus_core::hash::hash_file_cancellable` SHA-256 in phase 2, all on the analyzer worker thread (C4, S33.7). There is no `open(..., O_RDWR)`, no `OpenOptions::write`, no `mkfs` and no `ioctl` in the crate (the only `OpenOptions`/`fs::write` calls are test fixtures under `std::env::temp_dir()`). Image selection is owned by `crates/furus-gui/src/picker.rs` (S32): it first calls the native XDG Desktop Portal `FileChooser.OpenFile` over a session-bus connection via the already-present zbus crate, and only falls back to spawning `zenity` or `kdialog` with `std::process::Command` and no shell when the portal is unavailable. C4 replaced the synchronous *analysis* of the picked path; S32 replaced the picker itself with a portal-first chain. No new external dependency was added, so the dependency budget stays closed.

**Size (contract 0.4.8).** `furus-gui` went 284,008 → 11,541,312 bytes against the unchanged 12,000,000 budget (≈458 KB headroom), and 11,541,312 → 11,566,272 (+24,960) once C3 added the device list and watcher, leaving ≈434 KB headroom, and 11,566,272 → 11,602,240 (+35,968) once C4 added the analyzer worker and its wiring, leaving 397,760 bytes of headroom. `furus-helper` moved 1,385,080 → 1,405,992, which is *not* a source or dependency change: the same tree built alone with its own `CARGO_TARGET_DIR` gives 1,384,904 bytes (`cargo build --release -p furus-helper`) and 1,405,992 under `--workspace` (+21,088). `rustix` 1.1.6 is a single package instance shared by `furus-helper` (direct) and the Slint/winit tree, so `--workspace` unifies features and adds `mm`, `shm` and `system` to the shared build. The A7 pin cannot remove that. `furus` also moved 1,810,200 → 1,809,576 (−624) against the same lock refresh; no CLI source changed. `BINARY_BUDGETS` is untouched and every baseline value came from `cargo xtask size --write-baseline` on the reviewed tree.

---

### 3.8 S25: the client-side IPC seam and the shared JSONL reader

**Where the wire parsing lives (A9).** The helper already streams one `Event` per JSONL line (`furus-helper --plan <file> --progress jsonl`) and exports the same three events as D-Bus signals on `org.furuslinux.Helper1` (`Execute` → session id, `Cancel(session)`, and the `progress`/`log`/`done` signals). Reading that stream is a *client* concern, but the wire contract is shared by both halves of the privilege split, so the reader lives in `furus-proto` next to the types it parses rather than in `furus-gui`: `events::from_jsonl_line` and `events::LineError` are defined there and re-exported from the crate root (`furus_proto::{from_jsonl_line, LineError}`). `furus-gui` therefore keeps no parser and no tag list of its own, and neither crate gains a dependency.

**Error taxonomy.** `from_jsonl_line` reports exactly four failures, each named instead of folded into serde's generic enum error:

| Variant | When |
|---|---|
| `LineError::Empty` | the line is empty once a trailing `\r` and the surrounding ASCII whitespace are removed |
| `LineError::Json(String)` | not JSON, not an `Event` shape, trailing data on the line, or input past serde_json's 128-deep recursion limit |
| `LineError::UnknownKind(String)` | the `kind` tag is not `progress`, `log` or `done` — checked before the enum deserialiser, so the report names the offending value |
| `LineError::VersionTooHigh { found, supported }` | a `Done` line whose `version` exceeds `EVENT_STREAM_VERSION` |

The accepted tag list is kept in step with the `Event` enum's serde `kind` tags on purpose: unknown kinds fail closed (PLAN §2), and adding a variant is a schema change that bumps `EVENT_STREAM_VERSION`. A round-trip test serialises every `Event` variant and asserts the parser accepts it back, and `ipc::EventStream`'s session match is exhaustive (no wildcard), so a new variant is a compile error rather than a silently discarded event.

**The version rule has one home.** `Completion::check_version` is the only place that compares a stream version against `EVENT_STREAM_VERSION`, and `from_jsonl_line` applies it to every `Done` line. Only *newer* streams are refused; an equal or older version parses. `Completion.version` is the stream version and never `PLAN_VERSION`, and tests pin both (`EVENT_STREAM_VERSION == 1`, plan schema `== 6`).

**Trust boundary in `Display`.** `LineError` reaches the UI through `IpcError::Protocol`, whose `Display` is what the GUI renders as status text. The unknown tag is producer-controlled, so the `Display` impl passes it through `escape_debug`: a tag carrying ESC or a newline renders as an escape, not as a raw byte the UI would interpret. `LineError::Json` needs no such treatment — serde's own messages render string values with `{:?}`, so they are escaped already.

**Transport seam.** `furus-gui::ipc` exposes one trait, `HelperTransport::start(&mut self, &Plan) -> Result<Started, IpcError>`, with `Started { session, events, cancel }`: `events` is a blocking `Iterator<Item = Result<Event, IpcError>>` and `cancel` is a `CancelHandle`. `IpcError` has four arms — `Unavailable`, `Spawn`, `Protocol(LineError)` and `Transport` — so a missing helper, a failed spawn/channel and a bad line stay distinguishable. Two transports ship (the pkexec reader thread, S25 slice 2, and the D-Bus client, slice 3); both fit only because the seam is sync (A8). Selection is composition-root policy, not transport logic: `open_helper(prefer_dbus)` picks a client on an injected probe and `start_with_fallback` retries once through a freshly built pkexec transport only when the preferred `start` returns `Unavailable` — an `AccessDenied`/`Transport` failure is returned unchanged and never re-prompts a user who already refused:

* **pkexec reader thread (shipped)** — `ipc::pkexec::PkexecTransport` runs `furus-helper --plan <file> --progress jsonl` under `pkexec`, reads the child's stdout line by line on a plain `std::thread` and feeds the iterator through the same `from_jsonl_line` as above. No bus and no second authorisation prompt; the temp-file, argv, timeout and terminal-synthesis contracts are spelled out in "The pkexec transport" below.
* **D-Bus client (implemented)** — `org.furuslinux.Helper1` on the system bus: `Execute(plan_json) -> session_id`, `Cancel(session_id)`, and the `progress`/`log`/`done` signals. zbus 6 is async-only (the blocking API is gone), so the client drives its proxy with `zbus::block_on` on **its own** `std::thread` — never on a runtime task — and hands the resulting events to the same blocking iterator. That thread is also why the seam is an `Iterator` and not a callback. Signals are converted in `furus-gui` and serialised to JSONL so the shared `from_jsonl_line` parser stays the only reader; the signal's lossy `percent` is ignored and percent derivation is delegated to `Progress::new`. `Done` carries no version, so the client stamps `EVENT_STREAM_VERSION`.

`EventStream` demultiplexes by session: a line whose `session` is not the started run's is discarded, the first `Done` is surfaced and makes the stream terminal (`None` from then on, even if the transport keeps producing), and a transport error is forwarded as `Err(IpcError::Transport(..))`. `MockTransport` is the test double: it replays JSONL through the production parser instead of faking events, so the parser stays on the tested path with no helper present.

**Sticky cancel.** `CancelHandle` is a `Clone` over two `Arc<Mutex<…>>` slots, and its one-shot action runs at most once *across clones*: the first result — success or failure — is cached and returned by every later `cancel()`, so a retry can never report success for a cancel that failed. A poisoned lock becomes `IpcError::Transport` rather than a panic.

**The pkexec transport (S25 slice 2).** `ipc::pkexec::PkexecTransport` implements the seam by spawning the helper through `pkexec` and reading its stdout on a plain `std::thread`. It adds no dependency, no async runtime and no network.

*Temp plan file.* `start()` serialises the plan with `Plan::to_json` (which writes the stored `confirm` verbatim) into a fresh file in `std::env::temp_dir()`, created with `create_new(true)` and mode `0600`, named `furus-plan-<pid>-<counter>-<nanos>.json` — `<pid>` is the **GUI** process's pid, `<counter>` a process-wide atomic and `<nanos>` the wall clock at creation. The file is removed before the terminal event is surfaced and on every other exit path (spawn failure, reader error, timeout, `Drop`). Every constructor first sweeps the temp directory, and the sweep is deliberately narrow: a name must parse as that canonical form (leading zeros and extra fields are rejected), the entry must be a **regular file** (symlinks are skipped — `DirEntry::file_type()` does not follow them), it must be owned by the current user with mode exactly `0600`, and its pid is removed only when `/proc/<pid>/stat` proves the process gone (`NotFound`) or a zombie (`state == 'Z'`). Everything else — another user's file, another mode, an unparsable or non-UTF-8 name, a `hidepid` read failure, any I/O error — is ignored. A live pid is never touched, so pid reuse can only leak a stale file, never delete a live run's plan.

*argv shape.* `start()` runs `<program> <prefix…> furus-helper --plan <file> --progress jsonl` with only stdout and stderr piped (stdin is left alone). The production constructor passes an empty prefix, i.e. `pkexec furus-helper …`; `with_command`/`with_command_and_authorization_timeout` are the documented test seams that let the suite drive `/bin/sh -c <script>` with no pkexec, root or polkit.

*Terminal synthesis.* A run that never emits a `Done` still ends with exactly one, built in `synthesized_done` with `EVENT_STREAM_VERSION`:

| Exit status | Synthesised outcome |
|---|---|
| `0` | `ok` |
| `3` | `refused`, `code: "exit"` |
| `4` | `failed`, `code: "exit"` |
| `6` | `cancelled` |
| anything else (`7`, `126`, signal death, …) | `failed`, `code: "exit"` |

A run that was cancelled synthesises `cancelled` whatever its status. A real `Done` for the run's session suppresses synthesis: the stream becomes terminal there and the queued exit message is never read. A read/UTF-8 error on stdout is different — it surfaces `Err(IpcError::Transport(..))` and then `None`, with **no** synthesised `Done`, so the UI reports a transport failure instead of inventing a completion.

*Blocking `start()` and its authorization budget.* `start()` blocks until the helper's first non-blank event, which under pkexec is delayed by the polkit prompt. The wait is one `recv_timeout` over a **120 s** default budget (`DEFAULT_AUTHORIZATION_TIMEOUT`); on expiry the child is killed **and reaped**, the plan file is dropped, and `start()` returns `IpcError::Transport("no helper event within 120s; authorization not completed")`. The budget covers the authorization wait only: once `start()` has returned, reads are plain blocking `recv()` with no timeout, so a long `wipe`/`verify` step cannot be killed by a per-line deadline. An injected budget is reachable only through the documented test constructors; production construction (`new()`/`Default`) always uses the 120 s constant.

*stderr tail.* stderr is drained on its own thread and capped at the **last** 8 KiB (`STDERR_LIMIT`), so a chatty failure keeps its end rather than its start. The captured bytes go through `from_utf8_lossy` and `escape_debug` before being appended to the synthesised message, and the escaped text is truncated to its tail at a `char` boundary — an ESC or newline in helper output never reaches the UI as a raw control byte.

*Cancel and teardown.* `cancel()` sends SIGKILL only if the child is still running and flags the run as cancelled; the stdout EOF then carries the synthesised `cancelled` completion, and repeating the cancel returns the cached first result. Dropping the stream without draining it kills the child, joins both reader threads and removes the plan file, so an abandoned run leaks neither a process nor a file.

**The run state machine (S25 slice 4).** `furus-gui::run::Run` is a display-independent lifecycle — `Idle -> Confirming -> Running { step, percent, rate, eta } -> Finished(Outcome)` — that turns the transport's `Event` stream into the progress state the drawer will show. START still goes through `GuiState::build_plan`, so the S23 planner stays the only place a plan is built, but `Run::start` then deliberately **clears** the planner's provisional `sha256:` token: `Plan::confirm` hashes the plan's other fields and ignores the stored token, so `Run::confirm` recomputes the identical hash — only the moment the token exists changes. `confirmed_plan()` refuses with `ConfirmationRequired` until that recompute, so START alone can never hand a runnable plan to a transport. Rate and ETA come from the wire `done`/`total` plus an **explicit** elapsed `Duration` the caller passes to `Run::apply(event, elapsed)`, formatted with `furus_core::units` — no wall clock in this crate, so tests stay deterministic. Stale samples (an earlier step, or fewer units within a step) are ignored, percent never regresses within a step, `Done` is terminal, cancel is one-shot through an injected `CancelRequest`, logs are bounded at `LOG_LIMIT = 500`, and configuration stays locked through Confirming and Running. The module adds no dependency, no async, no threads and no transport/device/pkexec/bus/polkit in it or its tests.

**The Slint run wiring (S25 slice 5).** `main.rs` is the composition root and owns no business rule. START calls `Run::start(&mut GuiState)` (plan only — no token, no transport) and opens a destructive-write confirmation dialog built from the captured `DeviceFacts` plus an explicit irreversibility warning; the dialog is pure presentation (`confirm-facts` is Rust-provided, `confirm-clicked`/`discard-clicked` are callbacks) and only `Run::confirm()` attaches the SHA-256 token. The token-bearing plan is cloned from `Run::confirm()` and handed to a worker thread that starts the transport through `open_helper(prefer_system_bus)` + `start_with_fallback` — never from `Run::plan()`. The UI owns the clock (`run_started: Instant` set at confirm); the worker pumps `EventStream` into an mpsc channel and a dispatcher applies every message to `Run` on the event loop via `slint::invoke_from_event_loop`, then re-renders. Every state transition still goes through `Run` (`start`/`confirm`/`apply`/`cancel`) and every transport error or session fact through `ipc`. A pure `run_view(&Run)` formatter derives progress, detail, lock, cancel/start flags and terminal `Outcome` text; `confirmation_facts`, `log_line`/`log_lines` and `outcome_text` are pure formatters. `Run::configuration_locked()` drives one `form-enabled` flag that gates every configuration control, CANCEL is enabled only while `Running`, START re-enables only at `Finished`, the terminal `Outcome` is shown in the status line, and the log drawer renders the buffered `Run::logs()`. A one-shot `CancelBridge` latches a cancel issued before the worker installed its `CancelHandle` and delivers it exactly once at install; `Run::cancel()` and the bridge path together reach the transport's `CancelHandle` exactly once.

**The checksum modal (S25 slice 6).** `furus-gui::checksum` is the headless owner of the four-algorithm checksum dialog; it deliberately does **not** live in `analyzer.rs`. Streaming digests come only from `furus_core::hash::hash_reader` with `Algo::{Md5,Sha1,Sha256,Sha512}` over its 1 MiB chunks — no reimplementation, no hex/crypto crate, no `unsafe`, no async or network. A `Read` adapter counts bytes across all four passes (`total = 4 x file length`) and publishes a new whole percent per chunk, monotonic and capped at 100; an empty file has no division by zero. Cancellation is a shared `Arc<AtomicBool>` `CancelToken` checked at every read chunk, so a large file stops promptly; `cancel()` is one-shot across clones, and a cancelled/failed run publishes a terminal result with **no** digests so a partial set can never look complete. A monotonic `(request_id, path)` guard discards stale publications exactly as `analyzer.rs` does, and `begin()` cancels the superseded request. `main.rs` holds only the view state, a worker thread plus an event-loop dispatcher, three callbacks (compute / CANCEL / CLOSE) and pure display formatters; on window close it cancels, shuts down and joins the worker and its dispatcher. Modal CLOSE cancels but keeps the single long-lived worker for the session. The old synchronous `analyzer::checksum(&GuiState)` note path is gone from the GUI — the core function remains untouched but is now unused by it — and the checksum status is shown only in the modal's own property, never pushed into `GuiState` or the main status line. `main.slint` is pure presentation: values flow in as properties, clicks flow out as callbacks.

**Localisation and GUI preferences (S25 slice 7).** Two headless bridges in `furus-gui` own every locale and display-preference decision; `main.rs` only marshals strings and flags into Slint properties, and `main.slint` carries no business, translation or preference rule. `i18n_bridge::LocaleCatalog` loads the first parseable `.loc` catalog — the `RCDATA_500.bin` system asset (the upstream `.loc` translation database) via
`furus_core::paths::asset_path`, else the small `EMBEDDED_CATALOG` constant — so catalog loading never depends on `$APPDIR` or an FHS install and tests stay deterministic and offline. Translation goes only through `furus_core::i18n::{Catalog, Translator}` (full tag → primary subtag → English); a known caption id whose catalog text is still the msgid falls back to a Rust-owned English literal from `CAPTIONS`, and an unknown id is returned verbatim. No `.loc` grammar is reimplemented here (only `l`-header display names are read for the locale combo) and there is no global/lazy static or network. `rtl` is computed in Rust from the locale's primary subtag (`ar`/`he`/`fa`/`ur`) as pure presentation only — Slint 1.19 has no RTL layout engine, so `main.slint` uses it solely for text alignment; it never changes a formatting or safety rule. `config_bridge::GuiPrefs` is a thin wrapper over the single core-owned TOML `Config`: the active locale tag stays the one `Config::locale`, while the four hash-display toggles and advanced-section visibility live in a new `[gui] GuiConfig` table added to `furus_core::Config` with `#[serde(default)]` and sibling derives. Loading never writes (a corrupt file follows core's backup-aside policy); saving goes through the atomic `Config::save`, preserving every unrelated field (`show_all`, `check_updates`, `update_channel`, `last_device`, `ignore_devices`, `window`, `advanced`) and touching no network/update behaviour. No dependency was added to either crate (notably no `toml` in `furus-gui`). The `advanced-visible` checkbox is a two-way binding (`in-out property` + `checked <=> root.advanced-visible`) so a click updates the exact property the callback reads; the first review round caught a one-way binding that left the section unexpandable and the preference stale. The slice also raised the hardcoded `furus-gui` release-size budget in `xtask` from 12 MB to 14 MB and refreshed `size-baseline.json`; growth accumulated across all S25 slices (notably the two zbus versions), and the baseline had not been refreshed since `bbe054a`.

**Accepted open decision — D-Bus mid-run death (do not fix here).** If the helper exits mid-run without emitting `Done`, the D-Bus signal stream does not end, so `EventStream` stays open and the worker's `join` at shutdown can block. This transport deliberately has no `NameOwnerChanged` watch; slice 5 records the accepted wait rather than adding one (see the slice-5 handoff). The live system-bus path and real window rendering remain unverified in this environment (no system bus, no display).

---

## 4. Current Verification Status & Known Limitations

### Verified:
* **End-to-End Write Pipeline**: Tested and verified on physical USB 3.0/2.0 hardware (`/dev/sdb`, 32 GB flash drive). Successfully applied 111,760 entries (19,215,065,696 bytes), formatted ESP, written BCD stores, and finalized cleanly. A later quick-format run applied 152,980 entries (10,404,700,292 bytes) from `install.wim` in 39 boot files and finalized cleanly.
* **Firmware Hand-off**: Firmware successfully loads `EFI/Boot/BOOTX64.EFI` from the ESP, passes execution to `bootmgfw.efi`, and invokes `winload.efi`.
* **QEMU/OVMF Boot Verification**: A freshly written image boots under QEMU/OVMF, passes bootmgr with **no `0xc0000001`**, and proceeds into the Windows Setup ("Install Windows") screen across 20 consecutive screendumps. The written BCD was also verified byte-for-byte (fresh loader carries `12000004 = Windows 11 Enterprise Evaluation` and device GUIDs matching the stamped GPT layout).
* **Legacy BIOS BCD parity (unit-test level)**: A dedicated unit test (`bios_bcd_has_parity_with_uefi_bcd`) builds a BIOS (Boot/BCD) store and compares it with a UEFI store built from an otherwise identical request: both loaders carry the required `11000001`/`21000001` devices and the `12000004` description with the same value, class-0x4 setup elements are stripped on both, and the BIOS variants use the distinct `...123457` loader/resume GUIDs. This is BCD-store parity only; no fresh SeaBIOS Windows boot was run in this environment, so no Legacy BIOS boot is claimed as verified.

### S22 automated coverage (added after the S21 hardware validation above)
* **Dynamic BCD locale**: unit tests cover `locale_in_template` (valid/invalid tags, all-four-site write, `build()` default/template behaviour, invalid-locale refusal), `locale_from_tree` (de-DE discovery, bytewise-smallest determinism, missing/non-`.mui`/malformed/symlink rejection), custom-GUID template resolution via `Description\Type` (fresh output GUIDs unchanged), and a to_go e2e test in which a de-DE `.mui` tree yields de-DE in all four locale elements of the ESP store. The detected tag is written verbatim; no GUI locale policy changes.
* **WIM pre-flight**: 9 unit tests pin `required_with_ntfs_overhead` at the 64 MiB floor (incl. just below the 2% crossover), its 2% branch/crossover and `u64::MAX` saturation, plus exact-fit / under-margin (`need - 1`) / ample-space cases for both `apply` and `apply_ntfs` (the passing cases assert `Cancelled` from pre-flight, so extraction is never reached).
* **regf property test**: the 500 × 20 mutation test above passes deterministically (fixed seed, 10,000 verified steps, 8 `hbin` bins), four alternate seeds also passed, and sabotage checks confirmed it detects silent data loss.
* **strict-link negative check**: `WIMLIB_SYS_FORCE_UNLINKED=1 cargo check -p wimlib-sys --features strict-link` fails with the intended `compile_error!`, while the same unlinked build without the feature still checks clean.

### S23 automated coverage (planner extraction, bootloader split, bad-blocks)
* **Planner**: `furus_core::planner` carries 15 tests — the 13 tests that used to live in `furus-cli::plan` (write-mode pairing, explicit-mode layouts, the `uefi-ntfs`/`freedos`/`kolibri`/`msdos` refusals, the Windows To Go plan, the MS-DOS no-write plan) plus two new ones that pin the moved grading rules: `device_ref_grades_missing_and_non_block_paths` (dry-run relaxation, the device refusal naming `--dry-run`, the non-block safety refusal) and `device_ref_enriches_from_discovery_facts` (all mapper fields from the probe). `furus-cli` keeps one test, `every_cli_selector_maps_to_its_core_twin`, so a variant added to only one of the two enums fails a test.
* **Bootloader split**: 61 `#[test]`s before the split and 61 after — 52 unit tests under `bootloader/tests/` plus 9 under `bootloader/end_to_end/` — and all 61 are listed by `cargo test -p furus-core --lib -- --list` and run by the same harness. The three QEMU tests that can run on the build host pass for real (`qemu-system-x86_64` present); the fourth is `#[ignore]`d exactly as before.
* **Bad-blocks**: one new pipeline test, `full_format_zeroes_without_scanning_and_scan_rides_in_wipe`, checks both directions: a full format with `badblocks` off zeroes the partition and emits no `"badblocks"` progress or pass messages, and the same plan with the flag on emits scan `Progress` before `StepStarted { step: "mkfs" }` and still zeroes afterwards.
* **Gates at the S23 tip**: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (1,747 passed / 0 failed / 29 ignored; `furus-core` lib 1,316 passed / 6 ignored), `cargo xtask parity --check` (2,709 rows, S23 = 42) and `cargo xtask ci` (`ci: all gates passed`, assets 86/86, size 1,810,200 / 1,385,080 / 284,008 against the refreshed baseline; `cargo-deny` and `cargo-audit` SKIPped because they are not installed).

### S24 automated coverage (Slint shell, dependency pin, startup policy)
* **Startup policy**: two unit tests on the pure check — `root_is_refused_with_the_unprivileged_gui_privileged_helper_split` (euid 0 must return a refusal that names the unprivileged GUI, `furus-helper` and the absence of an override flag) and `unprivileged_euids_start_normally` (1, 60,000 and 65,534 must return `None`). Both fail if the rule regresses in either direction.
* **Headless CLI**: `env -u DISPLAY -u WAYLAND_DISPLAY cargo run -q -p furus-gui -- --version`, `-- --help` and `-- -h` each exit 0 and print the expected text, proving the fast paths precede any Slint/display initialization.
* **Dependency policy**: `cargo deny check` reports `advisories ok, bans ok, licenses ok, sources ok`; `cargo metadata --locked` accepts the lock as consistent; `cargo tree -f "{p} {f}"` shows `slint` with exactly `backend-winit,compat-1-18,compat-1-2,renderer-software,std`.
* **No business logic in `.slint`**: the file is 250 lines of layout plus property/callback declarations; grepping it for scheme/target/filesystem vocabulary returns only property names, callback names and the static captions "Partition scheme", "Target system" and "passes". The C4 CHECKSUM button adds one `bool` property and one `callback`, and its enabled state is the Rust-provided `checksum-enabled`.
* **Device list and hotplug (C3)**: 13 headless tests in `devices.rs` — initial list plus a non-advancing auto-select, device added, removal clearing the selection, unrelated hotplug preserving it, an older-epoch snapshot rejected, a fresh post-selection snapshot accepted with the choice kept (and the guard not latched shut by a rejection), out-of-order sequence rejected, the injected fake-snapshot channel driving the real worker (initial publish at epoch 0 / sequence 1), the worker tagging a completed snapshot with the epoch read at completion, `show_all` surfacing the internal-disk warning, the filter dropping builtin/loop/virtual/zero-size devices (the builtin names now keep `usb`/`removable` set, so only the name rule can drop them), a quiet worker joined well under 1 s and a closed publish channel stopping without a panic. Two binary tests cover the session glue in `main.rs` — `unplugging_the_selected_device_clears_the_planning_state` (identity *and* `GuiState`, down to `build_plan() == Err(NoDevice)`) and `a_snapshot_that_still_carries_the_selected_device_keeps_it_selected` — plus one that pins the internal-disk warning surviving into the rendered status. Both binary tests were mutation-checked (removing the `clear_device` call, and clearing on every accepted snapshot, each fail them). No test opens `/sys`, a display, or a device.
* **Image analyzer (C4)**: 9 headless tests in `analyzer.rs` drive the real `AnalysisCoordinator` and the real `AnalysisResult` type with a fake analysis seam — a Windows ISO yielding the image-option selector, the NTFS/GPT/UEFI defaults and a Windows-bootloader plan; a Linux hybrid ISO hiding the selector and planning both `dd` and copy; a raw image keeping the user's MBR/ext4 choice with `BootloaderMode::None`; a named failure producing an error status and no plan; the newer result applied and the older one discarded in both arrival orders; the guard's two halves pinned separately (an older id on an identical path, and the current id on a different path, both discarded with the pending request intact); the worker analysing only on its own thread and surviving a closed publish channel; CHECKSUM showing the inspected digest without touching the file; and START disabled until the current selection plans. One binary test runs the production seam end to end minus the picker and the dispatcher — a real `AnalyzerWorker`, `AnalyzerSender`, `Session::select_image` and `Session::apply_analysis` — and pins that the request id exists before the worker can publish and that a superseded result is discarded; a second pins that START reports the planner refusal and performs no write. Mutation-checked: comparing only the id or only the path in the staleness guard fails the new test, and submitting under an id that was not the pending one fails the session test.
* **Size**: `cargo xtask size` reports `furus 1,809,576 / furus-helper 1,405,992 / furus-gui 11,602,240`, all within budget, against the refreshed baseline. On C3's (+24,960) and C4's (+35,968) growth see §3.7.
* **Gates at the S24 tip (C5 closure)**: `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test -p furus-gui` passes 30 library and 7 binary tests; `cargo test --workspace` reaches the `furus-core` library target and reports `1309 passed; 7 failed; 6 ignored`, the 7 being exactly the contract §0.3 environment baseline — `boot::uefi_ntfs::tests::embedded_install_returns_the_pinned_one_mib`, `pipeline::bootloader::tests::dos::freedos_installs_payloads_locale_and_record`, `pipeline::bootloader::tests::run::run_uefi_ntfs_writes_the_image_and_reports_both_lines`, `pipeline::bootloader::end_to_end::full_plan_installs_syslinux_end_to_end`, `pipeline::bootloader::end_to_end::every_wired_mode_installs_its_fingerprint_end_to_end`, `pipeline::bootloader::end_to_end::qemu_boot::freedos_boots_to_its_shell_in_qemu`, `pipeline::bootloader::end_to_end::qemu_boot::syslinux_407_boots_to_its_prompt_in_qemu` — every one an embedded-asset resolution failure (`not found under '/…/usr/share/furus-linux/assets'`), with none renamed, added, deleted or `#[ignore]`d by S24; `cargo deny check` reports `advisories ok, bans ok, licenses ok, sources ok`; `cargo xtask assets --check` 86/86 and `cargo xtask parity --check` 2,709 rows agree with the manifest and the address sets; `cargo xtask size` reports `furus` 1,809,576 / `furus-helper` 1,405,992 / `furus-gui` 11,602,240 bytes, `within committed baseline allowance, all budgets OK`. `cargo xtask ci` runs fmt and clippy and then stops at `==> test`: the 7 baseline failures make `cargo test --workspace` exit 101, so the assets, parity, size and dependency stages were each run standalone in the same tree instead of being reported as covered by `ci`. `cargo-audit` is not installed on this host, so that gate is skipped and reported as skipped, never as a pass.
* **Not covered**: the window has never been rendered (no display on the build host), so widget layout, combo selection round-trips and the zenity/kdialog picker are unverified; hotplug transitions are covered by injected snapshots only — no USB stick has been plugged into or pulled out of a running window, and its `inotify` path is exercised only by `furus-linux`'s own fixtures — and the analyzer is proven with injected fakes and tiny synthetic fixtures only: no real multi-hundred-MB ISO, no real WIM edition table and no analyzer run on a real display have been exercised.

### S25 automated coverage (client-side IPC seam)
* **Shared parser (`furus-proto`)**: 23 library tests (17 before slice 1, 21 at the slice-1 tip): the 4 slice-1 ones are `jsonl_line_parser_trims_and_parses_an_event` (surrounding whitespace and a trailing `\r` are ignored), `jsonl_line_parser_names_empty_invalid_unknown_and_future_versions` (each of the four `LineError` variants asserted concretely — `Empty`, `Json(_)`, `UnknownKind("future")`, `VersionTooHigh { found: 2, supported: EVENT_STREAM_VERSION }` — plus the hostile inputs: a two-line blob and `"\u{0}"` must be `Json`, an 8 MiB message must parse `Ok`, and 4,096 nested `[` must fail as `Json` with no panic and no stack overflow), `jsonl_parser_accepts_every_serialized_event_variant` (serialise → `from_jsonl_line` → compare, one entry per `Event` variant) and `line_errors_have_pinned_display_strings` (all four `Display` strings pinned, and an `UnknownKind` tag carrying ESC and a newline must render with no control character left in it); the 2 slice-2 ones are `plan_to_json_round_trips_through_the_wire_type` (serialise → parse → equal) and `plan_to_json_preserves_the_confirm_value_verbatim` (a `confirm` carrying a space and a newline survives byte-for-byte).
* **Seam (`furus-gui::ipc`)**: 6 headless tests — `mock_transport_demultiplexes_and_stops_after_one_done` (a foreign-session line is skipped, the matching progress arrives, `Done` is surfaced exactly once and the next two `next()` calls are `None`), `mock_transport_uses_the_proto_parser_and_surfaces_protocol_errors` (a bad line becomes `IpcError::Protocol(LineError::Json(_))`), `event_stream_forwards_transport_errors_and_ignores_mismatched_sessions`, `cancel_runs_its_action_once_across_clones` (also asserting `CancelHandle: Send` and `EventStream: Send`, with the action counted through an `AtomicUsize`), `cancel_repeats_the_first_error_across_clones` (an `Err` stays that same `Err` on the clone's call, action still run once) and `ipc_errors_have_pinned_display_strings`. `furus-gui` library tests go 30 → 36 in slice 1 and 36 → 49 in slice 2 (13 transport tests), and the binary stays at 7; no test opens a device, a display or a helper.
* **Transport (`furus-gui::ipc::pkexec`, slice 2)**: 13 headless tests driving `/bin/sh -c` stubs — no pkexec, root, polkit, bus or device. `normal_run_surfaces_progress_in_order_and_only_one_done`; `run_uses_the_helper_argv_and_plan_file_is_private_until_stream_end` (argv is exactly `furus-helper --plan <file> --progress jsonl`, the plan is mode `0600` while live and gone at the terminal event); `cancelling_a_live_run_kills_it_and_is_idempotent`; `missing_program_is_a_spawn_error_and_leaves_no_temp_plan`; `exit_four_without_done_synthesizes_a_failed_completion` (version, `code == "exit"`, stderr text carried into the message); `exit_statuses_synthesize_expected_single_completion`, the `{0, 3, 4, 6, 7, 126}` table asserting the outcome per status, `code == "exit"` where applicable, `version == EVENT_STREAM_VERSION` and exactly one `Done`; `authorization_timeout_kills_and_reaps_silent_helper_and_removes_plan` (a 500 ms injected budget, the pinned error string, `/proc/<pid>` gone — killed *and* reaped — and no leftover plan); `invalid_utf8_reader_error_ends_without_done_and_removes_plan` (`Err` then `None`, no synthesised `Done`, plan removed); `large_stderr_keeps_bounded_escaped_tail` (8 KiB plus message overhead, the *tail* marker retained, no control characters); `stderr_control_characters_are_escaped_in_synthesized_failure_text` (ESC renders as `\u{1b}`); `constructor_sweeps_only_stale_exact_scheme_plan_files` (a dead-pid file is removed, a file naming this process's live pid is preserved); `blank_lines_between_events_are_skipped`; `dropping_a_live_stream_removes_its_plan_file_and_kills_child`.
* **Gates at the S25 slice-1 tip**: `cargo clippy --workspace --all-targets -- -D warnings` clean (the gate that failed the first review round), `cargo fmt --all -- --check` clean, `cargo build -p furus-gui` clean, and `env -u APPDIR cargo test -p furus-proto -p furus-gui` green — 21 + 36 + 7 passed, 0 failed. `env -u APPDIR` is required: with this shell's `APPDIR` exported, `furus-core`'s asset lookup resolves to the (absent) AppImage directory and 7 unrelated `furus-core` tests fail; no test in this slice touches that path.
* **Gates at the S25 slice-2 tip**: `cargo clippy --workspace --all-targets -- -D warnings` exit 0 and clean; `cargo fmt --all -- --check` clean; `cargo build -p furus-gui` clean; `env -u APPDIR cargo test -p furus-proto -p furus-gui` green — 23 + 49 + 7 passed, 0 failed; `ls /tmp/furus-plan-*` prints nothing after the suite, so no run leaked its plan file.
* **State machine (`furus-gui::run`, slice 4)**: 8 headless tests — `start_never_yields_a_runnable_plan_before_the_confirmation_gate` (START leaves `confirm == ""` and `confirmed_plan()` refuses), `confirm_attaches_exactly_the_recomputed_sha256_token` (the attached token is `Plan::confirm`'s own hash), `progress_maps_every_wire_op_and_never_regresses` (all seven `op` tags, stale samples ignored, percent monotonic), `rate_and_eta_use_the_injected_elapsed_and_stay_unknown_without_data`, `cancel_mid_write_yields_exactly_one_cancelled_terminal_state`, `configuration_is_locked_while_confirming_and_running_and_after_finish_unlocked`, `log_lines_are_buffered_in_order_and_bounded` and `run_errors_have_pinned_display_strings` — no device, pkexec, bus, polkit or wall clock.
* **Gates at the S25 slice-4 tip**: `cargo fmt --all -- --check` clean; `env -u APPDIR cargo clippy -p furus-gui --all-targets -- -D warnings` exit 0 and clean; `env -u APPDIR cargo test -p furus-gui` green — 74 + 7 passed, 0 failed.
* **Slint wiring (S25 slice 5)**: 5 new binary tests — `start_requires_confirmation_before_a_transport_can_start` (START leaves `confirm == ""`, `confirmed_plan()` refuses, only `confirm()` opens the gate), `run_state_drives_progress_and_locked_controls` (lock/start/cancel flags, 50% progress, rate, ETA, terminal text), `cancel_bridge_is_one_shot_and_survives_early_cancel`, `confirmation_facts_include_every_destructive_warning` and `log_lines_keep_level_and_order` — while the two C3 session tests are retained. Library stays at 74; binary 7 → 12. No test opens a device, a display, a helper, pkexec, polkit or a bus.
* **Gates at the S25 slice-5 tip**: `cargo fmt --all -- --check` clean; `env -u APPDIR cargo clippy --workspace --all-targets -- -D warnings` exit 0 and clean; `env -u APPDIR cargo test -p furus-gui` green — 74 + 12 + 0 passed, 0 failed. `cargo` needs `PATH=/home/hosi/.cargo/bin:$PATH`.
* **Checksum modal (S25 slice 6)**: 7 new headless tests in `checksum.rs` (known vectors for all four digests, empty file, monotonic/bounded incremental progress, mid-run cancellation with no partial digests, repeated/pre-cancel, stale `(id, path)` discard, named failure for an unreadable source) plus 1 binary formatter test; library 74 -> 81, binary 12 -> 13. No test opens a Slint window, device, pkexec, D-Bus or display; fixtures are tiny temp files with pid+counter names removed on `Drop`. The old synchronous `analyzer::checksum` note path is gone from the GUI but the core function still has its own test.
* **Gates at the S25 slice-6 tip**: `cargo fmt --all -- --check` clean; `env -u APPDIR cargo clippy --workspace --all-targets -- -D warnings` exit 0 and clean; `env -u APPDIR cargo test -p furus-gui` green — 81 + 13 + 0 passed, 0 failed. Rendered-window layout and copy/paste from the read-only `LineEdit`s remain unverified (no display on the build host).
* **Localisation and GUI preferences (S25 slice 7)**: 4 new headless tests in `i18n_bridge.rs` (embedded fallback with no asset, stable locale order + RTL flags for ar/he/fa/ur, full-tag → primary → English fallback chain) and 2 in `config_bridge.rs` (atomic GUI-pref round trip preserving every unrelated field with no temp-file leak, missing/corrupt file yielding defaults without a destructive write), plus 1 core `config.rs` test (`gui_table_loads_defaults_and_round_trips`) and 1 binary caption test. Library 81 -> 86, binary 13 -> 14. No test opens a display, device, helper, bus or network; fixtures are temp files cleaned on `Drop`.
* **Gates at the S25 slice-7 tip (final)**: `cargo fmt --all -- --check` clean; `env -u APPDIR cargo clippy --workspace --all-targets -- -D warnings` exit 0; `env -u APPDIR cargo test -p furus-gui` green — 86 + 14 + 0 passed, 0 failed; `env -u APPDIR cargo test --workspace` green (0 failed); `cargo xtask size` within budget (`furus-gui` 12,774,280 / 14,000,000); `env -u APPDIR cargo xtask ci` exit 0 (`ci: all gates passed`, assets 86/86, parity fresh at 2,709 rows). Non-fatal `cargo-deny` duplicate-zbus warnings remain (zbus 5.19 pulled by Slint, 6.2 by the GUI/helper); `cargo-audit` is not installed and is reported as SKIP, not a pass. Headless/live-asset catalog loading and rendered-UI text alignment remain unverified (no display on the build host; `assets_dir()` resolves to a bogus `$APPDIR` here).

### Resolved (`0xc0000001`):
* **Windows First-Boot `0xc0000001`**: This was NOT a WIM-specialization limitation — it was a BCD bug. The generated UEFI store omitted the loader's `12000004` description element, which bootmgr requires; any store without it lands in Recovery with `0xc0000001`. An earlier note claiming "an identical `bcdboot` deployment fails identically" was wrong: a WinPE-regenerated `bcdboot` BCD on the same image boots past bootmgr, and a controlled A/B test isolated `12000004` as the deciding element. Fixed in `4d22a12` (caller always supplies a non-empty description), with the surrounding bcdboot-parity work in `44e8062`, `a3c2154`, `8e01ab0` and `296261b`.
* **Remaining Setup screen (out of S21 scope)**: Because the image applies an unspecialized deployment `install.wim`, boot currently stops at the "Install Windows / Windows installation error" Setup screen — the same screen the known-good `bcdboot` BCD reaches. Reaching a full desktop requires Windows Setup's specialize pass (a generalized/specialized WIM), which is a separate concern from S21's BCD correctness. The S21 acceptance criterion — no `0xc0000001`, no manual `bcdedit`/`chkdsk`/`bcdboot` repair — is MET.

## S26 — Distribution packaging & release bundles

This section explains how furus turns a validated workspace and a set of
packaging metadata files into installable release bundles. It is written for an
engineer seeing the project for the first time; everything here lives under
`xtask/src/main.rs` (the `dist` pipeline and its unit tests) and `packaging/`
(the metadata that gets validated and staged). No feature code in the shipped
binaries was changed by this work.

### What changed and why (T1–T5)

S26 is the distribution slice. It makes releases reproducible and installable
on Debian/Ubuntu, Arch and RPM systems. The five tasks map as follows:

* **T1 — ratification (commit `9cd7d38`)**: three open S00 plan defaults were
  ratified against what the code already does — A1 (licence GPL-3.0-or-later),
  A3 (targets x86_64 + aarch64, glibc ≥ 2.31) and A5 (wimlib for WIM/ESD),
  recorded in `DECISIONS.md` §4. **A2 and A6–A12 deliberately remain proposed**;
  ratifying them is outside S26's authorization, so the broad S00 phrase "no
  unratified architecture items" stays formally unmet by design.
* **T2 — packaging files (commit `2ba0ff4`)**: finalized the 11 files under
  `packaging/` — the D-Bus service + `system.d` conf, the polkit policy, the
  desktop entry, AppStream metainfo, SVG icon, Debian `control`/`postinst`, Arch
  `PKGBUILD`, RPM spec, and `packaging/README.md`.
* **T3 — dist pipeline (commit `d0b9d42`)**: implemented
  `cargo xtask dist` end to end and aligned the Arch/RPM specs with the archive
  it actually emits.
* **T4 — tests (this final slice)**: expanded the `xtask` unit tests from 15 to
  21, covering the staged layout and modes, positive/negative XML and INI
  validation, and SHA-256 generation/corruption detection. One small,
  behavior-preserving refactor extracted `write_sha256sums` from `cmd_dist` so
  the exact digest format can be tested without a release build.
* **T5 — verification (this final slice)**: ran the full gate set (`fmt`,
  `cargo test -p xtask`, `cargo xtask dist`, `cargo xtask ci`, and `sha256sum -c`
  on the produced bundle); all passed. Tail results are recorded below.

### Architecture and data flow

`cargo xtask dist [--target <triple>] [--out-dir <dir>]` runs this pipeline in
`cmd_dist`, anchored at the workspace root derived from `CARGO_MANIFEST_DIR`
(never the current directory):

1. **Root + triple resolution.** `repo_root()` is the directory containing
   `xtask/`. `host_triple()` reads the `host:` line of `rustc -vV`. The effective
   triple is `--target` if given, else the host. `debian_arch()` maps the triple
   to a Debian architecture and fails fast on anything else.
2. **Release build + size gates.** It runs `cargo build --release --workspace`
   (adding `--target <triple>` when one was supplied), then stats the three
   binaries and enforces the committed budgets: `furus` 3,000,000 bytes,
   `furus-helper` 2,500,000, `furus-gui` 14,000,000. `cmd_size` additionally
   checks drift against `size-baseline.json` with a 4,096-byte allowance; the
   `dist` path itself only enforces the hard budgets.
3. **Manifest validation.** `validate_packaging()` reads all 11 `PACKAGING_FILES`
   and validates the semantic ones: XML files (polkit policy, D-Bus `system.d`
   conf, AppStream metainfo) are parsed with **quick-xml** into a small element
   tree (`xml_tree`) and checked for required attributes/text; INI-shaped files
   (D-Bus service, desktop entry) go through a **hand-written `parse_ini`** that
   fails closed on duplicates, stray keys and malformed lines; the distro files
   are checked for required tokens (`require_tokens`). Validated texts are
   returned in a `Packaging` struct so staging never re-reads them.
4. **Staging tree.** `stage_tree()` wipes and rebuilds `target/dist-staging/<triple>`
   with the fixed layout — `usr/bin/furus`, `usr/bin/furus-gui`,
   `usr/libexec/furus-helper`, the polkit/service/bus-conf/desktop/metainfo/SVG
   data files, `usr/share/doc/furus/LICENSES.md`, `DEBIAN/control` and
   `DEBIAN/postinst` — plus **every payload in `assets/resources`** (86 files)
   under `usr/share/furus-linux/assets/`. Binaries, the helper and `postinst`
   are mode **0755**; all metadata, the control file and every payload are
   **0644**. The payloads ship whole because the bootloader installers resolve
   each one at runtime through `boot::load`, which reads
   `<exe>/../share/furus-linux/assets` and verifies the pinned size and
   SHA-256; a partial set installs but fails at bootloader-install time. The
   literal `Architecture: any`
   in `deb/control` is rewritten once to the concrete `amd64`/`arm64` value.
5. **Deterministic tarball.** `write_dist_archive()` emits a `.tar.gz` straight
   into the output file: **flate2 `GzBuilder` with `mtime(0)`** and best
   compression wraps a `tar::Builder`. Entries are collected by
   `collect_staged()`, sorted by path (directories before files), and each
   header is built with `Header::new_gnu()` with **mtime = uid = gid = 0**, empty
   uname/gname, and the staged mode. Non-regular staged entries fail closed.
   `verify_archive()` reads the finished archive back and checks every entry's
   path, mtime and uid/gid against the staging tree.
6. **Conditional .deb.** If `dpkg-deb` is on `PATH`, `cmd_dist` runs
   `dpkg-deb --root-owner-group --build <staging> <out>/<stem>.deb` so the helper
   is installed root-owned. Here `dpkg-deb` is absent, so it prints
   `skip .deb: dpkg-deb not available` and continues — the tar.gz and SHA256SUMS
   are still a successful release.
7. **SHA256SUMS.** `write_sha256sums(out_dir, artifacts)` writes one
   `<64-hex-digest>  <name>\n` line per produced artifact in stable order. In
   this environment the only artifact is
   `furus-0.1.0-x86_64-unknown-linux-gnu.tar.gz`.

The artifact name is `furus-<CARGO_PKG_VERSION>-<triple>.tar.gz`. The default
output directory is `target/dist/<triple>`; `--out-dir <dir>` is honored and
resolved relative to the repo root. The staging directory is always
`target/dist-staging/<triple>` and is wiped on every run.

### Security invariants

* **Privileged helper.** `usr/libexec/furus-helper` is staged mode 0755 and,
  in the `.deb`, built with `dpkg-deb --root-owner-group` so it lands
  root-owned; `DEBIAN/postinst` re-asserts `chown root:root` and `chmod 0755`
  idempotently. The GUI never runs as root (S24 split).
* **Polkit authorization gate.** The action `org.furuslinux.write-device` uses
  `allow_any=no`, `allow_inactive=no` and `allow_active=auth_admin_keep`, so an
  administrator authenticates once per session for a write, not once per
  sector. The helper checks this action for the caller before reading a plan.
* **D-Bus ownership confinement.** `org.furuslinux.Helper1.conf` uses a
  `<policy user="root">` that allows only `own` of `org.furuslinux.Helper1`, and
  a `<policy context="default">` that **denies `own` but allows
  `send_destination`**. This restricts *who can claim* the well-known name
  (defence in depth against an impostor) without blocking the unprivileged GUI
  from calling `Execute`/`Cancel`. A group-restricted send policy was rejected:
  it would duplicate the method-authorization decision that already belongs to
  the polkit action, and the two could drift apart. Method authorization is the
  helper's job, not the bus policy's.

### Naming deviation: `org.furuslinux.*`, not `org.furus.*`

The S26 specification literally writes the IDs/filenames as `org.furus.*`. The
shipped code hardcodes the D-Bus name and interface `org.furuslinux.Helper1`,
the object path `/org/furuslinux/Helper1`, the polkit action
`org.furuslinux.write-device`, and the desktop id `org.furuslinux.Furus.desktop`
(the `--dbus` CLI switch on the helper is also fixed). The GUI and helper
compile against these exact strings; changing them would break the running
system. Every filename and identifier therefore keeps the `org.furuslinux.*`
namespace. **This is an accepted, documented deviation from the spec's literal
names**, recorded in `packaging/README.md` and the decision records. The
required *properties* (auth_admin_keep, root-only name ownership, the install
locations) are all met; only the literal spelling differs.

### External-tool dependency rationale

Following decision A4, formatters are runtime-checked and declared as
*recommendations*, not hard dependencies, so images that need no external
formatter still work. FAT32 and exFAT are written natively. The rest:

| Format | Tool | Debian / Ubuntu | Arch |
|---|---|---|---|
| NTFS | `mkntfs`/`mkfs.ntfs` | `ntfs-3g` | `ntfs-3g` **and** `ntfsprogs` |
| ext2/3/4 | `mke2fs`/`e2fsck` | `e2fsprogs` | `e2fsprogs` |
| UDF | `mkudffs` | `udftools` | `udftools` |
| WIM/ESD | wimlib | `libwim15` | `wimlib` |

The external formatters stay runtime-checked recommendations:
`Recommends: ntfs-3g, e2fsprogs, udftools` in `deb/control`,
`optdepends=('ntfs-3g' 'ntfsprogs' 'e2fsprogs' 'udftools' ...)` in the Arch
`PKGBUILD`, and the matching `Recommends:` in the RPM spec. **wimlib is the
exception**: `wimlib-sys` links `libwim` into the shipped binaries (`furus` and
`furus-helper` carry `libwim.so.15` in `DT_NEEDED`), so `libwim15` is in
`Depends:` (deb), `wimlib` in `Requires:` (RPM) and `'wimlib'` in `depends`
(Arch). **There is no `furus doctor` subcommand** —
none was added. Validation of these dependencies lives entirely in the
packaging metadata and the runtime checks in the writer code; do not claim a
CLI command was introduced.

### Target / architecture mapping and the `--target` fix

`debian_arch()` maps `x86_64-*` → `amd64` and `aarch64-*`/`arm64*` → `arm64`;
anything else fails early with a clear message before a build is attempted.
Only the host triple `x86_64-unknown-linux-gnu` is installed here, so no
aarch64 cross-build was produced or verified.

A bug was found and fixed in T3: an explicit `--target` always makes Cargo build
into `target/<triple>/release`, even when the triple equals the host, whereas a
host build without `--target` lands in `target/release`. `cmd_dist` keys its
`bin_dir` off `target.is_some()` (not `triple == host`) so it reads binaries
from the right place in both cases.

### Packaging ↔ dist contract (the T3 blocker and its resolution)

The reviewer of T3 found a mismatch: `dist` emits **one** triple-named archive
whose top level is the staged FHS tree (`usr/` and `DEBIAN/`), while the Arch
`PKGBUILD` and RPM spec claimed different tarball names and read loose files
from the extraction root. The decision was to **fix the packaging, not dist** —
the archive name and layout are now the authoritative contract:

* `packaging/arch/PKGBUILD` sets `_target=${_target:-x86_64-unknown-linux-gnu}`
  and `source=("furus-${pkgver}-${_target}.tar.gz")`, matching the real artifact
  exactly. Every `package()` source path now points into the staged tree
  (`${srcdir}/usr/bin/furus`, `${srcdir}/usr/libexec/furus-helper`,
  `${srcdir}/usr/share/...`). A real `makepkg`-style `package()` run under
  `fakeroot` passed in review.
* `packaging/rpm/furus.spec` sets `%global dist_target
  x86_64-unknown-linux-gnu`, `Source0: furus-%{version}-%{dist_target}.tar.gz`
  and `BuildArch: x86_64`, with `%setup -q -c -n furus-%{version}` (the archive
  has no leading directory) and every `%install` source taken from the staged
  tree.

A future engineer must not reintroduce a second tarball or flatten the archive:
both distro specs consume this exact `usr/` + `DEBIAN/` layout.

### Decisions and trade-offs

* **In-process tar/flate2 vs. shelling out to GNU tar.** The archive is built
  with the `tar` and `flate2` crates directly. This avoids depending on a host
  `tar` binary and gives precise control over header fields (uid/gid/mtime 0,
  GNU headers, sorted order), which is what makes the output deterministic.
* **Deterministic gzip vs. apparent mtime.** The gzip header mtime and every
  tar-entry mtime are stored as **0**. GNU `tar -tv` may *display* the epoch as
  `1970-01-01 02:00` because it applies the local (UTC+2 here) timezone to that
  stored zero; nothing is actually timestamped. No timestamp other than zero is
  written anywhere.
* **Conditional .deb.** `.deb` generation is attempted only when `dpkg-deb`
  exists. Here it does not, so `.deb` output is untested in this environment and
  skipped by design while the rest of the release still succeeds.
* **No `unsafe` in xtask.** The crate declares `#![forbid(unsafe_code)]`; all of
  this is safe Rust, with std plus the already-present `anyhow`, `flate2`, `tar`,
  `quick-xml`, `serde`/`serde_json` dependencies. No new dependency was added
  for tests (a pid + atomic-counter `TempDir` replaces a tempfile crate).
* **Coverage limits.** No aarch64 cross-build, real `dpkg-deb`, `rpmspec` or
  `rpmlint` check was possible here; those surfaces remain unverified.

### Verification record (final S26-T4 run)

All commands were run from `/home/hosi/dev/REA-Furus/furus` with
`PATH="$HOME/.cargo/bin:$PATH"`:

* `cargo fmt --all -- --check` → clean (exit 0).
* `cargo test -p xtask` → `test result: ok. 21 passed; 0 failed; 0 ignored;
  0 measured; 0 filtered out` (was 15 before T4).
* `cargo xtask dist` → exit 0; sizes `furus` 1,810,152 / `furus-helper`
  1,406,296 / `furus-gui` 12,774,280 bytes, all `[OK]`; `11 packaging files`
  validated; `skip .deb: dpkg-deb not available`; artifact
  `furus-0.1.0-x86_64-unknown-linux-gnu.tar.gz`.
* `sha256sum -c SHA256SUMS` in
  `target/dist/x86_64-unknown-linux-gnu/` →
  `furus-0.1.0-x86_64-unknown-linux-gnu.tar.gz: OK`.
* `cargo xtask ci` → `ci: all gates passed` (fmt, clippy, workspace test,
  assets 86/86, parity 2,709 rows, size, `cargo deny check` = advisories/bans/
  licences/sources ok; `cargo-audit` reported `SKIP (not installed)`).
* `git diff --check` → clean.

The non-fatal `cargo deny` duplicate-crate warnings (zbus, thiserror, toml,
windows-sys, etc.) remain unchanged from S25 and are not introduced by S26.

## S27 — Automated QA gate (`cargo xtask qa`)

This section records the technical decisions behind the S27 release gate. It
is written for an engineer seeing the project for the first time. The gate
lives entirely in `xtask/src/main.rs` (`cmd_qa` and its helpers); no feature
code in the shipped binaries was changed, and `data/parity.csv` was deliberately
left untouched.

### What changed and why (T1–T3)

S27 is an **automation** slice, not a functionality slice. The formatters,
partition writers, BCD/SYSTEM-hive logic and the BIOS/UEFI boot suites already
existed and were verified individually; what was missing was one deterministic,
unprivileged command that runs them all and fails CI if any of them fails. The
three tasks map as follows:

* **T1 — the gate (commit `75563b4`)**: implemented `cargo xtask qa` with two
  tiers, strict timeouts, kill/reap, explicit `SKIP` lines and the
  `--require-qemu` / `--privileged` flags, plus the `xtask` unit tests
  (the suite total went from 21 to **29**).
* **T2 — completion markers and documentation (this slice)**: extended the
  `tools/parity.py` docstring, added the S21–S27 slice-completion matrix and
  the `cargo xtask qa` section to `README.md`, appended this `## S27` section,
  and rewrote the root `HANDOFF.md` plus a new slice handoff. No `BY_MODULE` /
  `OVERRIDES` entry and no generated row changed.
* **T3 — CI wiring (remaining, Slice 3/3)**: add `cargo xtask qa` as a gate in
  `.github/workflows/ci.yml`. That file is out of this slice's scope; until it
  lands, the command is green locally but CI does not yet call it.

**CI native build dependencies (S28, workflow-only).** On `ubuntu-latest` the
workflow installs Slint's native dev headers (`pkg-config`, fontconfig,
xkbcommon, wayland and xcb) because `yeslogic-fontconfig-sys` needs
`fontconfig.pc` and Slint 1.19 (`backend-winit` + `renderer-software`) probes
`wayland-client.pc` and x11/x11-xcb via pkg-config, and it shims Ubuntu's
`OVMF_*_4M.fd` firmware into the Arch-expected `/usr/share/edk2/x64/*.4m.fd`
names so Tier 2 UEFI boots instead of skipping — no architecture changed.
`libwim-dev` was originally left out because `wimlib-sys` builds without it;
S40 slice 3 now installs it in both workflows and sets
`WIMLIB_SYS_REQUIRE_LINKED=1` so a missing library fails CI/release instead of
silently dropping WIM/ESD support.

### Architecture and data flow

`cmd_qa(root, options)` builds a `QaSummary` that collects failed stage labels
so the gate reports **every** failure instead of stopping at the first.

1. **Options.** `parse_qa_options` accepts only `--require-qemu` and
   `--privileged`; anything else is a named error. Parsing is a pure,
   unit-tested value (`QaOptions`), so no process is spawned to test it.
2. **Tier 1 (always on).** Eleven unprivileged suites are orchestrated as
   `cargo test` subprocesses with inherited stdio (each suite's own `skip:`
   lines stay visible): the `furus-linux` `partition_table` suite (MBR/GPT),
   the `furus-core` `fat32_format`, `exfat_format`, `ntfs_format`,
   `ext_format` and `udf_format` suites, the `uefi_ntfs::` structural library
   tests, and the Windows suites (`windows::bcd::`, `windows::to_go::`,
   `windows::boot_files::`, `pipeline::bootloader::tests::windows::`). The BCD
   element shapes, the stripped class-0x4 elements, the `0xc0000001`
   regression guard and the SYSTEM hive `SanPolicy=4` assertion all live in
   those pre-existing tests. All targets are regular/sparse files — no root,
   no loop device, no mount.
3. **Privileged opt-in.** The `pipeline_end_to_end`, `loop_device` and
   `mount_seam` suites are `#[ignore]`d by default and need real loop devices.
   Without `--privileged`, `tier1/pipeline-loop` prints an explicit
   `SKIP  ... need --privileged` line; with it, the ignored tests are run
   (`loop` filters out the 4 GiB throughput benchmark on this host).
4. **Tier 2 (conditional).** If `qemu-system-x86_64` is absent, the three boot
   stages print `SKIP` lines and the gate still finishes successfully — unless
   `--require-qemu` was set, in which case the missing toolchain is fatal
   (`bail!`). When QEMU is present:
   * `tier2/bios-smoke` writes a 512-byte MBR boot sector into a scratch
     directory under `std::env::temp_dir()` and boots it with
     `-display none -serial stdio -monitor none -no-reboot -drive ...,format=raw,if=ide`.
     `boot_sector_bytes` assembles a real-mode loop (`cli`, `cld`, then per
     character poll the COM1 line-status register at `0x3FD` for the
     transmit-holding-register-empty bit, write the data port `0x3F8`, finish
     with `hlt` and a `jmp $` park) and ends with the `0x55AA` signature at
     offsets 510/511 that makes SeaBIOS execute the sector at `0x7C00`. The
     marker is `FURUS-QA-OK`; the assertion is a case-insensitive ASCII search
     over the captured raw serial bytes. The scratch directory is removed on
     every path.
   * `tier2/bios-bootloaders` runs the existing
     `pipeline::bootloader::end_to_end::qemu_boot::` suites (Syslinux 4.07,
     FreeDOS, GRUB2 BIOS). Each already has a 10–12 second capture deadline;
     the gate's outer deadline is only a backstop for a hung `cargo` process.
   * `tier2/uefi-ntfs-ovmf` first probes `qemu-system-x86_64`, `grub-mkimage`,
     `mkntfs`, `ntfscp`, `unshare`, `ntfs-3g` and a complete OVMF code+vars
     pair (checked across the common `/usr/share/edk2/...` and
     `/usr/share/OVMF/...` layouts). If anything is missing it prints one
     `SKIP` (or fails under `--require-qemu`); otherwise it runs the existing
     `uefi_ntfs_boot` integration test, which asserts its own `UEFI-NTFS-OK`
     serial marker from the shim's GRUB payload.
5. **Reporting.** Each stage logs `PASS  <label>` or `FAIL  <label>: <reason>`;
   `QaSummary::finish` ends with `qa: all suites passed` or a named list of
   failures and a non-zero exit.

### Decisions and trade-offs

* **Orchestrate existing suites, never reimplement.** The root cause of S27
  was missing automation, not missing functionality. Formatting, MBR/GPT
  writing, BCD parsing and boot capture already have their own tests; `qa`
  only sequences them. Reimplementing any of them inside `xtask` would create
  a second source of truth that could pass while the real code regressed.
* **No `furus-core` dependency in `xtask`.** The gate drives the suites as
  `cargo test` subprocesses and inspects only their exit status and (for the
  smoke test) QEMU's stdout. Linking `furus-core` into `xtask` would drag the
  formatter/tool chain and its dependencies into the maintenance crate,
  duplicate the tests' tool probes, and couple the gate to crate internals.
  Keeping the boundary at the process level means the gate stays small, uses
  only `std` plus the dependencies already present, and exercises exactly the
  code the shipped binaries use.
* **Hand-assembled 512-byte MBR + COM1, not VGA capture.** A deterministic
  byte-coded boot sector that prints `FURUS-QA-OK` to COM1 is the smallest
  possible proof that a BIOS actually executed sector 0 from our image: it is
  file-backed (no loop device or root), needs no framebuffer, terminal or
  graphical console, and makes the assertion a plain byte-substring search.
  Reusing a VGA/framebuffer capture would tie the gate to host graphics and a
  font/rendering path that has nothing to do with boot correctness; the real
  bootloaders are still covered by the existing VGA-tolerant QEMU suites in
  the next stage.
* **Delegate UEFI to the existing OVMF harness.** The `uefi_ntfs_boot` suite
  already builds a shim, boots it under OVMF, and checks both the positive
  (marker present) and negative (marker must be absent without the shim)
  cases. Hand-crafting an EFI binary in `xtask` would duplicate that work and
  lose the negative control.
* **Strict deadlines + `ChildGuard`.** `QA_SUITE_TIMEOUT` is a 120-second
  backstop for each `cargo test` and `QA_QEMU_TIMEOUT` is 30 seconds for the
  smoke boot (well inside the promised 30–60 s window; the 162-byte loop
  prints in well under a second). Every spawn is wrapped so `Drop` kills and
  **reaps** the child, and the QEMU stdout reader runs on a thread while
  stderr is drained, so neither a full pipe nor a surviving `hlt`ed machine
  can hang CI. This is defence in depth: the suites' own 10–12 s capture
  guards handle the normal case, the gate's deadline handles a hung process.
* **`APPDIR` is removed at spawn.** Both `run_suite` and `qemu_bios_smoke`
  call `.env_remove("APPDIR")`. A stale AppImage variable makes
  `furus_core::paths::asset_path` resolve to a non-existent AppImage tree,
  which fails unrelated asset tests (the reason S25 handoffs require
  `env -u APPDIR`); the gate removes it so callers need not remember.
* **Parity ledger intentionally unchanged.** `tools/parity.py` maps analysed
  functions by module/address. S26 and S27 ported no function, so giving them
  rows would be fiction and would break the byte-stable 2,709-row
  `data/parity.csv`. Only the docstring was extended; the completion matrix
  in `README.md` is the authoritative marker for these slices.
* **Flags semantics.** `--require-qemu` changes *missing toolchain* from a
  `SKIP` into a hard failure (it does not force an installed toolchain to
  pass); `--privileged` is the only way to opt into root/loop suites, so the
  default gate remains runnable by an unprivileged CI user. Unknown flags are
  rejected rather than ignored.
* **No `unsafe`, no new dependency.** `xtask` keeps `#![forbid(unsafe_code)]`;
  the real-mode bytes are assembled by pushing `u8` literals into a `Vec`, and
  the tests use the existing pid+atomic-counter `TempDir` pattern.

### Verification record (S27-T2)

All commands were run from `/home/hosi/dev/REA-Furus/furus` with
`PATH="$HOME/.cargo/bin:$PATH"` (and `env -u APPDIR` for the QA gate):

* `cargo xtask parity --check` → exit 0; `parity: data/parity.csv is fresh
  (regeneration changes nothing)`, `2,709 data rows`, all per-disposition
  counts and address sets match. The parity.py docstring edit did not change a
  generated byte.
* `cargo test -p xtask` → `test result: ok. 29 passed; 0 failed; 0 ignored;
  0 measured; 0 filtered out` (21 before T1).
* `cargo fmt --all -- --check` → exit 0, clean.
* `env -u APPDIR PATH="$HOME/.cargo/bin:$PATH" cargo xtask qa` → exit 0,
  `qa: all suites passed`. Eleven Tier 1 suites `PASS`; `SKIP
  tier1/pipeline-loop: loop-device / throughput tests need --privileged`;
  Tier 2 `tier2/bios-smoke`, `tier2/bios-bootloaders` (3 passed / 1 ignored
  GRUB4DOS, 29.63 s) and `tier2/uefi-ntfs-ovmf` (1 passed, 17.55 s) all
  `PASS`. No scratch directory was left in `/tmp`.
* Tool context: `qemu-system-x86_64`, `grub-mkimage`, `mkntfs`, `ntfscp`,
  `unshare`, `ntfs-3g` and an OVMF code+vars pair are installed here, so Tier 2
  genuinely ran rather than skipping. `dpkg-deb` and `cargo-audit` are absent.

### Known limitations

* **No real root/loop test on this host.** `--privileged` was not used; the
  loop-device, mount-seam and ignored pipeline suites are skipped by design.
  Their behaviour is only covered where they are individually documented.
* **Host-specific SeaBIOS.** The BIOS smoke test asserts a COM1 marker under
  this host's SeaBIOS via `-display none`; a different firmware that does not
  map COM1 the same way could fail without indicating a product regression.
  The marker assertion tolerates case, not a different console device.
* **No fresh Windows BIOS boot.** Windows coverage in Tier 1 is BCD
  element-parity and SYSTEM-hive structural tests, not a booted SeaBIOS
  Windows To Go image; no legacy BIOS Windows boot is claimed as verified.
* **GRUB4DOS and real hardware remain out of scope.** The GRUB4DOS boot test
  is `#[ignore]`d pending a caller-supplied `grldr`, and no physical USB stick
  was booted in this environment.
* **CI wiring is not yet done.** T3 (`.github/workflows/ci.yml`) is a separate
  slice; until then the gate is local-only.

---

## S29 — GUI / IPC verification without root, display or devices

S29 closes the verification gaps around the unprivileged GUI / root-helper
split. It changes no runtime behaviour and no wire format and adds no
dependency. Every gate runs on a plain CI runner: no root, no display server,
no real block device, no pkexec/polkit/system bus and no async runtime. The
three code slices are `571ca4b`, `c3fb0b2` and `450c8fe`.

### Single-source identifiers + a scanner for non-importable literals (slice 1)

The D-Bus name, object path, interface, polkit action, four error names and
the installed helper path/argument already matched across the GUI, helper and
packaging — the bug class was that the literals were duplicated with no
automated enforcement, so they could drift silently. Slice 1 puts ten
`pub const NAME: &str = "..."` values in `crates/furus-proto/src/service.rs`;
the GUI's D-Bus client and the helper import them (the helper keeps its old
`pub const` names as thin aliases so callers and tests need no edits). No
behaviour changes.

Packaging files and the helper's `#[zbus::interface(name = "...")]` macro
cannot import a Rust constant — the macro needs a literal. So `xtask`'s
`contract --check` reads the literal values straight out of `service.rs` and
asserts every packaging file agrees, rejecting the legacy `org.furus.`
namespace and the old `/usr/lib/furus/furus-helper` path with file/line errors.
`xtask` deliberately has no `furus-proto` dependency, so this is a small
string scan rather than a compile-time import; keep the const declaration
spelling stable or the scanner breaks. `packaging/README.md` alone is skipped
by the negative scan because it discusses the rejected namespace in prose.
The check is wired into `cargo xtask ci` between `parity --check` and `size`,
so a drift in any of the three copies is a CI failure.

### Offscreen Slint render smoke (slice 2)

`crates/furus-gui/tests/render_smoke.rs` proves the window can be built and
drawn with no window system. It installs a minimal `Platform` whose window
adapter hands out one shared `Rc<MinimalSoftwareWindow>` (software renderer,
320x240), calls `set_platform` before creating any component, then instantiates
`ui/main.slint` via `slint::include_modules!()`. It turns on **all four**
conditional overlays at once (`advanced-visible`, `log-open`, `confirm-visible`,
`checksum-visible`) with the four hash checkboxes and a four-element
`checksum-digests` model, forcing every hidden binding to evaluate, and renders
into a vector of boolean target pixels. The two assertions are that the draw
callback ran and that at least one pixel drew — no exact colour or font-metric
claim. It is a single-test binary: `set_platform` is process-global, so one
test per binary keeps it race-free. No `i-slint-backend-testing` dependency and
no `configure_test_fonts()` are needed for that weak claim.

**`deny` vs `forbid`.** `slint::include_modules!()` expands to vtables that
hardcode `#[allow(unsafe_code)]`; under a crate-level `#![forbid(unsafe_code)]`
that is the hard error **E0453**. The test therefore opens with
`#![deny(unsafe_code)]`, exactly like `src/main.rs`. No hand-written line is
unsafe and the workspace `[lints] unsafe_code = "deny"` is untouched. The
`furus-gui` library root still keeps the literal `forbid`.

### Real compiled-helper wire test (slice 3)

`crates/furus-gui/tests/helper_wire.rs` launches the **compiled** helper
(binary found via `current_exe()` with a one-shot `cargo build` fallback) and
drives it through the GUI's *production* seams: `PkexecTransport::with_command`
spawns `/bin/sh -c` in place of `pkexec`; `EventStream` parses every stdout line
with `furus_proto::from_jsonl_line`; `Run::apply` consumes the events. No stub,
mock transport or second parser.

The plan points at a nonexistent `/dev/furus-qa-missing-*` path, so the helper
refuses at `validate::device_node_checks` before any image hashing, device
open or write. The test asserts a single terminal `Done` with
`Outcome::Refused { code: "not_a_block_device" }`: only the real validator
emits that code, whereas a transport-synthesised `Done` uses `"exit"`, so the
code proves the real helper ran. Feeding that event through `Run` yields
`Finished(Refused(...))` with `configuration_locked() == false`.

`unshare -Ur` is probed first and the test prints a SKIP and returns when user
namespaces are unavailable; it maps the caller to uid 0 **inside the namespace
only**, satisfying the helper's root check without creating host root. The
wrapper is `exec unshare -Ur '<helper-path>' "$@"` with **no `shift`**: under
`sh -c SCRIPT name arg...` POSIX puts `name` in `$0` and `$@` is already
`--plan FILE --progress jsonl`, so a `shift` would drop `--plan` and turn the
intended refusal into a usage error. No pkexec, polkit, bus, async runtime,
sleep, new timeout or new dependency is involved.

### Size and verification

The release binaries are byte-for-byte identical to `size-baseline.json`
(`furus` 1,810,152, `furus-helper` 1,406,296, `furus-gui` 12,774,280): the new
files are integration tests, not the release binaries the size gate measures,
so no baseline change was needed. At the S29 tip `cargo xtask ci` exits 0
(`contract --check` PASS, assets 86/86, parity 2,709 rows, size within the
committed allowance, `cargo-deny` ok; `cargo-audit` SKIP/not installed) and
`env -u APPDIR cargo xtask qa` exits 0 (`qa: all suites passed`, including the
documented `tier1/pipeline-loop` SKIP and both QEMU/UEFI Tier 2 tiers).

**Not exercised here:** the `unshare` SKIP branch (user namespaces work on this
host) and the one-shot `cargo build` fallback (the helper binary was already
present); the pre-existing non-fatal `cargo-deny` duplicate-crate warnings
(zbus 5/6, thiserror 1/2, toml, windows-sys, …) remain unchanged.

---

## S30 — Release workflow, A12 dormancy and v0.1.0 readiness

S30 makes the project releasable without changing what the binaries do. It adds
a tag-triggered GitHub Actions workflow, documents the two update-check config
fields as dormant, and writes the user-facing v0.1.0 changelog and release
checklist. No runtime behaviour, wire format, dependency or binary size changes:
the release binaries are byte-for-byte the ones measured by the S29 size gate.
The three landed slices are `eff1b70`, `3d49f33` and `6aa51b5`; this wrap-up and
the final handoff close the series.

### Four-job release workflow and least privilege

`.github/workflows/release.yml` triggers on a pushed `v*` tag, or on a manual
`workflow_dispatch` where the operator must supply the existing tag in a
required `tag` input (on a manual run `github.ref_name` is a branch, not a tag)
and a `publish` boolean that defaults to false, so a manual run is a dry run
unless publication is explicitly requested. The workflow has four jobs, and the
build/publish split is a security boundary, not a stylistic choice:

* **`build`** holds only `contents: read` (as does the workflow top level). It
  runs all the work that touches untrusted inputs — checkout, pinned Rust
  1.99.0 toolchain with rustfmt/clippy, pinned cargo-deny 0.20.2 and cargo-audit
  0.22.2 installs, the full QA apt package list, the OVMF 4M firmware symlink
  shim, then `cargo xtask ci`, `cargo xtask qa` and `cargo xtask dist`. It
  uploads `target/dist/` as one artifact and derives the version and target
  from the single tarball for the downstream jobs.
* **`package-rpm`** (`needs: build`, read-only) consumes the dist tarball and
  `packaging/rpm/furus.spec` in a Fedora container, builds with `rpmbuild
  --define` overrides and verifies the resulting `.rpm` with `rpm -qlp` /
  `rpm -qpR` before uploading it.
* **`package-arch`** (`needs: build`, read-only) consumes the same tarball and
  `packaging/arch/PKGBUILD` in an Arch container as a non-root builder, builds
  with `furus_version`/`_target` environment overrides and verifies the
  `.pkg.tar.zst` contents before uploading it.
* **`publish`** (`needs: [build, package-rpm, package-arch]`) is the **only**
  job with `contents: write`. It downloads all three artifacts merged into one
  `release/` directory, flattens them (see below), regenerates and re-verifies
  the unified digests, then publishes the GitHub release with the built-in
  `github.token`. Its final step is gated on `push` events or `inputs.publish`.

Keeping build/package and publish apart means a compromised build script,
dependency, recipe or toolchain step cannot mint a release: those steps never
see a write token. Only the small, auditable publish job does. All jobs use
full-SHA-pinned actions; the checkout and rust-toolchain pins are inherited from
`ci.yml`, and the artifact upload/download pins were resolved deliberately
(dates recorded in the workflow comments), not by blind bumping.

### Dist artifacts, SHA256SUMS and cross-job verification

`cargo xtask dist` is the single source of publishable bytes. It builds the
release workspace and re-checks the committed binary size budgets, validates the
packaging files, stages a clean install tree (`/usr/bin/furus`,
`/usr/bin/furus-gui`, `/usr/libexec/furus-helper` and the polkit/D-Bus/desktop/
AppStream/icon/licence files under `/usr/share`), writes a deterministic
`furus-<version>-<triple>.tar.gz` and reads it back to confirm it matches the
staging tree. With no `--target` it builds the host triple, so there is one
`SHA256SUMS` per run under `target/dist/<triple>/`.

`SHA256SUMS` has one line per produced artifact in the form
`<64-hex digest>  <bare filename>` — two spaces, a bare filename with no
directory component, stable artifact order. The `dist` artifact is uploaded
with `path: target/dist/`, so its tarball, `.deb` and (single-line) `SHA256SUMS`
arrive under a `<target>/` subdirectory when artifacts are downloaded, whereas
the RPM and Arch artifacts (uploaded from `out/*.rpm` and `out/*.pkg.tar.zst`)
are already flat in `release/`. The publish job therefore **flattens first**:
it deletes only the nested, narrower `SHA256SUMS` and moves every remaining
nested file up to the `release/` root. This is a deliberate no-op for an
already-flat layout and cannot collide, because dist basenames are
target-suffixed while the RPM/Arch basenames are different formats. Only then
does it copy nothing and regenerate one unified `SHA256SUMS` over all four
kinds (`*.tar.gz`, `*.deb`, `*.rpm`, `*.pkg.tar.zst`) and run
`sha256sum -c SHA256SUMS` there. A mismatch or corruption in the
upload/download round trip fails the job **before** `gh release create` runs,
so the bits published are exactly the bits built and verified. `gh` is
preinstalled on the runner and is called with an explicit `--repo` because the
publish job has no checkout, which avoids a third-party release action and any
secret beyond `github.token`.

### Why the `.deb` is conditional

`cargo xtask dist` builds a `.deb` only when `dpkg-deb` is on PATH. On this
development host `dpkg-deb` is absent, so the command prints
`skip .deb: dpkg-deb not available` and still exits 0 with the tarball plus
`SHA256SUMS` — the `.deb` is optional to the build, never a hard failure. The
release workflow adds `dpkg` to its apt list (one short comment explains why),
so `dpkg-deb` is present on `ubuntu-latest` and the runner genuinely produces
the `.deb` that the release job's glob expects. If that apt entry were removed,
the release would break at publication time even though local `dist` would keep
passing; that coupling is why the checklist asks the maintainer to note a local
`.deb` skip rather than assume the artifact exists.

### Dormant A12 config fields

The `check_updates` and `update_channel` fields on `furus-core`'s `Config` exist
only for **schema compatibility**: they are persisted and round-tripped so
existing TOML configs keep deserialising, but no code reads them to perform an
update check. They have no defaults change, no behaviour and no new types —
only their doc comments (and the README's "dormant fields" note) now say so
explicitly. There is no HTTP client and no background network call anywhere in
the tree; nothing connects to the network because of these fields. Decision A12
("telemetry: none; network only on explicit user action") therefore stays
**proposed** — S30 documents that policy, it does not implement or approve a
telemetry feature. The `net` row in `data/parity.csv` is a ledger assignment,
not a live update-check feature.

### Verification at S30 close

All gates were run from the repo root with
`export PATH="$HOME/.cargo/bin:$PATH"`:

* `cargo xtask ci` → exit 0, `ci: all gates passed`: fmt and clippy
  (`-D warnings`) clean; all workspace test suites green; `assets --check`
  `86 entries, 86 files verified`; `parity --check` `2709 data rows`;
  `contract --check` green; `size` within the committed baseline allowance,
  all budgets OK; `cargo-deny` `advisories ok, bans ok, licenses ok, sources ok`.
  `cargo-audit` → `SKIP (not installed)` (pre-existing, reported as a skip, not
  a failure), with pre-existing non-fatal `warning[duplicate]` lines from
  `Cargo.lock` during the deny step.
* `cargo xtask qa` → exit 0, `qa: all suites passed`: all Tier 1 structural
  suites and all Tier 2 headless QEMU/SeaBIOS/OVMF suites pass; the only skip is
  the documented `tier1/pipeline-loop: loop-device / throughput tests need
  --privileged`.
* `cargo xtask dist` → exit 0: `target/dist/x86_64-unknown-linux-gnu/` contains
  `furus-0.1.0-x86_64-unknown-linux-gnu.tar.gz` and `SHA256SUMS`; the `.deb` is
  skipped locally (`dpkg-deb` absent). Each `SHA256SUMS` line is
  `<digest>  <bare filename>`, and `sha256sum -c SHA256SUMS` passes from that
  directory.
* `cargo fmt --all -- --check` → clean; `git diff --check` → clean.

The binary sizes are unchanged from `size-baseline.json` (`furus` 1,810,152,
`furus-helper` 1,406,296, `furus-gui` 12,774,280 bytes). The release workflow
itself was **not** executed locally: that needs a GitHub runner and a real `v*`
tag. Hardware acceptance in `docs/RELEASE-CHECKLIST.md` (GUI/hotplug on a real
desktop and UEFI/Legacy BIOS boots of Linux, Windows installer and Windows To Go
media) is a manual maintainer sign-off, not a CI-verified step. The authoritative
close-out record is `docs/handoffs/HANDOFF-S30.md`.

## S31 — Native RPM/Arch packages in the release workflow

S31 extends S30's tag-triggered release with first-class Fedora (`.rpm`) and
Arch (`.pkg.tar.zst`) artifacts. It adds no runtime behaviour, wire format,
dependency or binary size: the release binaries are byte-for-byte the ones
measured by the S29/S30 size gate, and the update-check config fields stay
dormant as documented above (A12 remains **proposed**). The three landed slices
are `dd891b4`, `467559a` and this documentation commit.

### One dist build, reused by every distro job

`cargo xtask dist` remains the single source of publishable bytes. Its
deterministic `furus-<version>-<triple>.tar.gz` and the exact staged `usr/`
tree are consumed unchanged by the Debian, Fedora and Arch recipes — there is
no second tarball, no flattened archive and **no Rust recompilation** in any
downstream job. This is the core invariant of the slice: whichever distro
artifact a user installs, its binaries come from one build, in one place, so
the four published artifacts cannot drift apart. `xtask dist` re-checks the
committed size budgets before it writes anything, so the reused tarball is the
already-budgeted one.

### Four-job DAG and least privilege

S30's two-job workflow (`build` → `release`) becomes a four-job DAG:

```
build  (ubuntu-latest, contents: read)
  ├─ outputs: version, target   (derived from the one dist tarball)
  ├─ uploads artifact "dist"    (target/dist/ contents)
  ├─> package-rpm   (fedora:latest,   needs: build, contents: read)
  │      uploads artifact "rpm"   (*.rpm only)
  ├─> package-arch  (archlinux:latest, needs: build, contents: read)
  │      uploads artifact "arch"  (*.pkg.tar.zst only)
  └─> publish       (ubuntu-latest, needs: all three, contents: write)
         downloads pattern '*', merge-multiple:true
         unified SHA256SUMS -> sha256sum -c -> gh release create
```

`build` still runs everything that touches untrusted inputs (checkout, pinned
Rust 1.99.0 toolchain, pinned cargo-deny/cargo-audit, the full QA apt list and
OVMF shim, then `xtask ci` → `xtask qa` → `xtask dist`) and holds only
`contents: read`. The two packaging jobs also hold only `contents: read`, run
in parallel, depend solely on `build` (not on each other), and do only native
package tooling on the already-built tarball. **Only `publish` holds
`contents: write`**, and it contains no checkout and no compilation — it is
the same small, auditable release step as in S30, so a compromised build or
packaging step cannot mint a release. `VERSION` and `TARGET` for the recipes
come from the build job's `dist-info` step, which derives them from the one
dist tarball; deriving them from the tag would be wrong because Cargo's package
version can differ from the tag.

### Parameterization interfaces

The two recipes take their overrides through deliberately different interfaces,
matching each tool's conventions:

* **RPM uses `rpmbuild --define`.** `packaging/rpm/furus.spec` reads overridable
  macros `furus_version` and `furus_target` with safe defaults
  (`0.1.0` / `x86_64-unknown-linux-gnu`), so a plain `rpmbuild -bb` still works.
  CI passes `--define "furus_version <VERSION>" --define "furus_target
  <TARGET>"`. Environment variables are not the interface for a spec file.
  The spec uses Fedora-correct dependency names (`wimlib`, `polkit`,
  `fontconfig`, `ntfs-3g`, `e2fsprogs`, `udftools` — no Debian-only `libwim15`)
  and `%global debug_package %{nil}`, because nothing is recompiled and there
  is no debuginfo to split out (an empty auto-generated debugsource package is
  a fatal `error: Empty %files file` on Fedora 45 / RPM 6.1).
* **Arch uses environment variables**, `furus_version=<VERSION>` and
  `_target=<TARGET>`, passed to `makepkg`. Crucially these are **not `pkgver`**:
  `/usr/bin/makepkg:1252` unsets `pkgver` (a `pkgbuild_schema_strings` name)
  before sourcing the PKGBUILD, so `pkgver=${pkgver:-...}` silently falls back
  to the default. `furus_version` is a non-schema name (and matches the RPM
  override name), and `_target` is likewise not unset. `sha256sums=('SKIP')`
  is deliberate — the workflow already verifies the tarball against
  `SHA256SUMS` before the recipe sees it, so a second hash would couple the
  recipe to one artifact build — and `options=(!strip)` stops makepkg from
  re-stripping the already-stripped dist binaries and emitting misleading
  `gdb-add-index` errors. The CI invocation also passes `--nodeps`: the lane
  only repackages prebuilt binaries and installs nothing from `wimlib`, and
  the AArch64 ports image may not carry that package. The declared `depends`
  are still asserted from the package's `.PKGINFO` after the build.

Both preserve all eleven install paths (the only cross-distro difference is the
license path: `licenses/furus` for RPM, `licenses/furus-linux` for Arch).

### Smoke-check strategies

Each package job asserts the staged tree before upload, using the native tool
that can read that format, and prints dependency information for the log:

* RPM: `rpm -qlp <pkg>` lists the package's paths and is compared against the
  eleven expected paths, then a count of the `furus-linux/assets` entries must
  equal 86; `rpm -qpR <pkg>` and `rpm -qp --recommends <pkg>` print
  the derived strong Requires and the declared weak deps (no `libwim15`).
* Arch: `tar --zstd -tf <pkg>` lists the package's paths for the same
  eleven-path comparison and the same 86-entry assets count. The count regex
  (`^usr/share/furus-linux/assets/.+`) matches files only, because `tar` also
  lists the directory entry itself.
* Debian: `dpkg-deb -c` is the equivalent content check in the dist path.

The Debian check is conditional because `cargo xtask dist` emits a `.deb` only
when `dpkg-deb` is on PATH; `dpkg-deb` is absent on this development host (so
`dist` prints `skip .deb: dpkg-deb not available` and still exits 0) but is
installed on `ubuntu-latest` by the workflow's apt step, so the release really
produces the `.deb` its glob expects. Every upload step uses
`if-no-files-found: error`, so a missing or mis-named artifact fails before
publish rather than leaving an unexpanded glob.

### Unified SHA256SUMS and the `--repo` fix

`publish` downloads all three artifacts with `pattern: '*'` and
`merge-multiple: true` into one `release/` directory, deletes the dist job's
narrow tarball-only `SHA256SUMS`, and regenerates a single one covering
`*.tar.gz *.deb *.rpm *.pkg.tar.zst` with bare filenames. It then runs
`sha256sum -c SHA256SUMS` in that directory: a mismatch or corruption in the
upload/download round trip fails the job **before** `gh release create`, so
the published bits are exactly the built and verified bits. Publication uses
`gh release create "$TAG" --title "$TAG" --generate-notes --repo
"${{ github.repository }}"` with `GH_TOKEN: ${{ github.token }}`. The exact
`--repo "${{ github.repository }}"` argument is a user-mandated fix for the
prior v0.1.0 release failure `gh: fatal: not a git repository`: the publish job
has no checkout, so `gh` cannot infer the repository from a Git remote. No
checkout was added — the fix is on the command itself.

### Dry runs

`workflow_dispatch` gains a boolean input `publish` (default `false`) so manual
runs are dry runs: `build`, `package-rpm` and `package-arch` still run and
fully verify their artifacts, but the `Publish GitHub release` step is gated by
`if: github.event_name == 'push' || inputs.publish`, so nothing is published.
A pushed `v*` tag always publishes (`TAG = github.ref_name`); a manual run uses
`TAG = inputs.tag`. One caveat is unchanged from S30: checkout on a manual
dispatch follows the dispatch branch, not `inputs.tag`, so the branch must
already contain the intended recipe and tarball-producing code.

### Verification at S31 close

All gates were run from the repo root with
`export PATH="$HOME/.cargo/bin:$PATH"`:

* `cargo xtask ci` → exit 0, `ci: all gates passed`: the packaging contract
  still passes with the new `wimlib` token in the RPM validator, and
  `size` reports `within committed baseline allowance, all budgets OK` with
  the same bytes as S30 (`furus` 1,810,152, `furus-helper` 1,406,296,
  `furus-gui` 12,774,280). `cargo-audit` remains a documented `SKIP (not
  installed)`.
* `cargo xtask qa` → exit 0, `qa: all suites passed`, with only the documented
  `tier1/pipeline-loop` skip (loop-device/throughput tests need
  `--privileged`).
* `git diff --check` → clean; `git status --short` shows only the in-scope
  documentation paths.

The recipes themselves were exercised outside GitHub Actions in slice 1 (a
real `makepkg` build and a real `rpmbuild` build in `fedora:latest`, each
asserting the ten paths) and the workflow YAML was parsed and statically
asserted in slice 2. The workflow was then validated end-to-end on 2026-11-21:
tag `v0.1.1` ran all four jobs green and published five assets whose digests
matched the unified `SHA256SUMS` (see
`docs/handoffs/HANDOFF-S31-publish-release.md`). `actionlint` remains
unavailable here, and `.deb`/hardware validation is still manual. The
authoritative close-out record is `docs/handoffs/HANDOFF-S31.md`.

## Rebrand to `furus` (2026-11-21)

A full rename of the original Windows utility's project name to `furus` was
decided on 2026-11-21. The rename is a **naming and packaging change only**: no
on-disk format, plan schema, test fixture or build input was altered, and no
new dependency was added. Slice 1 changed the code and packaging; slice 2
rewrote the documentation.

### What was renamed

* Workspace and crates: `furus-proto`, `furus-core`, `furus-linux`,
  `furus-helper`, `furus-cli`, `furus-gui` (the `wimlib-sys` FFI crate is
  unchanged). Rust module paths (`furus_core::…`, `furus_proto::…`) follow the
  new name; no old-style field names are introduced. Test env vars (`FURUS_*`,
  for example `FURUS_TEST_GRLDR`, `FURUS_ASSETS`, `FURUS_TARGET`) and temp-file
  prefixes (`furus-plan-…`, `furus-helper-stdout`/`-stderr`) all follow the new
  name.
* Binaries and commands: the CLI is `furus`, the GUI is `furus-gui`, the
  privileged helper is `furus-helper`, installed at `/usr/bin/furus`,
  `/usr/bin/furus-gui` and `/usr/libexec/furus-helper`.
* D-Bus and polkit: the bus name, interface and object path are
  `org.furuslinux.Helper1` and `/org/furuslinux/Helper1`; the polkit action is
  `org.furuslinux.write-device`; the policy, service, bus-conf, desktop,
  metainfo and icon files are `org.furuslinux.policy`,
  `org.furuslinux.Helper1.service`, `org.furuslinux.Helper1.conf` and
  `org.furuslinux.Furus.*`. These identifiers are single-sourced in
  `crates/furus-proto/src/service.rs` and checked by `cargo xtask contract
  --check`, so the GUI, helper and packaging copies cannot drift.
* Package outputs and recipes: the dist tarball, `.deb`, `.rpm` and
  `.pkg.tar.zst` all use the `furus-*` prefix; the RPM recipe is
  `packaging/rpm/furus.spec` with `Name: furus` and overridable
  `furus_version`/`furus_target` macros, and the Arch recipe uses
  `pkgname=furus-linux` with a `furus_version` environment override.
* Documentation: `README.md` keeps exactly one lowercase mention of the
  original name in its opening paragraph, where it states that this is a clean
  implementation of that utility in Rust for Linux. Everywhere else docs use
  `furus`/`Furus` or a generic phrase. No upstream URL or filename was
  invented: provenance text says "the original Windows utility" instead of
  fabricating a new domain or asset name.

### Deliberate data-integrity exceptions (kept byte-identical)

These are the only places where the old name survives in the tree, and none of
them is user-facing documentation:

* `assets/` is protected data: the 86 binary payloads under
  `assets/resources/` and `assets/manifest.json` are kept byte-identical.
  They are upstream evidence with pinned sizes and SHA-256 hashes, verified by
  `cargo xtask assets --check`; renaming or rewriting them would break that
  check and the licence audit in `LICENSES.md`.
* `crates/furus-gui/src/i18n_bridge.rs` keeps the upstream `.loc` catalog
  asset-name literal (the translation-database filename from the original
  utility) verbatim: it is the name of a real embedded upstream asset that the
  loader must recognise on disk, not a project identifier.
* `data/*.csv` keeps the raw reverse-engineering evidence, and the
  `BY_MODULE` key in `tools/parity.py` that carries the original project's
  module label is unchanged. These pin module names to the analysed upstream
  functions and are required for `cargo xtask parity --check`; changing them
  would desynchronise the 2,709-row ledger.

### Publication status

Release `v0.1.1` was published on 2026-11-21 with the pre-rebrand asset names
(five assets, digests matching `SHA256SUMS`). Because the published artifacts
carry the old identity, replacing that release and tag with rebranded artifacts
is tracked as Slice 4 and is **not** part of this rename.

## Dual-architecture release workflow (2026-11-21)

This section records the dual-architecture extension of S30/S31's release
workflow and supersedes the "one dist build, reused by every distro job" and
four-job-DAG descriptions above where they describe a single architecture. No
runtime behaviour, wire format, dependency or binary size changed: the release
binaries are byte-for-byte the ones measured by the size gate. The workflow and
test changes are committed and pushed on `main` at `cc15dca`.

### Matrix design

`.github/workflows/release.yml` now builds **natively** on each architecture
via a two-entry matrix on the `build`, `package-rpm` and `package-arch` jobs
(`strategy.fail-fast: false`):

| arch | target triple | runner |
| --- | --- | --- |
| `x86_64` | `x86_64-unknown-linux-gnu` | `ubuntu-latest` |
| `aarch64` | `aarch64-unknown-linux-gnu` | `ubuntu-24.04-arm` |

There is no cross-compilation: each lane uses a native runner for its triple,
and `cargo xtask dist --target ${{ matrix.target }}` puts the tarball name and
dist directory under that triple. Each job uploads arch-suffixed artifacts
(`dist-<arch>`, `rpm-<arch>`, `arch-<arch>`) so the two lanes cannot collide.
Every lane derives its version from its own single dist tarball (the Git tag
can differ from Cargo's package version), so the removed `dist-info` output and
all `needs.build.outputs` references are gone. The `publish` job still has no
checkout, contains no compilation, and is the only job holding `contents: write`;
all action SHA pins are unchanged.

### Per-arch artifacts and the unified digest

Each architecture produces the same four artifact kinds from its own dist
build, for eight packages total:

| arch | artifacts |
| --- | --- |
| `x86_64` | `furus-0.1.0-x86_64-unknown-linux-gnu.tar.gz`, `furus-0.1.0-x86_64-unknown-linux-gnu.deb`, `furus-0.1.0-1.fc45.x86_64.rpm`, `furus-linux-0.1.0-1-x86_64.pkg.tar.zst` |
| `aarch64` | `furus-0.1.0-aarch64-unknown-linux-gnu.tar.gz`, `furus-0.1.0-aarch64-unknown-linux-gnu.deb`, `furus-0.1.0-1.fc45.aarch64.rpm`, `furus-linux-0.1.0-1-aarch64.pkg.tar.zst` |

`publish` downloads all artifacts with `merge-multiple: true`, flattens the two
nested `<target>/` directories (deleting only the narrower per-arch
`SHA256SUMS`), then regenerates **one unified `SHA256SUMS` with eight lines** —
one per package — and runs `sha256sum -c SHA256SUMS` before `gh release create`.
A mismatch or corruption in the upload/download round trip therefore fails
before publication, and the nine release assets (8 packages + `SHA256SUMS`) are
exactly the verified bytes. The RPM build passes an overridable
`furus_build_arch` macro (default `x86_64`) that drives `BuildArch:`, so the
aarch64 RPM carries the right architecture.

### Why `xtask ci` is x86-only

`xtask ci` includes the size-drift gate, whose committed `size-baseline.json`
is host-specific (recorded on x86_64); running it on ARM would fail spuriously.
Only the x86_64 lane runs `xtask ci` (fmt, clippy, tests, assets, parity,
contract, size and cargo-deny). **Both** lanes run `xtask qa` and `xtask dist`;
`dist` still enforces the absolute release size budgets on ARM even though the
relative size-drift gate does not run there. The x86-only boot/QEMU step also
installs `qemu-system-x86`, OVMF, `grub-common` and `grub-pc-bin` plus the
`/usr/share/edk2/x64` firmware shim; the aarch64 lane skips the QEMU/OVMF
Tier 2 boot tests, which remain covered by the x86 lane.

### The ARM Arch port image and its trust tradeoff

The official `archlinux:latest` image publishes an **amd64-only** manifest — it
has no `linux/arm64` variant — so the aarch64 `package-arch` lane cannot use it.
It instead uses the maintained, unofficial AArch64 port image

```
lfdevs/archlinux-ports:base-devel@sha256:a24c8b0151cdfcd678027eebba1d315f3c0d5433747c314b95e634a4492e280b
```

x86_64 keeps the exact original `archlinux:latest` string. The port image is
pinned by index digest, so the mutable `base-devel` tag cannot drift this
build; the digest was resolved from the registry (HTTP 200) to an OCI index
containing `linux/arm64`. Trust/supply-chain note: this is a **third-party**
image, not an official Arch release artifact — the publisher documents a
bootstrap trust path through a drzee.net signing key, and the produced packages
target ARMv8.2-A+. The user explicitly accepted this tradeoff; the digest pin
bounds it to one reviewed image.

### exfat whitespace fix

The `dump.exfat` geometry assertions in
`crates/furus-core/tests/exfat_format.rs` originally pinned the exact column
padding of `dump.exfat` output. exfatprogs 1.2.2 emits spaces for those fields
on x86_64 but tabs on aarch64, so the aarch64 QA suite failed on formatting
alone. Commit `cc15dca` collapses whitespace before comparing (`split_whitespace()`
joined with single spaces), preserving every value checked while accepting both
column layouts.

### Validation

Dry run `44931040759` (`workflow_dispatch`, `publish=false`) on `cc15dca`
finished green: both native builds, all four package jobs (two per arch), and
`publish`'s download, flatten and checksum steps passed. The final
`gh release create` step was correctly skipped. The authoritative process
record is `docs/handoffs/HANDOFF-aarch64-release.md`.

The final publication was completed by the tag-push run `44933721775`: the old
`v0.1.1` release and tag were deleted and `v0.1.1` was republished from `f763fdc`
with all six jobs green. The new release carries exactly 9 assets (8 packages
plus the unified `SHA256SUMS`); all assets were downloaded, `sha256sum -c
SHA256SUMS` passed for all eight packages, and every GitHub asset digest matched
its local hash.

## S32 — Native XDG desktop portal file picker and UI polish

### Diagnosis

On Omarchy (Arch + Hyprland/Wayland) the GUI's SELECT button failed with
`No file picker found (install zenity or kdialog) to select a boot image.` The
old `pick_image_path()` lived directly in `main.rs` and only tried zenity then
kdialog, synchronously on the Slint UI thread. That had three consequences: it
depends on a GTK/Qt helper being installed (not true on a minimal Wayland
session), it blocks the event loop while the helper runs, and there was no way
to supply an image path from the command line (e.g. a file-manager "Open With"
action). A separate visual complaint was an excess blank vertical gap above the
"Show log" button on tall tiling windows.

### Picker module and protocol details

`crates/furus-gui/src/picker.rs` is the single owner of image selection. It
exports `PickerOutcome { Selected(PathBuf), Cancelled, Unavailable(String) }`
and `pick_image_path()`, which is `resolve_chain(pick_via_xdg_portal(),
pick_via_fallbacks)`. The chain falls through **only** on `Unavailable`; a
`Cancelled` response is terminal and never triggers zenity. That distinction is
covered by pure unit tests.

`pick_via_xdg_portal()` runs one `zbus::block_on(portal_open())`. The important
protocol detail is ordering: the `Request` proxy is created and its `Response`
signal stream subscribed **before** calling
`org.freedesktop.portal.FileChooser.OpenFile`, so a fast portal cannot emit the
response in the gap between the method reply and our subscription. The signal
is awaited with `poll_fn(Stream::poll_next)` rather than a nested `block_on`,
keeping everything inside the single outer `block_on`. The call signature is
`(s, s, a{sv}) -> o`; `parent_window` is the empty string, which is valid. The
request object path is derived from the unique bus name by stripping the
leading `:`, replacing `.` with `_`, and appending the handle token:
`/org/freedesktop/portal/desktop/request/<sender>/<token>`. The token is
`furus_open_<pid>_<AtomicU64 counter>`. Response 0 means success: the first
element of the `uris` field is decoded by `decode_file_uri` (handles `file://`
with an optional `localhost` authority, `%XX` decoding, UTF-8 validation,
rejects malformed `%` escapes, deliberately does not translate `+` to space).
Any other response maps to `Cancelled`; any error maps to `Unavailable`.

**Critical dependency correction.** The handoff spec assumed
`zbus::blocking::Connection::session()`, but the workspace pins zbus 6.2.0,
which has no `zbus::blocking` module. The crate's established pattern in
`crates/furus-gui/src/ipc/dbus.rs` is `zbus::block_on(async { … })` on a
dedicated thread, and `picker.rs` follows it. No async runtime was added. The
canonical zbus 6 re-exports `Variant`, `OwnedVariant` and `OwnedObjectPath` come
from `zbus::wire`; `zbus::zvariant` is deprecated since 6.0 and is unused.

The fallback still tries zenity then kdialog, but its error message now names
`xdg-desktop-portal` and the `furus-gui /path/to/image.iso` escape hatch.

### Threading and event-loop marshalling

`on_select_clicked` in `main.rs` no longer calls the picker directly. An
`Arc<AtomicBool>` guard uses `swap(true, Ordering::AcqRel)` to reject a second
click while a dialog is open. A named `furus-file-picker` thread calls
`pick_image_path()` and marshals the outcome back with
`slint::invoke_from_event_loop`, following the existing
analysis/checksum/device dispatcher pattern (clone `SessionHandle` +
`ui.as_weak()` into the worker; render from the UI thread). On the UI thread,
`Selected` calls `select_image`, `Cancelled` is a silent no-op, and
`Unavailable` sets `note`. The busy flag is released on every path: inside the
queued closure (via a dedicated clone), on `invoke_from_event_loop` failure, and
on thread-spawn failure. No Slint widget or `Session` is mutated off the UI
thread, and the `MutexGuard` is dropped in an inner block before `render` to
avoid re-entrant borrows.

### CLI positional image path

`main()` now uses `std::env::args_os().nth(1)` so non-UTF-8 paths survive.
`--version`, `--help` and `-h` keep their fast paths and exit before any
display or euid initialization. Other leading-`-` arguments are rejected as
unknown options so a typo is not mistaken for a path. A non-flag argument is
converted to `PathBuf` and passed as `run_gui(startup_path)`; just before the
final render, `session.borrow_mut().select_image(path, &analyzer_sender)`
pre-selects and analyzes it. The analyzer sender is created before both this
call and the SELECT wiring, so the worker always exists.

### UI spacing fix

`MainWindow` has `preferred-height: 640px` and no max height, so a tall tiling
window gives it spare vertical space. The parent `VerticalLayout` in
`ui/main.slint` (line 122) had Slint's default `alignment: Stretch`, and the
status `Text` had `vertical-stretch: 1`, so that one element absorbed all spare
height and appeared as a blank gap above "Show log". Removing the stretch alone
is insufficient: under `Stretch`, when the sum of stretch factors is 0, Slint
distributes spare height equally among all growable items, and Slint buttons
have no `max-height` so they would become tall. The fix therefore also sets
`alignment: start;` on the parent layout: every item stays at its preferred
size and the spare height is parked at the bottom. The confirm and checksum
overlays are siblings outside this layout and are unaffected.

### Build and verification consequences

The new module and wiring grew the `furus-gui` release binary by 32,128 bytes
(12,774,280 → 12,806,408), still far below its 14,000,000-byte budget; the size
baseline was refreshed in commit `39e97ba`. Slice 1 was originally committed
without running rustfmt, which made `cargo xtask ci` fail at its fmt gate; that
was fixed by `cargo fmt --all` in commit `052aa4e`. With those two corrections,
`cargo xtask ci` and `cargo xtask qa` both pass on `main`. End-to-end dialog
behavior still requires a real display session; CI exercises the pure logic,
headless CLI paths, offscreen render smoke test and all release gates.

## S33 — Release hygiene, portability and module split

S33 is post-release hygiene on top of the published v0.1.1 tree. It changes no
user-visible behavior: version and naming are made internally consistent, two
portability hazards (the SIGINT handler and OVMF firmware discovery) are fixed,
and three large source files are split into modules by pure refactor. All work
is local on `main`; the tag `v0.1.1` already exists (tag object `4c6e4a6`,
pointing at commit `f763fdc`) and is published. S33 creates or moves no tags
and pushes nothing without explicit maintainer authorization. There is no new
release artifact from S33 itself.

### S33.1 — Unified version 0.1.1 (`8c1ef69`)

Every place that states the version now agrees on `0.1.1`: the workspace
`Cargo.toml` and `Cargo.lock`, the `version.rs` assertions which read
`env!("CARGO_PKG_VERSION")` rather than a duplicated literal, the Debian
`control`, the RPM spec and the Arch PKGBUILD defaults, `CHANGELOG`, and the
artifact filename examples in `README.md`. An audit of the tree found no stale
literal `0.1.0`. Using `env!("CARGO_PKG_VERSION")` in the assertions keeps the
binary's self-reported version derived from the Cargo manifest, so a future
bump cannot silently desynchronize the checks.

### S33.2 — Naming standardization (`6ce1a51`)

User-facing and packaging names are standardized consistently: `Furus` is the
desktop `Name` and the metainfo application name, while `furus` is the Arch
`pkgname`, the license install destination, the license paths referenced in
`release.yml` and the packaging `README`, and the prefix of README artifact
examples. This was deliberately scoped to names only. Explicit non-goals: no
crate rename (the Rust crates keep their `furus-*` names), no change to the
`org.furuslinux.*` D-Bus or polkit identifiers, and no change to the runtime
paths `/run/furus-linux` or `$XDG_*_HOME/furus-linux`. Changing any of those
would alter IPC or on-disk contracts and was out of scope.

### S33.3 — Portable SIGINT handler (`cf10532`)

The SIGINT handler is now installed through a single `unsafe` block. It builds
a zeroed `libc::sigaction`, sets `sa_sigaction = on_sigint as *const () as
libc::sighandler_t`, sets `SA_RESTART`, initializes the mask with
`sigemptyset(&mut sa.sa_mask)`, and calls `sigaction(SIGINT, &sa, null_mut())`.
Any non-zero return is reported as
`Err(CoreError::invalid("could not install the SIGINT handler"))`. This form is
portable across glibc and musl: libc 0.2.191 exposes `sa_sigaction` on both,
so the previous platform-specific assumption is gone. One test was added
confirming that installing the handler twice is `Ok` and that the flag clears;
the original three tests were left untouched.

### S33.4 — Distro-portable paired OVMF discovery (`191621a`)

Firmware discovery no longer hardcodes Arch-specific paths. It now walks an
ordered list of PAIRED candidates: Arch 4M, Arch legacy, Ubuntu 4M
(`/usr/share/OVMF/OVMF_CODE_4M.fd` + `OVMF_VARS_4M.fd`), Ubuntu legacy, and
Fedora/RHEL. Code and VARS are always taken as a pair — layouts are never
mixed. The `FURUS_OVMF_CODE` and `FURUS_OVMF_VARS` environment overrides must
be given both-or-neither and must both point at existing files; otherwise an
exact no-pair error is reported. A pure `first_existing_pair` helper implements
the selection rule and is used both by the integration test and by the xtask
`ovmf_present()` probe, so QA can never disagree with the test about which
pair is available. The `sudo ln -sf` firmware shims were removed from
`.github/workflows/ci.yml` and `.github/workflows/release.yml`. On this host the
real firmware lives in the Arch layout (`/usr/share/edk2/x64/`); the
Ubuntu-named paths under `/usr/share/OVMF/` are compatibility symlinks into
those same Arch files, not a second firmware installation. The first (Arch 4M)
pair is therefore the one exercised end-to-end here; the pure test covers the
selection rule independently of the host.

### S33.5 — Pure-refactor module splits

All splits in this subsection are behavior-preserving: CLI flags, exit codes,
JSON schemas, error messages and disk bytes are unchanged. `unsafe_code =
"deny"` remains a workspace lint, the four allowed-unsafe files are unchanged,
and no production `.unwrap()` was added.

- **Part A, test extraction (`48aaae5`).** Inline test modules were extracted
  to sibling files through `#[cfg(test)] #[path = "..."] mod tests;`:
  `pipeline/tests.rs`, `dbus_tests.rs` and `main_tests.rs`. Production prefixes
  are byte-identical; rustfmt reflowed five lines and one trailing comma as the
  only textual changes.

- **Part B, `furus-cli` (`53a1a91`).** `furus-cli/src/main.rs` shrank from 2,130
  to 452 lines. New files `cli.rs`, `output.rs`, `commands/mod.rs` and
  per-module `tests.rs` take up the extracted code. Only `pub(crate)` widening
  was needed, plus three doc-link-only retargets. `--help` for the main command
  and all seven subcommands is byte-identical; `version --json` differs only in
  the build-time `git_hash` field.

- **Part B, `exfat/volume` (`8e9ae92`).** `exfat/volume.rs` (4,344 lines) became
  `volume/{mod.rs,format.rs,fat.rs,io.rs,tests.rs}`. Fourteen items were given
  `pub(super)` to allow calls across the new sibling submodules, and a `use
  crate::fs::exfat::format as fmt;` alias was required because the new `mod
  format` collides with the existing `format` name. Public re-exports in
  `exfat/mod.rs` are unchanged and all 39 tests are identical.

- **Part B, `xtask` (`127bbc0`).** `xtask/src/main.rs` went from 3,181 lines
  (2,476 production / 705 test) to a 177-line `main.rs` plus nine submodules —
  `util`, `assets`, `parity`, `size`, `packaging`, `dist`, `contract`, `ci` and
  `qa`. Seven of the nine have a sibling `tests.rs`; `util` keeps its tests
  inline and `ci` has no tests. The S33.4 OVMF logic was preserved exactly, and
  all eight CLI cases are byte-identical to the pre-change HEAD.

### Test counts and cost

The test count moved 1910 before S33 → 1911 after S33.3 (the added SIGINT
test) → 1912 from S33.4 onward (the pure OVMF-pair test). The 1912 tests at
that point (through S33.5) break down as 1883 passed / 0 failed / 29 ignored.
There is no size-baseline drift: `size-baseline.json` still records furus at
1,810,504 bytes, furus-gui
at 12,806,408 bytes and furus-helper at 1,406,392 bytes, so no
`--write-baseline` was needed.

### Verification

The full gate is green: fmt check, clippy with `-D warnings`, the workspace
test suite, the 1912-test listing count, `cargo xtask ci`, `cargo xtask qa` and
`cargo xtask dist`. `dist` emits the deterministic tarball plus `SHA256SUMS`
(verified with `sha256sum -c`); the `.deb` is skipped only because `dpkg-deb` is
not installed in this environment. The `cargo-audit` skip and the duplicate-zbus
(and other duplicate-crate) lock warnings are pre-existing and unrelated to
S33. One known pre-existing rustdoc situation is not an S33 regression:
`cargo doc -p furus-core --no-deps` with `-D warnings` reports 226 pre-existing
errors on both the pre-change and post-change trees (the diagnostics were
relocated by the module split, not introduced); `cargo doc -p xtask --no-deps`
is clean. As with S32, end-to-end device behavior still needs a real display
and loop devices; CI covers the pure logic, headless paths, render smoke and
release gates.

### S33.6–S33.8 — live GUI fixes (final S33 status)

This subsection is the final S33 status and supersedes the intermediate
`Test counts and cost` and `Verification` figures above, which describe the
tree through S33.5. The no-tag/no-push stance is unchanged: `v0.1.1` was
tagged and published earlier, S33 creates or moves no tags, pushes nothing,
and leaves all publication to manual maintainer / Publisher sign-off.

- **S33.6 — portal-first, non-blocking picker (was S32; no new work here).**
  The XDG Desktop Portal `FileChooser.OpenFile` picker and the non-blocking
  worker-thread delivery in `crates/furus-gui/src/picker.rs` landed earlier
  during S32 as commits `fafb7a5`, `9f39890` and `052aa4e`. S33.7 and S33.8
  add no new dependency and do not depend on the picker code; `furus-gui`
  already carried `zbus`, so the closed dependency budget holds.

- **S33.7 — two-phase ISO analysis with background cancellable SHA-256
  (`6f790a9`).** Selecting an ISO no longer blocks on a full-file hash.
  `furus_core::image::inspect_metadata` reads only the file size and a
  magic-only container kind, and `furus_core::report::analyze_file` supplies
  the distro/boot facts; together they are published as
  `AnalysisPhase::MetadataReady` so the form populates in <50 ms while the
  digest is still `BootSelection.sha256 = None`. The worker then streams
  SHA-256 through `furus_core::hash::hash_file_cancellable`, throttling
  `AnalysisPhase::DigestProgress { percent }` and finishing with
  `AnalysisPhase::DigestReady { sha256 }`. A newer `request_id` or worker
  shutdown flips the cancellation flag immediately, so re-selecting an ISO
  abandons the old multi-GB read instead of queuing behind it; stale
  `DigestReady` results for a superseded id are ignored. The invariant is
  that `GuiState::build_plan` refuses any digest that is absent or is not
  exactly 64 lowercase hex characters, so no placeholder hash can ever be
  sealed or confirmed. START pressed while hashing is pending sets
  `start_pending_digest` and the CONFIRM dialog opens automatically when the
  genuine digest arrives. New hermetic tests cover exact `inspect_metadata`
  size/kind, throttled cancellable-hash progress, `MetadataReady` populating
  the form while the plan still returns `Err`, stale `DigestReady` being
  discarded, and a real 64-hex `DigestReady` letting the plan succeed.

- **S33.8 — themed, bounded confirm and checksum modals (`40f4bcc`).** The
  blank-white-dialog regression came from hard-coded white backgrounds and
  dynamic `if` overlays in `ui/main.slint`. Both overlays are now persistent
  scrim `Rectangle`s toggled with `visible:`, carrying an explicit
  `x: 0; y: 0; width: 100%; height: 100%` and a full-size `TouchArea` that
  traps clicks behind the dialog. Each inner card uses `Palette.background`,
  `Palette.border` and `Palette.foreground` (imported from
  `std-widgets.slint`) so it is readable in both dark and light themes, and
  is centered rather than stretched. Because Slint `Rectangle` fills its
  parent by default, the card is bounded by an explicit
  `height: <layout>.preferred-height` binding on both the confirm and
  checksum cards; that binding, not `width` alone, is what produces a
  bounded centered card. `render_smoke.rs` now records real RGB pixels and
  asserts at least three distinct colors inside the 700×640 central dialog
  region (contrast, not just "something was drawn"); because Slint 1.19's
  platform context is thread-local, the test uses a thread-local `Once` to
  install the software adapter per test thread plus a global `Mutex` to
  serialize window rendering. The offscreen all-overlays smoke test is kept.

**Final test counts and size.** The listing count moved 1912 (through S33.5)
→ 1916 after S33.7 (four new analysis tests) → **1917** after S33.8 (the RGB
contrast smoke test). The final `cargo test --workspace` run is 1888 passed /
0 failed / 29 ignored = 1917. Current release binary sizes are furus
1,810,264 B (budget 3,000,000), furus-helper 1,406,296 B (budget 2,500,000)
and furus-gui 12,789,640 B (budget 14,000,000); all are within budget and
within the committed allowance. `size-baseline.json` is **unchanged** (it
still records the S33.5 values 1,810,504 / 1,406,392 / 12,806,408), so no
`--write-baseline` was needed. The final gate — fmt check, clippy with
`-D warnings`, the workspace tests, the 1917-test listing count,
`cargo xtask ci`, `cargo xtask qa`, `cargo xtask dist` (artifact
`furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz`, SHA256
`76e3bc6dd3ab4b79f5f4967e95f5b2d5378603def88cf389929adfe307f6dc4d`,
verified by `sha256sum -c SHA256SUMS`), `cargo xtask size` and
`git diff --check` — is green. End-to-end dialog and write behavior still
needs a real desktop; the manual sign-off checklist is in
`docs/handoffs/HANDOFF-S33.md`.

## S34 — pkexec helper path and themed log drawer

S34 fixes two live-desktop bugs observed after S33. It is a two-commit code
change plus this documentation slice; it changes no version, tag, packaging
contract or release workflow. All work is local on `main`; `v0.1.1` was tagged
and published earlier and S34 creates or moves no tags and pushes nothing.
Publication is left entirely to manual maintainer / Publisher sign-off. The
work was delivered one slice at a time with coder then independent reviewer.

### S34.1 — resolve the installed `furus-helper` path for `pkexec` (`6aaefd4`)

Only `crates/furus-gui/src/ipc/pkexec.rs` changed. `PkexecTransport::start`
used to pass the bare name `"furus-helper"` to `pkexec`. `pkexec` sanitizes
`PATH` and the resulting search path does not include `/usr/libexec`, so on an
installed system the helper could not be found and the spawn failed with exit
127 (`Cannot run program furus-helper: No such file or directory`). Local
`target/release` / `cargo run` builds happened to work because the helper sat
next to the GUI binary on a PATH-like lookup, which is why the bug only showed
up on a real installed desktop.

The fix does not introduce a second copy of the install path. The workspace
already has a single source of truth, `furus_proto::HELPER_BIN_PATH`
(`/usr/libexec/furus-helper`), defined in
`crates/furus-proto/src/service.rs` and re-exported from `furus_proto`; the D-Bus
service file `packaging/dbus/org.furuslinux.Helper1.service` already used the
matching `Exec=/usr/libexec/furus-helper --dbus`. The GUI now imports that
constant and adds a `helper_program: PathBuf` field to `PkexecTransport`.

`new()` calls the pure helper `resolve_helper_program(current_exe,
Path::new(HELPER_BIN_PATH))`, which applies three ordered rules:

1. if the installed path (`HELPER_BIN_PATH`) is a file, use it;
2. otherwise, if a `furus-helper` sibling exists next to
   `std::env::current_exe()`, use that (supports local `target/release` and
   `cargo run` builds);
3. otherwise fall back to the bare `"furus-helper"`.

`start()` now passes `.arg(&self.helper_program)`, so installed systems launch
the absolute `/usr/libexec/furus-helper` that survives `pkexec`'s PATH
sanitization. The pure resolver takes its inputs as arguments rather than
reading the environment itself, so it is trivially unit-testable without root
and without ever touching `/usr/libexec`.

The test-seam constructors (`with_command` and
`with_command_and_authorization_timeout`) deliberately keep setting the bare
`"furus-helper"` as `helper_program`. Those constructors drive the existing
argv/wire protocol tests with a command stub, not a real pkexec; keeping the
bare name there leaves every existing argv assertion and the helper JSONL /
run-state wire test byte-for-byte unchanged, so the fix is isolated to the
production launch path. Three new hermetic unit tests use unique `temp_dir()`
fixtures (installed-file-wins even when a sibling is present, sibling fallback,
and bare fallback both with and without `current_exe`) and never create files
under `/usr/libexec`. No packaging change was needed; the `xtask ci` contract
check still passes.

### S34.2 — theme the log drawer with Palette colors (`d241942`)

Only `crates/furus-gui/ui/main.slint` and
`crates/furus-gui/tests/render_smoke.rs` changed. The `Show log` drawer used a
hard-coded `background: #f6f6f6` while the log text inherited the dark theme's
light foreground, producing light-on-white text that was effectively invisible.
The drawer is now a themed container: an outer `Rectangle` with
`min-height: 120px`, `background: Palette.alternate-background`,
`border-width: 1px`, `border-color: Palette.border`, `border-radius: 4px` and
`clip: true`; an inner `Flickable` with `width/height: 100%` and
`content-height: log-text.preferred-height + 16px` so long logs scroll instead
of overflowing; and a `log-text` `Text` at `x/y: 8px`,
`width: parent.width - 16px`, `color: Palette.foreground`, `wrap: word-wrap`,
with an empty-state fallback of `"No log entries yet."`. `Palette` was already
imported from `std-widgets.slint`. A color audit confirms the only remaining
`#` colors in `main.slint` are `#000000aa` on the two intentional modal scrims
(the confirm and checksum dialogs).

The third render-smoke test, `log_drawer_renders_with_contrast`, renders a
closed-log baseline into an `RgbPixel` buffer, opens the drawer with two log
lines (both modals closed), re-renders into the same `ReusedBuffer`, diffs the
two frames to locate the changed band, and asserts that the frame changed, the
band is at least 100 px tall, and the band contains at least 3 distinct colors.
As with S33.8's modal test, Slint 1.19's platform context is thread-local, so
the test installs the software adapter once per test thread with a thread-local
`Once` and serializes window rendering with a global `Mutex`. A reviewer
mutation test in a throwaway worktree confirmed the assertion catches the
regression: removing the drawer collapses the band to a 12 px button-label
region (fails the ≥100 px height check), and a constant-fill drawer yields only
2 colors (fails the ≥3 colors check).

**Reviewer nit (non-blocking).** The test guards the *outcome* — visible
contrast and not a constant fill — rather than the specific theme choice. Its
≥3 distinct colors are dominated by antialiasing grays, and the same assertion
would also pass against the old `#f6f6f6` drawer because the text still renders
over it. Dark/light theme readability therefore is not proven by this test and
remains a manual desktop check in `docs/handoffs/HANDOFF-S34.md`.

### Test counts, size and gate

The workspace listing count moved 1917 (final S33) → **1921**: +3 resolver
tests from S34.1 and +1 log-drawer test from S34.2. `cargo test --workspace`
reports 1892 passed / 0 failed / 29 ignored = 1921. In `furus-gui`, after S34.1
`cargo test -p furus-gui pkexec` reported 16 passed and `cargo test -p
furus-gui` reported 113 passed; after S34.2 the whole crate reported 114
passed (96 lib + 14 bin + 1 helper_wire + 3 render_smoke) and the
`render_smoke` target alone reported 3 passed.

`size-baseline.json` is **unchanged** — no `--write-baseline` was needed. It
still records furus 1,810,504 B, furus-helper 1,406,392 B and furus-gui
12,806,408 B. Current release binaries are furus 1,810,264 B (budget 3,000,000),
furus-helper 1,406,296 B (budget 2,500,000) and furus-gui 12,790,408 B (budget
14,000,000); all are within budget and within the committed allowance (furus-gui
grew by 768 B from the S34.1 launch-path code). The final gate is green: fmt
check, clippy with `-D warnings`, the 1921-test workspace suite, the 1921-test
listing count, `cargo xtask ci`, `cargo xtask qa`, `cargo xtask dist` and
`cargo xtask size`. `dist` emits
`furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz`, 7,902,790 B, SHA256
`f83cbf60ecf51d1e4227ba9203c01725f7e818d897ff8692a9bea51c3a216dde`, verified
with `sha256sum -c SHA256SUMS`; the `.deb` step is skipped only because
`dpkg-deb` is not installed. The only skips/warnings are pre-existing and
unrelated: `cargo-audit` not installed, the privileged loop-device/throughput
QA tier, and duplicate-`zbus` lock warnings. As with S33, end-to-end desktop
behavior still needs a real display and Polkit session; the manual sign-off
checklist is in `docs/handoffs/HANDOFF-S34.md`.

## S35 — Real helper write pipeline, safe auto-unmount, streamed verification

S35 closes the gap between the GUI/handoff layer and the real write engine.
After S34 the helper still stubbed its write step: it validated the plan and
managed the session, namespace and event stream, but `CurrentExecutor` only
emitted synthetic progress. S35 makes the privileged helper actually execute
the CLI-equivalent `furus_core::pipeline::run`, lets it safely unmount a
removable target in the host namespace first, and verifies the image digest in
a cancellable, progress-reporting stream so the GUI shows activity immediately
instead of going dark for a 10-25 s silent hash. It is a four-commit code
change (`94728b2`, `d7765f`, `8c3038d`, `0fc6f08`) plus this documentation-only
slice. No version, tag, packaging contract or release workflow changes. All
work is local on `main`; `v0.1.1` was tagged and published earlier and S35
creates or moves no tags and pushes nothing. Publication is left entirely to
manual maintainer / Publisher sign-off. The work was delivered one slice at a
time with coder then independent reviewer; this final slice changes only three
documentation files and leaves them uncommitted for the reviewer, touching no
source file, `size-baseline.json` (except the S35.2b helper refresh described
below), Cargo file, or packaging file.

### S35.1 — real helper write pipeline (`94728b2`)

New file `crates/furus-helper/src/pipeline.rs` is where all real-run logic
lives. Previously the helper's "run" step was a stub (`exec::CurrentExecutor`)
that emitted canned events. S35 introduces two seams so production runs real
code while hermetic fixtures still run stubs.

**`HelperReporter` (implements `furus_core::pipeline::Reporter`).** It wraps a
`&mut dyn ProgressSink` plus a borrowed `session` id and a mutable `step`
index. It maps all five `furus_core::pipeline::Event` variants onto the two
proto event kinds, every one tagged with the session id and sanitized through
`furus_core::text::device_text` before it reaches the transport:

- `StepStarted { index, total, step }` records `self.step = index` (so every
  following `Progress` sample belongs to that plan step, including the
  `verify`/`badblocks` pseudo-steps of a write) and emits an `Info` log
  `step {index+1}/{total}: {step}`;
- `StepFinished { index, step, millis }` emits an `Info` log with the elapsed
  milliseconds;
- `Progress { step, done, total, .. }` emits proto `Event::Progress` built with
  `Progress::new(session, self.step, device_text(step), done, total)`;
- `Message { level, text }` emits proto `Event::Log` with the level parsed via
  `LogLevel::parse(&device_text(level))` and a fallback to `Info`;
- `Finished { millis }` emits a final `Info` log `run finished in {millis} ms`.

`device_text` trims then maps every control/non-ASCII byte, so a hostile device
label or step string cannot inject newlines or control codes into the JSONL /
D-Bus stream.

**`outcome_from_core_error`.** A `class_of` helper classifies any
`furus_core::error::CoreError` (recursing through `CoreError::Step` so a step
wrapper never changes the class of what it wraps) into `Cancelled`,
`NotImplemented`, `InvalidInput`, `Io`, `Verify` or `Other`, and the mapping to
the terminal helper `Outcome` mirrors the CLI's exit mapping with the two
user-fault classes softened to refusals:

- `Cancelled` → `Outcome::Cancelled`;
- `NotImplemented` → `Refused { code: "not_implemented", … }`;
- `InvalidInput` → `Refused { code: INVALID_PLAN_CODE, … }`;
- `Io` → `Failed { code: "io", … }`;
- `Verify` → `Failed { code: "verify", … }`;
- every other class → `Failed { code: "other", … }`.

The message is the full `Display` of the *outer* error (after `device_text`),
so a step prefix is never lost.

**`PlanRunner` / `RealRunner`.** `PlanRunner: Send + Sync` is the single seam
both entry points call: `run(&validated, &mut sink, &cancel, &session) ->
Outcome`. `RealRunner` is the production implementation. It reuses the CLI's
geometry derivation verbatim — `opener_table_kind(plan)` plus the private
`table_kind(scheme)` and `layout_kind(layout)` helpers — so the helper and
`furus-cli` cannot disagree about partition table/layout for the same plan; a
disagreement across steps returns `Refused { code: INVALID_PLAN_CODE }` rather
than guessing. It opens the device with `DeviceOpener::new(..., self.sysfs.clone())`
(reusing the sysfs root the validation env already discovered, so there is no
second enumeration), then calls `furus_core::pipeline::run(plan, &opener,
&options, &mut HelperReporter::new(..), &|| cancel.is_set())`. `RunOptions` is
built by `run_options(plan)` to be CLI-equivalent: `verify` and `badblocks`
come from `plan.options.verify` / `plan.options.bad_blocks`, while
`retries: 3`, `retry_delay: Duration::from_secs(5)` and `reset_usb: false` are
the reference policy (the helper exposes no USB-reset flag). Cancellation is a
cooperative probe — the closure returns `cancel.is_set()` — never a forced
thread kill.

**Wiring.** `Registry::with_runner` injects a runner into the D-Bus worker;
production (`main.rs` argv path and the D-Bus `Registry::new`/default path)
uses `RealRunner`. `exec::CurrentExecutor` is now **test-only** (`#[cfg(test)]`):
it is retained solely as the stub executor that hermetic fixtures wrap, so
existing argv/wire assertions stay byte-for-byte valid. D-Bus fixtures inject a
`StubRunner` through `Registry::with_runner`; they never touch a real device.
`RealRunner` is what makes the helper's `Done` outcome reflect an actual wipe /
partition / format / write / bootloader run rather than a simulated one.

### S35.2a — safe auto-unmount policy (`d7765f`)

`crates/furus-core/src/safety.rs` gains two pure, root-free helpers.

**`is_protected_mountpoint(path: &str) -> bool`** is the single shared
definition of "a system path auto-unmount must never touch", used by both the
fast-validation policy and the later host-unmount step (kept in `furus-core`,
not `furus-linux`, so the pure core crate does not depend on the OS crate). The
protected list is boundary-aware: `/`, `/boot`, `/boot/efi`, `/home`, `/usr`,
`/var`, `/etc`, `/opt`, `/srv`, `/root`. Matching uses `strip_prefix` and
accepts only an exact match or a match followed by `/`, so `/boot/efi` and
`/usr/local` are protected while `/bootable` and `/homebrew` are not; `/` is
the exact root only, so it does not protect every path on the machine by
prefix.

**`judge_with_policy(target, allow_auto_unmount)`** is the policy-aware
verdict. Plain `judge(target)` now just delegates to
`judge_with_policy(target, false)` — strict and fail-closed — and that is the
verdict every caller without an unmount step uses, including the post-unmount
re-check. `judge_with_policy` has exactly one relaxation: at rule 6
(`Reason::Mounted`) the refusal is skipped when `allow_auto_unmount` is true
**and** the target is removable, is not a system disk, and its mountpoint is
not a protected system path. Every other refusal — unreadable, zero size,
loopback, read-only, system disk, active swap, and all later rules — stays
unconditional and in the same order; a system disk is still refused before
mount state is even considered. The helper's fast validation calls the policy
with `true` (it owns the unmount step), and the GUI appends the display-only
annotation `" (will be unmounted automatically)"` to the mounted-device reason
text so the user knows what will happen. The annotation changes no verdict and
does not weaken any other refusal; the caller must re-check with plain `judge`
after the unmount, which S35.2b does.

### S35.2b — host-namespace unmount and strict re-check (`8c3038d`)

New file `crates/furus-helper/src/unmount.rs` implements the host-namespace
unmount that makes S35.2a's relaxation safe.

**`Unmounter` / `LiveUnmounter`.** `Unmounter: Send + Sync` is the seam;
`LiveUnmounter` is production. Given the validated device and the validation
env, it derives the device number via `furus_linux::mounts::dev_number` for the
disk **and every partition**, scans all mount entries whose device matches any
of those numbers, deduplicates them by path, and sorts **deepest-first**
(deterministically: depth descending, then path length descending) so a mount
nested under another is released before its parent. Before unmounting anything
it checks every candidate path with `is_protected_mountpoint` and fails closed
with code `protected_mount` and an ASCII guided message
("refusing to unmount … it is a protected system path - unmount it manually
and rebuild the plan") — this guard runs BEFORE any unmount call, so a single
protected path in the set aborts the whole step with nothing unmounted. Each
unmount goes through `MountOps::unmount(path, false)` — `detach = false`
_always_, never `MNT_DETACH`, so the kernel does not leave a process holding a
vanished mount. An `EBUSY` result is turned into an ASCII guided message
(name the busy mount, ask the user to close apps holding it and rebuild the
plan) rather than a raw errno, and every successful unmount emits an `Info`
log tagged with the run's session id. D-Bus fixtures stay hermetic through
`NoopUnmounter` (does nothing) and `FailingUnmounter` (can be told to fail a
target with `EBUSY` by kind or raw errno or to succeed), injected via
`Registry::with_unmounter`.

**Strict re-check.** After the unmount, `validate::recheck_strict(validated,
env)` re-reads `mountinfo` from scratch and applies plain `judge` (i.e.
`judge_with_policy(..., false)`), so any mount that survived — including a
protected path that was skipped or a fresh mount that appeared — is refused
before the run proceeds. S35.2a's relaxation is therefore temporary and scoped
to fast validation only.

**Ordering in both entry points** (argv `run` in `main.rs` and the D-Bus
`WorkerRun::run` in `dbus.rs`) is now pinned and tested:

1. fast `validate::validate` (policy `true`, metadata-only image checks),
2. the streamed digest slot added in S35.3 (see below),
3. host-namespace unmount via the `Unmounter`,
4. strict `recheck_strict`,
5. `namespace::enter_mount_namespace`,
6. `runner.run` (real pipeline in production).

`size-baseline.json` was refreshed in this slice **for the helper only**:
`furus-helper` 2,126,752 → 2,140,384 B (the `unmount.rs` addition), with no
change to `furus` or `furus-gui`. This was the **last** baseline write in S35;
S35.1 had already refreshed the helper baseline earlier in the slice
(1,406,392 → 2,126,752 B).

### S35.3 — streamed image verification with immediate feedback (`0fc6f08`)

`validate::check_image` is now only the four fast metadata checks: read
`fs::metadata` (image exists / readable), regular file, world-writable bit not
set, and recorded size matches. It never reads image bytes, so fast validation
stays off the multi-gigabyte path.

New `validate::verify_image_digest(plan, sink, session, cancel)` is rule 6's
digest half, split out of fast validation. It reuses
`furus_core::hash::hash_file_cancellable`, which streams in 1 MiB chunks and
probes cancellation between reads. Its event behaviour is deliberately tuned
for a pkexec/D-Bus transport:

- the **first** event is an `Info` log `Verifying image SHA-256...` emitted
  before the first read, so the GUI sees activity immediately rather than
  timing out over a silent hash;
- progress is throttled to percent changes (at most one `Progress` per 1%) via
  a `last_percent` guard, with `op` fixed to `"verify_image"` and `step` 0
  because this phase precedes the plan's step loop; a terminal 100% sample is
  emitted explicitly if the last chunk did not already reach it;
- outcomes: cancellation → reject with `exec::CANCELLED_CODE`, SHA mismatch →
  `image_changed`, I/O error → `image_unreadable`. The caller (both entry
  points) maps `CANCELLED_CODE` to `Outcome::Cancelled` and any other reject to
  `Failed`, and runs this phase **before** the host unmount or any device byte
  is touched. A rejection still leaves the caller to emit the run's single
  terminal `Done`.

`exec::Cancel::flag()` now exposes the shared `&AtomicBool` inside the
`Arc<AtomicBool>` so the hash helper can be cancelled by the same cancellation
object the runner probes via `cancel.is_set()`. On the GUI side,
`ui.on_confirm_clicked` calls `render(...)` first (to hide the dialog and lock
the form) and then sets both `step_text` and `status_text` to
`"Authenticating and starting helper…"` before spawning the worker thread —
`render` rewrites those fields from run state on every pass, so the message is
set after it, giving the user feedback while pkexec authenticates and the
digest streams.

### Known residual and reviewer nit

**TOCTOU window (unchanged).** Both the image and the device node are reopened
by path when S17 streams the write, so bytes can change between digest
verification and the write; PLAN §6's "image passed as an open fd" is not
implemented. The four fast checks plus the streamed digest narrow the window
but do not close it. Closing it is an S17 obligation (open with `O_NOFOLLOW`,
re-verify size/digest after open, or take the image fd from the front end) and
is explicitly out of scope here.

**Reviewer nit (non-blocking).** The `dbus.rs` module header and
`WorkerRun` field comments carried over from S35.2b still describe only the
unmount + strict re-check before the namespace, without naming the inserted
digest phase. The implementation-site comments in `main.rs` / `dbus.rs` and
the ordering tests do pin the digest-before-unmount sequence, so the behaviour
is correct and the mismatch is comment-only; it did not block review.

### Test counts, size and gate

The workspace listing count progressed 1921 (final S34) → 1935 (S35.1) →
1941 (S35.2a) → 1952 (S35.2b) → **1957** (S35.3). Final
`cargo test --workspace` is **1928 passed / 0 failed / 29 ignored = 1957**;
`cargo test --workspace -- --list | grep -cE ': test$'` is **1957**.
`cargo test -p furus-helper` is **142 passed / 3 ignored** in the unit target
plus **11 passed** in the integration target.

Final release binary sizes: furus **1,810,488 B** (budget 3,000,000),
furus-helper **2,143,520 B** (budget 2,500,000), furus-gui **12,790,920 B**
(budget 14,000,000), total 16,744,928 B. `size-baseline.json` was last updated
in S35.2b for the helper only (2,126,752 → 2,140,384 B); the current helper
size (2,143,520 B) and the unchanged furus/gui sizes drift within the committed
allowance, so no further baseline write was made.

The final gate is green except for the one user-deferred advisory. `cargo fmt
--all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, the
workspace suite, the listing count, `cargo test -p furus-helper`, `cargo xtask
qa`, `cargo xtask dist`, `cargo xtask size` and `git diff --check` all pass.
`cargo xtask ci` passes fmt, clippy, test, assets `--check`, parity `--check`,
contract `--check` and size, then fails **only** at `cargo deny check` on
`RUSTSEC-2026-0592` (`url` 2.5.8 via pinned Slint 1.19); bans, licenses and
sources are ok. Per the user's explicit decision this advisory is deferred and
no dependency, `Cargo.lock` or `Cargo.toml` change was made. `dist` emits
`furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz`, 8,238,850 B, SHA256
`03fe9a6907d8beb08ad99e62b279939677a2d88d26c89941c2fc27c565dad00a`, verified
with `sha256sum -c SHA256SUMS` (OK); the `.deb` step is skipped only because
`dpkg-deb` is not installed. `qa` reports one pre-existing privileged skip
(`tier1/pipeline-loop`) and one caller-supplied-`grldr` QEMU ignore
(`grub4dos_boots_to_its_prompt_in_qemu`). End-to-end live-hardware behavior
still needs a real display and Polkit session; the unchecked manual sign-off
checklist is in `docs/handoffs/HANDOFF-S35.md`. No push, no tag.

**Post-S35 resolution of `RUSTSEC-2026-0592` (lockfile-only).** After S35 the
user asked for `cargo update -p url` to pick up the patched `url` release and
clear the advisory that had been deferred at S35. This bumped `url`
**2.5.8 → 2.5.9** in `Cargo.lock` plus the transitive `form_urlencoded`
**1.2.2 → 1.2.3**; no new crates, no `Cargo.toml` or source change. (A real
`cargo update` also tried to re-point one unrelated `bindgen → syn` edge from
`syn 3.0.9` to `2.0.119`; that drift was reverted so the lockfile diff contains
only the two intended version/checksum bumps — the minimal lock is accepted by
`cargo metadata --locked`.) `cargo deny check advisories` now passes, `cargo xtask
ci` is fully green including the cargo-deny gate, and `cargo-audit` remains
skipped only because it is not installed (pre-existing). The historical S35
deferral record above is kept for provenance.

## S36 — volume-label safety and log UX

S36 closes a destructive-failure hole and three desktop usability gaps. Before
this slice an unstorable volume label (for example the 18-byte ISO volume ID
`Fedora-KDE-Live-45` on FAT32, whose field holds 11 bytes) survived planning
and helper validation, so `wipe` and `mkpart` erased the USB stick before
`mkfs` refused the label; the GUI copied that raw ISO label into the form
without clamping it to the selected filesystem; the log drawer offered no way
to copy its text out; and the window could be closed mid-write before the
helper cancelled or finished. S36 is four reviewed code commits plus this
documentation-only slice:

| Commit | Slice | Subject |
|---|---|---|
| `b1316ea` | S36.1 | `fix(core,helper): validate volume labels before destructive steps` |
| `b09b3d7` | S36.2 | `fix(gui): sanitize volume labels for each filesystem` |
| `cadf9bf` | S36.3 | `feat(gui): add Copy log to clipboard` |
| `78b8f07` | S36.4 | `fix(gui): guard window close during active writes` |

All four carry `Reviewed-by: reviewer`. The final documentation commit is
**pending reviewer** and deliberately left uncommitted. No source file, Cargo
file, packaging file or `size-baseline.json` was touched in this final slice.
All work is local on `main`; no tag was created or moved and nothing was
pushed. Publication is left entirely to manual maintainer / `Publisher`
sign-off. The untracked, user-owned `./build/` directory was never staged,
read into these docs, or touched; `dist` used only its default
`target/dist/<triple>` out-dir.

### S36.1 — one shared label rule in `furus-core`, enforced before destructive steps (`b1316ea`)

New module `crates/furus-core/src/fs/label.rs`, re-exported from
`furus_core::fs::label`, is the single source of truth. Both `planner::build`
and `furus-helper::validate` call it; `furus-cli` and `furus-gui` inherit the
same rule through the planner. The rules are taken from the repository's
actual on-disk encoders rather than the rough sketch in the PLAN:

- **FAT32** — at most 11 ASCII bytes; controls (`< 0x20` and DEL `0x7F`),
  non-ASCII bytes and the Windows-forbidden bytes `" * / : < > ? \ |` are
  refused, matching `fs/fat32/bpb.rs` / `volume.rs`.
- **exFAT** — at most 11 UTF-16 code units, counted with `encode_utf16()`;
  controls, DEL and the same forbidden characters are refused. The exFAT
  encoder itself tolerates DEL, but the shared rule rejects it so one
  printable-ASCII rule applies wherever it is meaningful.
- **ext2/ext3/ext4** — at most 16 **ASCII** bytes, no NUL. The PLAN said "16
  UTF-8 bytes", but `fs::ext::Options::with_label` checks `is_ascii()` and the
  on-disk `s_volume_name` is 16 bytes, so the shared rule is the stricter
  on-disk-grounded one: multibyte UTF-8 is refused, not silently mangled by
  `mke2fs`.
- **NTFS** — at most 32 UTF-16 units and no NUL, matching `mkntfs -L` and the
  format's 32-unit ceiling.
- **UDF** — at most 126 UTF-8 bytes and no NUL. The PLAN's "30 bytes" is
  stale; `fs::udf::Options::with_label` measures `mkudffs` at 126 bytes.

An empty label means "no label" for every filesystem and is always accepted
(UDF stores the empty string verbatim, which is still valid). Every refusal is
a `CoreError::InvalidInput` naming the ceiling or the offending character, so
callers never lose the reason.

`sanitize_label(raw, fs)` is the matching best-effort cleanup: drop characters
the target cannot store, trim leading/trailing whitespace, uppercase ASCII for
FAT32, then truncate on the correct boundary — a UTF-8 character boundary for
FAT32/ext/UDF, a whole UTF-16 unit boundary for exFAT/NTFS so a surrogate pair
is never split. Its pinned invariant is
`validate_label(&sanitize_label(raw, fs), fs).is_ok()` for **any** input,
including a string made entirely of rejected characters (the result is then
empty = no label). `Fedora-KDE-Live-45` sanitizes to `FEDORA-KDE-` on FAT32.

**Data flow and pre-flight enforcement.** `planner::build` validates every
`Step::Mkfs { filesystem, label: Some(..) }` in the *built* step list before
returning a `Plan`, mapping a refusal to `PlanError::Usage`. Iterating built
steps rather than raw options is deliberate: a Windows To Go plan overrides
the requested filesystem to NTFS, and the override's 32-unit ceiling must be
the one enforced (a 40-byte label legal on UDF is refused there). Because the
plan is sealed only after this check, no plan can authorise wipe/mkpart and
leave mkfs as the first failure. Independently, `furus-helper::validate` now
calls the same validator in `check_steps` and rejects with the distinct code
`invalid_label` **before** touching or unmounting the device; the old private
`label_ok` (32 printable ASCII characters) was deleted, removing a second,
divergent rule. The validator's error text is carried through verbatim, so the
helper message names the real ceiling (e.g. 11 vs 18 bytes).

### S36.2 — auto-sanitized GUI labels (`b09b3d7`)

`GuiState` gains `label_is_auto: bool` and `raw_image_label: Option<String>`.
`begin_image_analysis` clears both; `apply_image_analysis` keeps the raw ISO
volume ID from `report.labels.best()` in `raw_image_label` and sets
`volume_label` through `furus_core::fs::label::sanitize_label` against the
filesystem that analysis just selected (NTFS for Windows payloads, FAT32
otherwise) — not against whatever was on screen beforehand. The raw 18-byte
ID is kept so an auto-filled label can be re-derived later.

`set_volume_label` maps empty input to "no label" and clears `label_is_auto`.
`select_filesystem` always re-derives an auto label from the raw ISO ID for
the new filesystem; a manual label is left alone while it remains valid and
is re-sanitized in place only when the new filesystem cannot store it, without
handing ownership back to the analyzer. Because `GuiState::plan()` calls
`planner::build`, a manually typed overlong label is refused as
`PlanError::Usage` before any confirmation dialog or destructive action, the
error is reflected in `status_text()`, and START stays disabled. Tests pin
`Fedora-KDE-Live-45` → `FEDORA-KDE-` on FAT32, the NTFS→FAT32 clamp, manual
label clamping, and refusal of a 20-byte manual label on FAT32.

### S36.3 — Copy log to clipboard (`cadf9bf`)

New Slint-free, display-server-free module `crates/furus-gui/src/clipboard.rs`
(exported from `lib.rs`, zero new crates) defines
`ClipboardOutcome { Copied, Unavailable, Failed(String) }` and a private
`ClipboardBackend` trait so the fallback chain is unit-testable without a
display server. `WAYLAND_DISPLAY` selects the order: Wayland →
`wl-copy`, `xclip -selection clipboard`, `xsel --clipboard --input`;
otherwise → `xclip`, `xsel`, `wl-copy`. `NotFound` maps to `Unavailable` and
tries the next backend, `Copied` short-circuits, a real `Failed` stops the
chain and is returned, and an exhausted chain is `Unavailable`. Empty text
returns `Failed("no text to copy")` without launching anything. Failure
strings are sanitized to short ASCII (≤120 chars) before reaching a status
line.

Pipe hygiene is the reason for a dedicated module instead of
`Command::output()`: `wl-copy` / `xclip` daemonize and their clipboard-owner
process inherits the spawned descriptors, so draining stdout or stderr to EOF
can block forever. Each helper is spawned with stdin piped, **stdout
`Stdio::null()`**, and stderr piped but **never read/drained**; the text is
written to stdin, stdin is dropped so the helper sees EOF, and only the
spawned process's exit status is awaited on a short-lived background thread
which the caller joins. The UI thread therefore never blocks on a clipboard
owner.

`ui/main.slint` puts **Copy log** beside **Show log / Hide log** in a
`HorizontalLayout` with `spacing: 8px;` — the existing toggle keeps
`horizontal-stretch: 1`, and Copy log is `enabled: root.log-text != ""` and
fires `copy-log-clicked()`. `on_copy_log_clicked` in `main.rs` reads the same
formatted `log_lines(...)` text the drawer renders, returns early if empty,
and runs `copy_text` on a short-lived `"furus-clipboard"` thread. The result
is posted back with `slint::invoke_from_event_loop` and sets `session.note` to
exactly `Copied log to clipboard.`, `Could not copy log: install wl-copy,
xclip, or xsel.` (unavailable), or `Could not copy log: {err}` (failure), then
re-renders. A thread-spawn failure sets `Could not copy log: clipboard thread
unavailable`. If the event loop is already gone, the publish is dropped.
`render_smoke.rs` covers the new button rendering cleanly.

### S36.4 — close guard during active writes (`78b8f07`)

`ui/main.slint` declares `in property <bool> close-enabled: true;` and binds
it to the footer `CLOSE` button's `enabled`. `RunView` gains
`close_enabled`, defaulting to `false` conservatively: it is `true` only in
`RunState::Idle` and `RunState::Finished(_)` (every outcome — Ok, Cancelled,
Failed, Refused) and stays `false` for `Confirming` and `Running`, i.e. from
CONFIRM AND WRITE until the helper reaches a terminal state. `render` pushes
it with `ui.set_close_enabled(...)`; `on_close_clicked` re-reads it under a
short borrow and ignores the click when false (releasing the borrow before
any quit path).

The window manager's `X` button bypasses that callback, so
`ui.window().on_close_requested(...)` is registered too: when closing is
disabled it sets `session.note` to exactly **"Write in progress — click CANCEL
first or wait for it to finish before closing."**, re-renders, and returns
`slint::CloseRequestResponse::KeepWindowShown`; otherwise it returns
`HideWindow`. Tests cover `run_view` in Idle, Confirming, Running, and every
Finished outcome, and `render_smoke` toggles `set_close_enabled(false/true)`.
The checksum modal's own CLOSE (`on_checksum_close_clicked` →
`close_checksum()`) is intentionally a separate control and is not gated by
this write-in-progress flag.

### Test counts, sizes, baseline and final gate

Workspace listing count / total: **1957** (final S35) → **1970** (S36.1, +13)
→ **1976** (S36.2, +6) → **1988** (S36.3, +12) → **1990** (S36.4, +2). Final
`cargo test --workspace` is **1961 passed / 0 failed / 29 ignored = 1990**
over 30 result lines, and `cargo test --workspace -- --list | grep -cE ':
test$'` is **1990**. `cargo test -p furus-helper` is **142 passed / 3 ignored**
plus **11 passed** in the integration target; `cargo test -p furus-gui` is
**112 lib + 17 bin + 1 helper_wire + 5 render_smoke = 135**.

Final release binary sizes: furus **1,813,160 B** / 3,000,000, furus-helper
**2,145,712 B** / 2,500,000, furus-gui **12,808,072 B** / 14,000,000, total
**16,766,944 B**; `cargo xtask size` reports within committed baseline
allowance and all budgets OK. `size-baseline.json` was written **only** in
S36.1 (furus-helper 2,140,384 → 2,145,712 B for the shared label code); no
later S36 slice wrote it. The furus and furus-gui sizes drift within the
committed allowance, so no further baseline write was made — do **not** run
`--write-baseline`.

The final gate is fully green (logs in `/tmp/opencode/s36/`): `cargo fmt
--all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
both per-crate test runs, the workspace suite and listing count, `cargo xtask
qa`, `cargo xtask dist`, `cargo xtask size`, `cargo xtask ci` ("ci: all gates
passed") and `git diff --check` all exit 0. `qa` reports only the pre-existing
privileged `tier1/pipeline-loop` skip and one caller-supplied-`grldr` QEMU
ignore (`grub4dos_boots_to_its_prompt_in_qemu`); `ci` skips only `cargo-audit`
because it is not installed (pre-existing). `dist` emits
`target/dist/x86_64-unknown-linux-gnu/furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz`
(8,247,623 B), SHA256
`4522d3d13431a3fa000348df6d6aeef84f1a0556cfc3ba72bf49dc30617d551c`, verified
with `sha256sum -c SHA256SUMS` (OK); `.deb` is skipped only because
`dpkg-deb` is absent. End-to-end desktop behavior still needs a real display
and removable device; the unchecked manual sign-off checklist is in
`docs/handoffs/HANDOFF-S36.md`. No push, no tag.

## S37 — Windows User Experience (slice 1/6: plan schema and validators)

S37 carries the Windows User Experience (WUE) choices from the front end to
the helper. Slice 1 owns the **plan schema** and the **fail-closed
validators**; it deliberately does not touch the pipeline, the CLI, or the
GUI. Slices 2..6 (unattend XML generation, wiring, UI) build on this shape.

### Schema placement and the no-version-bump rule

`furus-proto/src/lib.rs` gains `pub struct WindowsCustomization` immediately
before `Options`, with seven safe-default fields: the five booleans
`bypass_tpm_secure_boot_ram`, `bypass_microsoft_account`,
`disable_data_collection`, `disable_bitlocker`, `use_ca_2023_bootloaders`,
plus `Option<String>` fields `local_account_username` and `regional_locale`.
`Default` is therefore a stock Windows installer (no bypass, telemetry and
BitLocker untouched), and `is_empty()` returns true only when all five
bools are false and both `Option`s are `None`.

`Options.windows_customization` is the **last** field and carries
`#[serde(default, skip_serializing_if = "Option::is_none")]`. (One-line
historical note: as of S37 this was literally the final field of
`Options`; slice S40 later appends `wim_image_index` after it.) This is the
one documented exception to the usual "any field change bumps
`PLAN_VERSION`" rule. The confirm hash is SHA-256 over the canonical JSON
bytes of the plan, and serde_json writes struct fields in declaration
order: appending a final field that is *absent* on old plans means an old
plan deserializes it as `None` and re-serializes to **exactly the same
bytes**. Its hash is unchanged, so `PLAN_VERSION` stays **6** and no golden
file needs regeneration. Adding a field *without* `skip_serializing_if`
would write `"windows_customization":null` into every old plan and break
every confirm hash — that would require a bump. The crate-level versioning
contract now states this exception explicitly, and unit tests pin both
sides: a `None` plan emits no key and round-trips to `None`, while a
fully-populated struct round-trips all seven fields. A further test feeds
a literal pre-S37 plan (no key) through parse/re-serialize and asserts the
JSON value is identical. A new field with `Some(...)` *does* change the
hash, which is the intended tamper-evidence for a plan that asks for WUE
tweaks.

Every `furus_proto::Options` struct literal in the workspace was given
`windows_customization: None` (compiler-authoritative list, including
tests in proto/core/helper/CLI/GUI). The similarly named
`furus_core::planner::Options` and the Linux inspect options are different
types and were deliberately left alone. No behavior or logic in those
sites changed.

### Validator choices in `crates/furus-core/src/windows/wue.rs`

The module is registered as `pub mod wue;` in
`crates/furus-core/src/windows/mod.rs`. All failures use
`CoreError::InvalidInput` (via the existing `CoreError::invalid` helper),
so the helper can turn them into stable refusals without losing the human
explanation.

* `validate_username` works on the trimmed value and enforces the Windows
  SAM 20-character limit, rejects control characters, rejects the 15
  forbidden characters `\ / " [ ] : | < > + = ; , ? * @`, refuses
  leading/trailing dots **or spaces** (checking the raw input so padding is
  refused instead of silently rewritten), and refuses the eight built-in
  names `administrator`, `guest`, `defaultaccount`,
  `wdagutilityaccount`, `con`, `prn`, `aux`, `nul` case-insensitively.
  The 20-character and reserved-name checks stop setup failures as well as
  XML injection through a hand-built plan.
* `validate_locale_tag` is a deliberately shallow BCP-47-like shape check:
  2..=35 characters, ASCII letters/digits/hyphens only, no leading or
  trailing hyphen. A registry lookup would need a new dependency and
  would still not match every Windows locale; the shape check is enough to
  keep the value safe to interpolate and to reject a path or shell
  fragment.
* `host_locale_to_windows_tag` reads `LC_ALL`, then `LC_MESSAGES`, then
  `LANG`, takes the first set, non-empty value, and maps `en_US.UTF-8` →
  `en-US`, `fa_IR.UTF-8` → `fa-IR`, `de_DE` → `de-DE`. `C`, `POSIX` (also
  with an encoding suffix) and anything unparseable return `None`, so the
  GUI can leave the tag unset rather than guessing. The parsing itself is
  in a private `parse_host_locale(&str)` helper so tests exercise it
  without mutating process environment variables, which would race in
  parallel test runs.

### Helper pre-flight

`check_steps` in `crates/furus-helper/src/validate.rs` inspects
`plan.options.windows_customization` only when the struct is non-empty. A
bad `local_account_username` refuses with code `invalid_username`; a bad
`regional_locale` refuses with `invalid_locale`; both messages include the
validator's reason and "rebuild the plan". The check is part of the
read-only pre-flight gate, before step interpretation and long before the
executor touches the device. `None` and an all-default struct pass, and a
non-empty struct whose only tweak is `use_ca_2023_bootloaders: true` also
passes because it carries no text to validate.

### Release size baseline

This slice rewrites `size-baseline.json` with the measured release sizes
(furus **1,817,976 B**, furus-helper **2,157,840 B**, furus-gui
**12,809,608 B**) because the added schema code and validators push furus
and furus-helper past S36's committed baseline allowance. All three stay
within their absolute budgets. This supersedes the S36 note "do not run
`--write-baseline`"; S37 explicitly requires it.

## S37 — Windows User Experience (slice 2/6: unattend.xml generation)

Slice 2 extends `crates/furus-core/src/windows/wue.rs` with the answer-file
generator. It is a pure function of `(&WindowsCustomization, TargetMode,
&str)`: no filesystem access, no global state, and no pipeline/CLI/GUI
wiring (that is slice 3+). The return type is the crate's `crate::Result`
alias, so validation failures keep the same `CoreError::InvalidInput`
shape the helper already maps to `invalid_username` / `invalid_locale`.

### When no file is emitted

`render_unattend_xml` returns `Ok(None)` if none of the three passes has
anything to say. In `TargetMode::StandardInstall` the triggers are
`bypass_tpm_secure_boot_ram`, `bypass_microsoft_account`,
`local_account_username`, `regional_locale`, `disable_data_collection` and
`disable_bitlocker`; in `TargetMode::WindowsToGo` the LabConfig trigger is
not applicable, so only the other five count. `use_ca_2023_bootloaders`
alone is deliberately **not** a trigger: it selects the 2023-signed `_EX`
boot files, which is a boot-file placement decision with no answer-file
setting. Emitting an `<unattend>` with no `<settings>` children for that
case would be noise (and could mask a wiring bug), so it yields `Ok(None)`.

### Root element and the `wcm` namespace

The output starts with `<?xml version="1.0" encoding="utf-8"?>` followed by
`<unattend xmlns="urn:schemas-microsoft-com:unattend"
xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">`. The `wcm`
prefix is required even when the root itself uses the default namespace:
`<LocalAccount wcm:action="add">` and `<RunSynchronousCommand
wcm:action="add">` are WMIConfig attributes, and an undeclared prefix would
make the answer file not well-formed. Output is indented with two spaces
per level for reviewability; whitespace is insignificant to Setup.

### Pass-by-pass structure

Passes are real `<settings pass="...">` elements, emitted only when needed:

1. **`windowsPE`** — standard install only, and only for
   `bypass_tpm_secure_boot_ram`. Component `Microsoft-Windows-Setup` emits
   one `RunSynchronous` block with exactly three `wcm:action="add"`
   commands, orders 1..3: the `BypassTPMCheck`, `BypassSecureBootCheck`
   and `BypassRAMCheck` `reg add` writes under
   `HKLM\SYSTEM\Setup\LabConfig`.
2. **`specialize`** — both modes, when `bypass_microsoft_account` or
   `disable_bitlocker`. Component `Microsoft-Windows-Deployment` emits
   `BypassNRO` (when Microsoft-account sign-in is skipped) and
   `PreventDeviceEncryption` (when BitLocker is disabled) as sequential
   `RunSynchronousCommand`s starting at order 1.
3. **`oobeSystem`** — both modes, when a local username, a locale tag,
   data-collection opt-out or Microsoft-account bypass is set. Component
   `Microsoft-Windows-International-Core` carries `InputLocale`,
   `SystemLocale`, `UILanguage` and `UserLocale` (all the same validated
   tag) when one was supplied. Component `Microsoft-Windows-Shell-Setup`
   is emitted only when it has content: an `<OOBE>` block when data
   collection is disabled or the account screen is bypassed, and a
   passwordless `<LocalAccount wcm:action="add">` with
   `<Group>Administrators</Group>` and an empty `<Value>` +
   `<PlainText>true</PlainText>` when a username was supplied. The
   `HideOnlineAccountScreens` element is tied to the account bypass and
   `ProtectYourPC=3` to the telemetry opt-out, so each flag controls only
   its own elements.

### Escaping and defence in depth

`xml_escape` replaces `&` first, then `<`, `>`, `"` and `'`, so the `&`
of an inserted entity is never escaped twice. Every interpolated plan
value (username, locale tag) goes through it, as do the fixed component
names and architecture string for uniformity. Independently, the
generator re-runs `validate_username` and `validate_locale_tag` on the
cfg's `Option` fields *before* escaping, propagating errors with `?`.
This means a hand-built plan that bypasses the helper's pre-flight gate
still cannot inject markup or create a reserved account: escaping keeps
the XML well-formed, while validation keeps the value semantically safe.
The registry command lines are fixed constants; only their numeric
`<Order>` is computed.

### Architecture mapping

`arch` is normalised before use: only `"arm64"` stays `arm64`; `"amd64"`
and anything else (including an x86_64 Windows image described as "x86")
map to `amd64`. The result is emitted as the `processorArchitecture`
attribute of every `<component>` element — Setup, Deployment,
International-Core and Shell-Setup — matching real unattend.xml, where
the attribute belongs on the component rather than on the individual
`wcm:action` child. Tests pin the count of such attributes (four for a
fully populated cfg) and assert the unwanted architecture never appears.

## S37 — Windows User Experience (slice 3/6: pipeline wiring)

Slice 3 connects the slice-2 generator to the two Windows write paths.
It stays inside `furus-core`: no CLI flag, no GUI control and no schema
change. When `Plan.options.windows_customization` is `None`, every code
path behaves exactly as before this slice — no file, no log line, no
different boot files.

### Data flow: Plan → run_step → write/bootloader → render_unattend_xml

`pipeline::run_step` passes `plan.options.windows_customization.as_ref()`
as the extra last argument to **both** `write::run` and
`bootloader::run`, exactly the way `msdos_dir` already rides along:

* **Standard install (`WriteMode::Copy`)** — `write::run` threads the
  borrow through `run_copy` to `run_copy_mounted`. After a successful
  tree walk and *before* `mounted.release()`, `apply_windows_customization`
  calls `crate::windows::wue::render_unattend_xml` with
  `TargetMode::StandardInstall`. `Some(xml)` is written to
  `<mount root>/autounattend.xml` and reported with one info line
  (`windows: wrote /autounattend.xml`); `None` writes nothing.
* **Windows To Go (`BootloaderMode::Windows`)** — `bootloader::run`
  passes the borrow to `run_windows`, which puts it on
  `crate::windows::to_go::Request` beside the existing description
  borrow. `to_go::install` renders with `TargetMode::WindowsToGo`,
  creates `<data>/Windows/Panther`, and writes `unattend.xml` there.
  That module deliberately has no `Reporter`, so the new
  `Installed.unattend_written: bool` carries the result back to
  `run_windows`, which emits `windows: wrote Windows/Panther/unattend.xml`
  after both mount releases succeed. The same field also replaces the
  previously hardcoded `use_2023_bootloaders: false`, so the `_EX`
  selection in `boot_files` now follows the plan.

The generator is the single source of XML in both modes: the pipeline
never builds answer-file text itself, and its validation errors
(`CoreError::InvalidInput`) propagate as step failures via `?`.

### Why the architecture argument is `"amd64"`

Neither `Plan` nor the copy/bootloader execution context carries an
image architecture. The generator itself normalises anything other
than `"arm64"` to `"amd64"`, so passing the literal `"amd64"` is the
same fallback it would apply on its own and keeps both paths
deterministic. If a future slice discovers the architecture from the
inspected WIM/ISO, it can pass `"arm64"` here without touching the
generator. The unit tests of the generator itself pin the attribute
(count and value) for every component; of the two pipeline tests, only
the `to_go` test asserts that the written answer file carries
`processorArchitecture="amd64"` (the Standard Copy test checks the
answer file's presence and contents without pinning that attribute).

### Symlink safety

Every new write happens on a mounted, attacker-influenced tree, so a
crafted image cannot be allowed to redirect it outside the mount:

* `to_go::write_unattend_xml` refuses a symlink at both the
  `Windows/Panther` directory and `Windows/Panther/unattend.xml`
  before `create_dir_all`/`write`, using the module's existing
  `symlink_metadata`-based `refuse_symlink` helper.
* `write::refuse_wue_symlink` does the same for `autounattend.xml` and
  for the `efi`, `efi/boot` and `efi/boot/bootx64.efi` destination
  paths. Candidate `_EX` loaders are checked with `symlink_metadata`
  too; a symlinked candidate is **skipped**, never followed.
* I/O failures become `CoreError::io` naming the path; a symlink
  refusal is `CoreError::InvalidInput`.

### Release order and the CA-2023 loader swap

The copy arm's release rule is unchanged: after a good walk the mount
is released only once the WUE work succeeded, so writing to a real
mount cannot race its unmount. A WUE failure releases through the same
`release_after_failure` helper as a failed walk (the WUE error wins,
a release failure only warns); a walk error still takes the old path.
`bootloader::run_windows` releases both mounts inside its closure and
logs the To Go answer file only after the release succeeded.

When `use_ca_2023_bootloaders` is set on a Standard Copy plan, three
relative paths are tried in a fixed order —
`efi/microsoft/boot/bootmgfw_ex.efi`,
`EFI/MICROSOFT/BOOT/BOOTMGFW_EX.EFI`, then
`Windows/Boot/EFI_EX/bootmgfw_EX.efi`. The first regular file wins and
is copied over `efi/boot/bootx64.efi` with an info line naming the
candidate; if none exists, exactly one warn line says the ISO has no
CA 2023 `_EX` loader and the standard loader is kept. This is a
boot-file decision only: it never triggers XML by itself and never
deletes the original file.

### Tests and call sites

All compiler-flagged call sites were updated with `None` (or the
equivalent default): direct `write::run` and `run_copy_mounted` calls
in `write.rs` tests, `bootloader::run` calls in the bootloader test
modules, and every `to_go::Request` literal. New tests cover a
Standard Copy plan with WUE enabled versus `None`, the CA-2023 swap
and its warn path, and `to_go::install` writing (or not writing) the
Panther answer file plus `_EX` boot-file selection when the sources
are present. They reuse the existing `CopyOpener`/`FakeMount` helpers
and hand-built hives; no new harness, crate or process-environment
mutation.

### Release size baseline

The added pipeline code grows the release `furus` binary past the
slice-1 baseline allowance, so `size-baseline.json` was rewritten with
the sanctioned `cargo xtask size --write-baseline` command: furus
**1,834,040 B**, furus-helper **2,171,648 B**, furus-gui
**12,809,608 B**. All three remain inside their absolute budgets, and
`cargo xtask ci` passes its size check against the new baseline.

## S37 — Windows User Experience (slice 4/6: CLI flags and planner plumbing)

Slice 4 exposes the slice-2 choices on `furus plan` and threads them
through the shared planner. It adds no schema field: the plan's last
`Options` member (`windows_customization`) already exists from slice 1.
No GUI control is part of this slice (that is slice 5).

### Flag spelling and mapping

Eight flags land on the `Command::Plan` variant, immediately after
`--confirm-serial`; their doc comments are the `--help` text:

| Flag | `WindowsCustomization` field |
|---|---|
| `--win-bypass-tpm` | `bypass_tpm_secure_boot_ram` |
| `--win-bypass-nro` | `bypass_microsoft_account` |
| `--win-local-user <USERNAME>` | `local_account_username` |
| `--win-match-locale` / `--win-locale <BCP47>` | `regional_locale` |
| `--win-disable-privacy` | `disable_data_collection` |
| `--win-disable-bitlocker` | `disable_bitlocker` |
| `--win-ca-2023` | `use_ca_2023_bootloaders` |

The `--win-*` prefix keeps the global `--locale` (the CLI's own display
locale, still inert until S24) distinct from `--win-locale` (the locale
written into the installed Windows).

### Validation location and locale precedence

All validation happens in `crates/furus-cli/src/main.rs`, in the
`Command::Plan` dispatch arm beside the existing `cluster` and
`confirm_serial` gates — i.e. before device grading and image
inspection, in both human and `--json` modes. Nothing is validated
twice: the CLI calls the slice-2 helpers
`furus_core::windows::wue::{validate_username, validate_locale_tag,
host_locale_to_windows_tag}` directly instead of duplicating their
rules. Both text values are trimmed once at acceptance and the trimmed
value is the one validated and stored. A bad value returns
`Fail { exit: Exit::Usage, kind: "usage", message: <validator text> }`,
so it exits 1 and never becomes part of a plan.

When none of the eight flags is present the CLI builds `None`. With any
flag present it builds `Some(WindowsCustomization { .. })` with only
the chosen values set. For the locale, an explicit `--win-locale` wins
over `--win-match-locale` and the host-locale helper is not consulted
at all, so the result is deterministic for the same flags. If only
`--win-match-locale` is given, `host_locale_to_windows_tag()` supplies
the tag; `None` there is a usage error pointing the user at
`--win-locale` rather than a silently guessed locale.

### Where the value enters the Plan, and the hash invariant

`planner::Options` gains `windows_customization:
Option<WindowsCustomization>`, documented as a value the front end
validates before the write. `planner::build` clones it into
`furus_proto::Options.windows_customization` — the last serialized
member, with `skip_serializing_if = "Option::is_none"` from slice 1.
The CLI moves its built value into the existing `planner::Options`
literal. `plan.confirm` computation is untouched: a plan with no WUE
flags still serializes byte-for-byte as before and keeps its confirm
hash. Every other `planner::Options` literal (planner tests, GUI)
passes `None`, leaving their behavior unchanged.

### Human output and tests

`print_human_plan` prints one extra `Windows customization:` line
between `options:` and `steps:` only for a non-empty customization,
listing only the set tweaks (for example `bypass-tpm, bypass-nro,
local-user=alice, ca-2023`). None/empty prints nothing.

The CLI integration suite adds three `--dry-run` tests over the
deterministic ISO fixture: a round trip asserting the four requested
fields set and every other option default (plus the human line), a
table of invalid username/locale refusals with exit 1 and the
validator's message, and explicit-locale precedence/trimming without
process-environment mutation. `plan --help` now asserts all eight new
spellings. No test opens a device.

### Release size baseline

The new flags and the planner field grow both shipped binaries past the
slice-3 allowance, so `size-baseline.json` was rewritten with the
sanctioned `cargo xtask size --write-baseline`: furus **1,842,952 B**
(+8,912), furus-gui **12,809,992 B** (+384, the new `None` in the GUI
planner literal), furus-helper unchanged at **2,171,648 B**. All stay
inside their absolute budgets and `cargo xtask ci` passes its size
check against the refreshed baseline.

## S37 — Windows User Experience (slice 5/6: GUI modal and plan plumbing)

Slice 5 adds the Windows User Experience (WUE) form to the Slint front
end and carries its values into `planner::Options.windows_customization`.
It adds no schema field, no CLI flag and no helper rule: the GUI reuses
the slice-2 validators and the slice-4 planner field. Non-Windows images
are untouched — their START flow and confirm hash are byte-for-byte the
same as before S37.

### Modal state flow: START → WUE → OK → confirm

1. Image analysis calls `GuiState::apply_image_metadata`, which selects
   NTFS and installs Rufus-aligned WUE defaults when the analyzer says the
   image is Windows.
2. START reads `session.state.image.is_windows`. For a non-Windows image it
   runs the original straight-to-`start()` → `CONFIRM DESTRUCTIVE WRITE`
   flow. For a Windows image it copies the seven form values out of
   `GuiState` into the Slint properties, clears the inline error and sets
   `wue-visible`. **No plan is built and no transport is touched yet.**
3. Cancel only hides the modal and clears the error; no planning state
   changes, so the next START reopens the form from the last accepted
   `GuiState` values.
4. OK reads the form into `WueForm`, validates, stores the resulting
   `WindowsCustomization` in `GuiState`, hides the modal and calls the
   existing `session.start()` + `render()` — which builds the plan and
   opens `CONFIRM DESTRUCTIVE WRITE`. A validation failure instead sets
   `wue-error` and leaves the modal open with nothing planned.

`render()` deliberately never writes `wue-visible`; the three explicit
`set_wue_visible` calls (START/Cancel/OK) are the only owners of that
flag, so a background analysis, hotplug or run-event render cannot close
an open modal behind the user's back. The callback is set once beside the
other `on_*` assignments in `run_gui`, matching the existing pattern.

### Why a persistent overlay with a TouchArea

The confirm and checksum modals use a `Rectangle` whose `visible:` is
bound to a Rust flag, not a dynamic `if`. Slice S33.8 established that a
dynamic `if` overlay lets the inner `VerticalLayout` stretch the card to
the full window, which the software renderer drew as a blank white sheet.
The WUE modal follows the same pattern: a full-size scrim with
`background: #000000aa`, a full-size `TouchArea` that traps clicks so
they cannot reach the form behind, and a content-sized centered card
(`width: min(parent.width - 48px, 560px)`,
`height: wue-content.preferred-height`) with `Palette.background` /
`Palette.foreground` / `Palette.border`. No card or text color is
hardcoded. All seven controls carry the exact Rufus labels; Slint holds
no business rules.

### Rufus-aligned defaults and locale provenance

`GuiState::windows_defaults()` mirrors Rufus's starting choices:
`bypass_tpm_secure_boot_ram`, `bypass_microsoft_account`,
`disable_data_collection` and `disable_bitlocker` are on;
`use_ca_2023_bootloaders` is off; no local account is created by default;
`regional_locale` is `host_locale_to_windows_tag()` (POSIX
`LC_ALL`/`LC_MESSAGES`/`LANG` → BCP-47-like tag) or `None` when the host
has no parseable locale. These are suggestions the user can clear; they
are never applied without an OK. A new `begin_image_analysis` resets the
customization and the captured host tag to default before the next
image's type is known, and a non-Windows image keeps the empty
customization so its plan keeps the pre-S37 confirm hash.

`host_locale_tag` is a separate `GuiState` field. It is captured from the
defaults at image-selection time and is **not** cleared when the user
unchecks "Set regional options…": only the plan-facing
`windows_customization.regional_locale` becomes `None`. Re-checking the
box therefore restores the same captured tag instead of guessing a new
one from the checkbox. The host-locale helper is never called again from
the GUI after image selection, so the behavior is deterministic even if
the process environment changes later.

### Validation timing and inline errors

`WueForm::from_ui` snapshots all seven controls; `into_customization`
does the trim-then-validate-then-store step using the shared core
validators (`validate_username`, `validate_locale_tag`) — the GUI has no
duplicate rules. Both failures return a short message that OK writes to
`wue-error`, which the modal shows inline. A checked local-account box
with an empty or reserved username is refused before `GuiState` is
touched. A checked match-locale box with no captured host tag is likewise
refused rather than inventing a locale. The preceding `wue_username_prefill`
sanitises `$USER` with the *same* validator when the form opens (fallback
`"User"`), so a bad environment value never blocks opening the modal.

### Confirmation summary

`GuiState::windows_options_summary()` returns a comma-separated list of
the enabled tweaks, using the same short labels as the CLI's human plan
output (`bypass-tpm`, `bypass-nro`, `local-user=…`, `locale=…`,
`disable-privacy`, `disable-bitlocker`, `ca-2023`). It is `None` for a
non-Windows image or an all-default customization. `render()` passes it
to `confirmation_facts`, which appends one `Windows options: …` line to
the destructive confirmation so the user sees exactly what the WUE form
will apply before CONFIRM AND WRITE. The original warning lines remain.

### Plan bridge and tests

`build_plan_inner` sets `planner::Options.windows_customization` to
`Some(self.windows_customization.clone())` only for a Windows image with a
non-empty customization; every other case stays `None`, preserving the
confirm hash for stock and non-Windows plans. Headless state tests cover
default application, reset on reanalysis, the empty→`None` hash contract,
summary labels and the Windows-only guard. `main.rs` unit tests cover the
pure form mapping: trimmed-username/host-locale validation, inline error
messages, and toggle-off → toggle-on restoring the captured host tag.
`tests/render_smoke.rs` adds `wue_modal_renders_with_contrast`, which
reuses the confirm modal's `>= 3` distinct-colour threshold and adds an
explicit `>= 40` RGB gap between the card's dominant surface colour and
the most contrasting colour inside it, plus the top-centre/center check
that proves the card is bounded rather than full-height.

### Release size baseline

The modal, validators and extra GUI state grew the shipped GUI binary,
so `size-baseline.json` was refreshed with the sanctioned
`cargo xtask size --write-baseline`: furus **1,842,952 B** unchanged,
furus-helper **2,171,648 B** unchanged, furus-gui **12,849,032 B**
(+39,040). All remain inside their absolute budgets and `cargo xtask ci`
passes its size check against the refreshed baseline.

## S37 — Windows User Experience (slice 6/6: final acceptance)

The final gate was run from the repo root with
`export PATH="$HOME/.cargo/bin:$PATH"` after all five code slices landed;
every command exited 0. `cargo fmt --all -- --check` and
`cargo clippy --workspace --all-targets -- -D warnings` were clean;
`cargo test --workspace` reported **2004 passed / 0 failed / 29 ignored =
2033** across 30 result lines (up from S36's 1990); `cargo xtask ci` ended
`advisories ok, bans ok, licenses ok, sources ok` / `SKIP (not installed):
cargo-audit` / `ci: all gates passed`; `cargo xtask qa` ended
`qa: all suites passed`; and `git diff --check` was clean. Pre-existing
environment skips remain the `tier1/pipeline-loop` privilege skip, one
caller-supplied-`grldr` QEMU ignore, absent `dpkg-deb` (`.deb` not built),
and cargo-deny's duplicate-`zbus` warnings from Slint's pinned tree.

`cargo xtask dist` (default out-dir only, never `./build`) built release
binaries within all budgets — furus 1,842,952 B / 3,000,000, furus-helper
2,171,648 B / 2,500,000, furus-gui 12,849,032 B / 14,000,000 — and produced
the single artifact
`target/dist/x86_64-unknown-linux-gnu/furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz`
(8,283,864 B, SHA256
`23652e4b90c4e8042713b0194ec8fe2141d7e2cdc3347c8ff379c4dc9c17aa2a`,
`sha256sum -c SHA256SUMS` → OK). `size-baseline.json` was last written in
slice 5 and was not touched here. The authoritative six-slice record,
guardrails and manual sign-off checklist live in
`docs/handoffs/HANDOFF-S37.md`. No tag or push was made; publication is left
to manual maintainer / `Publisher` sign-off.

## S38 — UDF+ISO9660 bridge Windows detection (slice 1/4)

### Why a bridge needs two readers

`analyze` used to consume the one `Box<dyn Volume>` into whichever
reader the first positive probe selected. A bridge image carries both
signals: the ISO9660 `CD001` magic at `0x8001` and a valid UDF anchor at
sector 256. The ISO side of a bridge is typically a tiny stub (a root
and a `README.TXT`), while the Windows install payload lives in the UDF
tree, so classifying only the ISO side reported `is_windows: false`.

The fix begins before either reader is opened: `analyze` converts the
box into `Rc<dyn Volume>`, probes ISO magic and the UDF anchor through
borrows of that one store, then hands each reader a boxed `SharedVolume`
holding a clone of the `Rc`. `SharedVolume` forwards `total_bytes`,
`read_exact_at` and the backend `sector_size`, and refuses
`write_all_at` with `CoreError::invalid("shared image volume is
read-only")`; `flush` keeps its default. No new crate, no `unsafe`, no
clone of the underlying image bytes.

Pure ISO and pure UDF paths keep their old semantics. A dual-signal
image is treated as a bridge only when `is_udf_bridge_stub` agrees: UDF
probed positive, the ISO index is complete and holds at most the root
plus one entry, and no Windows/Linux boot, install, metadata, EFI or
bootloader marker appears in that ISO tree. A truncated index vetoes the
bridge — "not seen within the cap" is not "absent" — so a hostile image
cannot hide a real installer behind a stub-sized index.

### One UDF tail for both paths

The UDF half of `analyze` moved unchanged into `analyze_udf(reader,
iso_catalog, iso_labels)`. Pure UDF calls it with `None`/`None` and keeps
`kind: "udf"`, `is_iso: false`. The bridge calls it with the ISO primary
and highest-level Joliet labels and with the owned El Torito
`BootCatalog` that the ISO reader produced; the catalog is parsed into
an owned value before the switch, so no `WimFile<'a>` or other borrow
outlives its reader. The returned report is then rewritten to
`kind: "iso"` and `is_iso: true` while `is_udf: true` and
`labels.udf: Some(..)` survive. The CLI/GUI branch on `kind == "iso"`,
so the label stays compatible while the UDF metadata is no longer
thrown away. Passing the ISO catalog into `classify_boot` preserves
`has_bios`/`has_efi` from the El Torito validation, initial entry and
sections; on a pure UDF image those flags still come from the EFI file
fallback alone.

### Windows payload markers

`classify_windows` now treats `/sources/install.swm`, the
`/x64/sources/...` and `/x86/sources/...` copies of boot.wim,
install.wim, install.esd and install.swm, and `/bootmgr.efi` paired with
`/setup.exe` as Windows marks. All comparisons go through
`TreeIndex::has` (ASCII-case-insensitive, optional leading slash), so
the marker lists double as WIM-open candidates:
`open_iso_wim_first`/`open_udf_wim_first` try root, then x64, then x86,
for each of WIM, split SWM and ESD. Priority stays plain WIM over split
SWM over ESD; `udf_wants_entries` triggers the one extra walk for the
same paths, keeping the walk budget at one per analysis.

### Fixtures and proof

The report tests now build a shared synthetic UDF fixture (2048-byte
blocks, anchor at 256, partition at 300, embedded file entries) that a
later slice can reuse. A `BridgeVolume` test adapter gives the ISO
reader its descriptors and the UDF reader its recognition sequence over
the bytes both claim at 32768..38912 — the same per-reader view a real
bridge disc presents; it never appears in production code. Bridge tests
pin `kind == "iso"` with `is_iso && is_udf`, the UDF label and WIM
editions, and BIOS+EFI flags from an El Torito catalog; separate tests
pin split SWM, x64/x86 WIM trees, `bootmgr.efi`, the stub gate, the
read-only adapter and an unchanged multi-entry Linux ISO classification.
`cargo xtask ci` first failed its size gate (the CLI grew 4,384 B against
a 4,096 B allowance), so `cargo xtask size --write-baseline` was run once
as sanctioned and all six required gates then passed with zero failures;
see `docs/handoffs/HANDOFF-S38-slice-1.md` for the verbatim results.

## S38 — UDF bridge in the Copy write pipeline (slice 2/4)

Slice 1 taught `report::analyze` to recognise a bridge; this slice makes
the write pipeline consume the same fact. The decision lives in one
function, `crate::copy::open_image_source(path, kind, role)`, which both
`pipeline::write::run_copy` and `pipeline::bootloader::run` call — the
former with `role = "copy"`, the latter with `"bootloader"`. Until now
each opens the image file itself and repeats the same `ImageKind` match,
with caller-specific refusal text; keeping two copies would let one
path drift when bridge detection changes. Both paths also reduce to
"build a tree source from this `ImageRef`", so the shared opener owns
the whole choice, including the UDF-only `Raw` case and the named-kind
refusal.

The opener turns the file into one `Rc<dyn Volume>` and probes the UDF
anchor by borrow before any reader consumes a handle. It then opens an
`IsoReader`, builds a `TreeIndex` and asks
`report::is_udf_bridge_stub(&index, udf_present)`. This is a **tree-shape**
test, not a `report.kind` test: callers hold only an `ImageRef` (path,
size, digest and kind), and a bridge deliberately keeps reporting
`kind == "iso"` for them. When the stub gate fires, the ISO reader and
index are dropped and a `UdfReader` opens from another shared clone, so
the walk sees the real `/sources/boot.wim`, `/sources/install.wim` and
`/setup.exe`. An ordinary ISO returns the *same* reader used for the
shape check, with no second open and no changed bytes. `Raw` stays
UDF-only and refuses with the caller's role in the message; every other
kind names itself in the refusal, exactly as before.

`report::SharedVolume` became `pub(crate)` with a `new(Rc<dyn Volume>)`
constructor so the opener can hand each reader a read-only view of one
store; its write refusal and `sector_size` forwarding are unchanged.
The synthetic ISO/UDF fixture and its `BridgeVolume` dual-view adapter
moved from `report.rs`'s private test module into a shared `#[cfg(test)]
pub(crate) mod test_support`. A dual-signal image cannot be a flat file:
ISO descriptors and the UDF recognition sequence both claim bytes
32768..38912, so `BridgeVolume` answers that window per reader. For the
end-to-end copy test, `test_support::set_image_volume(path, volume)`
registers the dual-view store for one path; under `cfg(test)` only, the
opener's `open_volume` consumes that registration instead of calling
`FileVolume::open`. Production builds contain no registry and no
fixture bytes. The new `copy_walks_the_udf_payload_of_an_iso_udf_bridge`
test drives the real `run(WriteMode::Copy, …)` through `CopyOpener` and
asserts the UDF payload lands on the mounted destination while the ISO
stub's `README.TXT` does not. All existing report assertions are
unchanged — they simply import the shared fixture.

`cargo xtask ci` failed its size gate on the first run (`furus-helper`
grew by 9,424 B, past the 4,096 B allowance), so the baseline was
refreshed once with `cargo xtask size --write-baseline` as sanctioned;
all six gates then passed. See
`docs/handoffs/HANDOFF-S38-slice-2.md` for the verbatim results and
remaining work.

## S38 — Locale catalog packaging (slice 3/4)

The locale catalog blob `assets/resources/RCDATA_500.bin` (id 500 in
`assets/manifest.json`) now ships in every native package. At runtime
`furus_core::paths::asset_path` resolves the catalog through the FHS
layout to `/usr/bin/../share/furus-linux/assets/RCDATA_500.bin`, i.e.
the installed file is `/usr/share/furus-linux/assets/RCDATA_500.bin`.
That path is deliberately outside the `LICENSES.md` convention and
under `furus-linux/assets`, matching the runtime resolver exactly; the
file is a data asset (mode `0644`), not a binary, so no size-baseline
change is involved.

`xtask dist` stages the asset from the repository root with `stage_copy`
into the same FHS tree already used for binaries and metadata. Because
the tarball, the `.deb`, the `.rpm` and the `.pkg.tar.zst` are all built
from that one staged tree (the RPM and Arch recipes in CI consume the
dist tarball, they do not recompile or fetch anything), one staging
call keeps all four formats consistent. The RPM `%install`/`%files`
and the Arch `package()` copy the staged file into the package payload,
and `.github/workflows/release.yml` verifies its presence in both
package file listings. This matters because a binary-only package would
look intact but lose the catalog at runtime: the resolver finds a path
that no package owns.

The release manifest and `SHA256SUMS` handling are unchanged: the
asset rides inside the existing dist tarball and native packages, and
the publish job still builds one `SHA256SUMS` over the same four
artifact kinds. No new artifact, checksum entry or source is added, and
the Arch recipe keeps its existing `SKIP` digest because the tarball is
verified upstream in the workflow. See
`docs/handoffs/HANDOFF-S38-slice-3.md` for the verbatim gate results.

## S38 — final acceptance

S38 lands in four reviewed, local-only commits and one final documentation
slice. The slices are independent but cumulative:

| Slice | Commit | Delivered |
|---|---|---|
| 1/4 | `e4e23d1` | ISO+UDF bridge detection in `report::analyze`, split-WIM and dual-arch Windows markers, one shared read-only volume and a synthetic UDF fixture |
| 2/4 | `b759200` | `copy::open_image_source` shared by the Copy and bootloader pipelines; bridge stubs walk the UDF payload, ordinary ISOs reuse the open reader |
| 3/4 | `7b8832e` | `RCDATA_500.bin` staged into the FHS asset path and owned by the tarball, `.deb`, `.rpm` and `.pkg.tar.zst` |
| 4/4 | final docs commit (pending reviewer) | GUI i18n wiring, caption sanitizer, fa-IR embedded catalog, RTL render smoke, this section, the authoritative handoff and the README row |

### GUI i18n wiring (slice 4/4)

`CAPTIONS` grew from seven to sixteen ids. The seven originals keep their
English literals; the nine new ones are `IDC_SELECT`, `IDS_IMAGE_OPTION_TXT`,
`IDS_LABEL_TXT`, `IDC_EXTENDED_LABEL`, `IDC_QUICK_FORMAT`, `IDC_BAD_BLOCKS`,
`IDC_START`, `MSG_007` and `IDCANCEL`. All sixteen also have an entry in the
`en-US` block of `EMBEDDED_CATALOG`, so the fallback chain never has to invent
text. `main.slint` receives nine new `in property <string>` captions with
clean English defaults; the former hardcoded SELECT / Image option / Volume
label / extended-label / Quick format / bad-blocks / CANCEL / START / CLOSE
strings now bind to those properties. The Image option and Volume label text
labels take the existing `root.rtl ? right : left` alignment branch. `render()`
sets all sixteen captions through the same `caption(bridge, lang, id)` helper,
so no locale decision is duplicated in the view. The Language label,
CHECKSUM, Advanced options, passes, log controls, the confirm/checksum
modals and the S37 WUE modal are deliberately unchanged.

`EMBEDDED_CATALOG`'s `fa-IR` block now carries all sixteen real translations,
including the five ZWNJ joins written as the actual `U+200C` character. The
other RTL locales keep their existing `a "r"` stubs: only Persian is populated
in the embedded fallback. A test compares the five key fa-IR captions from the
shipped 1.36 MB asset against the embedded values and requires them to be
byte-identical, so a dev build without FHS assets renders the same Persian
labels as an installed build. `rtl("fa-IR")` is true from the primary subtag
(as before), independently of catalog population.

### Caption-ID deviation from the plan

The S38 plan suggested `IDCANCEL` for Cancel and `IDOK` for Close. The real
`RCDATA_500.bin` says otherwise and the implementation follows the asset:

- `MSG_007` is the Cancel button in `IDD_DIALOG` (`"لغو"` in fa-IR).
- `IDCANCEL` is the Close button there (`"خروج"` in fa-IR).
- `IDOK` is OK / `"بستن"` and occurs only in `IDD_ABOUTBOX`; `IDCLOSE` does
  not exist in the catalog at all.

Mapping Cancel to `IDOK` would have shown a Persian "بستن" (Close) on the
Cancel button. The footer maps `caption-cancel → MSG_007` and
`caption-close → IDCANCEL`; no About-box id is used in the main form.

### Caption sanitizer

The `.loc` asset is Win32 resource text. A single `&` is an accelerator
marker, `&&` is a literal ampersand, and some entries wrap RTL strings in
bidi embedding/override controls (`U+202A`..`U+202E`, notably RLE `U+202B`
and PDF `U+202C`). Slint renders neither construct correctly.
`sanitize_caption` collapses `&&` through a private-use `U+E000` sentinel,
drops remaining `&` and all six bidi controls, and keeps text characters
including ZWNJ `U+200C` and the lone LRM/RLM marks `U+200E`/`U+200F`. It is
applied inside `LocaleCatalog::translate`, the only path `caption()` uses,
so every static caption is clean in both the asset and embedded modes. The
core `furus_core::i18n` parser is unchanged; it already preserves non-ASCII
bytes verbatim.

### Final gate results

All commands ran from the repo root with
`export PATH="$HOME/.cargo/bin:$PATH"`, against uncommitted source on top of
`7b8832e`. Logs are in `/tmp/opencode/s38-final/`. Every gate exited 0 after
the one sanctioned size-baseline refresh described below.

- `cargo fmt --all -- --check` — exit 0, no output.
- `cargo clippy --workspace --all-targets -- -D warnings` — exit 0, ending
  with `Finished` the `dev` profile in 8.65s (no warnings).
- `cargo test --workspace` — exit 0: **2016 passed / 0 failed / 29 ignored =
  2045** across 30 result lines (S37's floor was 2033; S38 added 12 tests).
  The furus-gui lib line is
  `test result: ok. 117 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.79s`
  and the render-smoke line is
  `test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.05s`.
  The existing caption test and all S37 WUE tests remain green unchanged.
- `cargo xtask ci` — first run exited 1 only on the size gate:
  `Error: size drift for furus-gui: baseline 12851336 bytes, measured 12855816 bytes (growth 4480 bytes exceeds allowance 4096 bytes)`.
  Because the gate genuinely failed, `cargo xtask size --write-baseline` was
  run once; the rerun exited 0 and ended with `advisories ok, bans ok, licenses
  ok, sources ok`, `SKIP (not installed): cargo-audit`, `ci: all gates passed`.
  The new
  `size-baseline.json` values are furus 1,846,232, furus-helper 2,181,072 and
  furus-gui 12,855,816 bytes, all within budget. No other baseline edit was
  made in this slice.
- `cargo xtask qa` — exit 0, ending `qa: all suites passed` with the same
  pre-existing privilege/QEMU skips as S37.
- `cargo xtask dist` — exit 0, ending with
  `dist: artifacts: furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz`.
  `skip .deb: dpkg-deb not available` is unchanged. The catalog is in the tarball
  (`usr/share/furus-linux/assets/RCDATA_500.bin`), whose SHA-256 is
  `8440e19af0450e7a9e0e86520283f16c54fe0ea97f65ad97ff4e13b73b7d35f9`.
- `git diff --check` — exit 0, no output.

Guardrails held: no new crate or dependency, no unsafe code, no new production
`.unwrap()`/`.expect()` (the pre-existing `LocaleCatalog::from_bytes`
`.expect()` is unchanged), no tag or push, and the untracked user-owned
`build/` directory was never touched. The full handoff, gotchas and manual
sign-off checklist are in `docs/handoffs/HANDOFF-S38.md`.

## S39 — ECMA-167 VRS bridge scanner (slice 1/1)

`UdfReader::open()` used to read one fixed 6144-byte region at byte 32768 and
demand that sector 16 open with `BEA01`. Every real ISO9660+UDF bridge disc
puts the ISO9660 primary/boot/supplementary/terminator descriptors there
first, so the first check refused with `struct type 0x01 not 0x00`. The reader
now scans the volume recognition sequence one 2048-byte sector at a time.

### Bounded scan

Two constants in `udf/reader.rs` own the limit: `VRS_SECTOR_BYTES = 2048` and
`MAX_VRS_SECTORS = 64`. For `index` in `0..64` the scanner computes
`offset = 32768 + index * 2048` with checked arithmetic, checks
`offset + 2048 <= total`, and reads exactly one sector through `read_bytes`.
That is at most 128 KiB of I/O starting at byte 32768, even on a hostile
image. Every refusal names the absolute byte offset; identifier bytes are
sanitised with `device_text` before they reach an error message.
`short_store_refuses_before_any_parse` still expects `38912`, so the
out-of-bytes refusal explicitly names the old fixed window `32768..38912`.
A scan that exhausts all 64 sectors names the part still missing: `BEA01`,
`NSR02/NSR03` or `TEA01`. The old fixed-window helpers (`check_sector`,
`check_nsr`, `check_type_byte`, `sector_identifier`, `check_version_byte`,
`identifier_mismatch`, `RECOGNITION_LEN`) are gone — no dead code remains.

### State machine

Before `BEA01`, identifiers `CD001` (any descriptor type) and `BOOT2` are
valid leading descriptors and the scan continues. `type 0x00`, `BEA01`,
`version 0x01` enters the Extended Area. A bad *first* sector still produces
the old descriptive refusal naming its type, identifier or version, so
corrupt pure-UDF images are unchanged. Later unknown leading sectors are
skipped within the bound: on a bridge those bytes are the ISO root directory,
payload and boot catalog, not UDF descriptors.

Inside the Extended Area every sector must have type `0x00` and version
`0x01`. One `NSR02` or `NSR03` is recorded (a second one is refused);
`BOOT2` is legal and ignored; `TEA01` ends the sequence and returns the
recorded NSR. `TEA01` without a prior NSR, an unexpected identifier, or a
wrong type/version refuses with the bytes found and their absolute offset.
Both NSR revisions remain accepted, matching the reader-side inference from
S15; the writer validator is a different contract.

### Why the other two VRS sites are unchanged

`git grep '32768\|BEA01\|RECOGNITION_AT' crates/furus-core/src/` found no
second *read* path that rejects bridge ISOs. `fs/udf.rs` is the pure-UDF
writer/format validator: it checks freshly made `mkudffs` output against the
pinned `NSR03` revision and is intentionally strict, so it was left alone.
`fsprobe.rs` only inspects the image prefix (BEA01/NSR0 in descriptors
16..=23) to decide whether to try the UDF reader; it does not reject a
leading `CD001`, so it was left alone too. The `32768` occurrences in
`copy/source.rs` and `pipeline/write.rs` are test fixture builders, not
production readers.

### Fixture adaptation

`BridgeVolume` in `test_support.rs` used to intercept a single 6144-byte read
at byte 32768. With one-sector reads the ISO reader and the UDF scanner ask
for identically shaped reads, so the fixture now composes the whole 64-sector
window from the ISO image bytes and writes `BEA01`/`NSR03`/`TEA01` into free
sectors 40..42 — past the ISO descriptors, El Torito catalog, stub root and
README. Reads inside the window are answered from the composed buffer; all
other reads still come from the ISO image. The ISO view is byte-identical
except at those three free sectors, so the S38 bridge report and copy tests
keep their original ISO label, boot flags and stub tree while actually
exercising the new scanner path. This is `#[cfg(test)]`-only; production
code knows nothing about the dual view.

### Acceptance evidence

Seven new `udf::reader` tests cover the three-leading-`CD001` bridge (open,
NSR, listing and file read), `BOOT2` inside the Extended Area, unknown
leading-sector skipping, missing `TEA01`, missing NSR, duplicate NSR and the
64-sector bound. Pure-UDF tests (`nsr02_opens_too`,
`bad_recognition_identifier_refuses`, `short_store_refuses_before_any_parse`)
pass unchanged. Full workspace: 2023 passed / 0 failed / 29 ignored = 2052
(S38 floor 2045). `cargo xtask qa` and `cargo xtask dist` are green;
`cargo xtask ci` passed fmt, clippy, test, assets, parity, contract and size,
then failed only at `cargo deny check` because the sandbox cannot resolve
`github.com` to fetch the RustSec advisory database. Measured sizes
1,846,888 / 2,181,728 / 12,856,456 B are within the 4,096-byte allowance, so
`size-baseline.json` was not refreshed. See
`docs/handoffs/HANDOFF-S39.md` for the full handoff.

## S40 — Security & Correctness Audit Remediation

Twelve slices. The audit findings are fixed one at a time through the
coder → reviewer loop; no publication without explicit permission.

### Slice 1/12 — commit `34f73ea`

Two real-device defects in the copy/bootloader path:

- `pipeline::write::run_copy` used to call `opener.mount_partition`
  while the pipeline still held the cached `O_EXCL` whole-disk target
  from the preceding format step. On real media the mount then failed
  with `EBUSY`. The tree source is still opened first (a bad image
  never touches the device), but `ctx.release_device()?` now runs
  between source construction and the mount. `release_device` flushes
  and drops the pipeline's target and tells the opener to forget its
  cached handle; the order is pinned by a recording-opener test that
  asserts `["release", "mount"]` and a second test that asserts a
  missing image triggers neither. This mirrors the Windows arm's
  existing pre-mount release.
- `bootloader::run` routed `BootloaderMode::Freedos` through the
  shared image-tree setup even though the FreeDOS installer reads
  only embedded payloads and rendered locale files. It now
  short-circuits to `run_freedos` right after the kind/FAT32 gates,
  exactly like `MsDos`. A standalone plan whose image has no readable
  tree still installs; the kind and FAT32 gates stay fail-closed.

### Slice 2/12 — `furus write --plan` pre-flight gates

Root cause: `cmd_write` read an unbounded plan, checked version and
confirm hash only, and opened `DeviceOpener` immediately. A sealed
plan could therefore wipe a system/mounted/swap/held/read-only disk,
an unconfirmed fixed disk or a renumbered `/dev/sdX`, and could carry
a wrong image, an invalid WUE field or contradictory steps straight
into the pipeline.

All gates now live in `crates/furus-cli/src/preflight.rs`, in the
same order as the helper's `furus_helper::validate` rules:

1. **Bounded load.** `Read::take(MAX_PLAN_BYTES + 1)` caps the read
   at 1 MiB + 1 byte, so `--plan /dev/zero` fails as `invalid_plan`
   instead of growing a buffer. Version and confirm checks keep their
   original kinds/messages (a recompute error stays a hard failure).
2. **Plan semantics (every plan, seam or real).** Exactly one
   trailing `Step::Finalize`; every `Step::Mkfs.filesystem` equals
   `options.filesystem`; `options.label` and each step label are
   checked with `fs::label::validate_label`; WUE username/locale use
   the shared `windows::wue` validators. `opener_table_kind` remains
   the single source of truth for `Mklabel`/`Mkpart`/`Mkpart.layout`
   consistency — an `options.scheme` that disagrees with the steps is
   deliberately *not* refused (the steps are what get stamped).
3. **Image (every plan).** Existence, regular-file metadata and
   `len() == image.size_bytes`, then a cancellable streaming
   SHA-256 (`hash_file_cancellable`) compared with the sealed digest.
   Cancellation maps to exit 6; mismatch/size/type failures to exit 1
   `invalid_plan`. The digest is bare lowercase hex, exactly what
   `image::inspect` and the planner seal. The one narrow exception is
   a `--device-file` plan with `options.verify` on: the pipeline's
   own read-back check re-verifies the digest and maps its failure to
   exit 4, which keeps the existing verify-failure seam test intact.
   Production never passes `--device-file`.
4. **Live device (any plan with `block_device: true`).** A dry-run
   plan without a seam is refused up front. The path must be a plain
   `/dev/<name>` spelling with no `..`; on a live host `lstat` must
   show a real block device (no symlink, no regular file). Discovery
   uses `SysfsRoot` plus `Filter { show_all: true }`, the existing
   `find_device` resolver, and compares capacity within one sector
   and serial exactly (catching `/dev/sdX` renumbering). Mount and
   swap tables feed a fresh `furus_linux::inspect`, and strict
   `judge` refuses on any reason with exit 3 before `DeviceOpener`
   exists.

**Test-seam contract.** `--device-file` now redirects only the bytes
the inspection half samples (as `cmd_analyze` and the helper's
`Env.device_file` already do); fixture tests also pass
`--sysfs-root`/`--mountinfo`/`--swaps` so the gate is exercised
without root or real media. A `--dry-run` plan paired with a seam
keeps the legacy "write only the seam file" behaviour — there is no
device to gate. A real-device plan with a seam still runs the full
gate, then writes the seam file, so a safety/identity refusal can be
tested unprivileged. This is the one deliberate difference from the
literal "gate only when `device_file.is_none()`" phrasing: without a
sampling redirect an unreadable `/dev/sdb` would always fail first
with `unreadable`, masking the verdict under test.

Seven new unprivileged CLI tests cover system/mounted refusals,
unconfirmed fixed disks, changed serial and size, dry-run plans,
tampered images, oversized plans, and invalid WUE/Mkfs/Finalize
fields. All 66 `tests/cli.rs` tests pass, including every pre-existing
seam test unchanged.

Guardrails held: no new crate or dependency, no unsafe code, no new
production `.unwrap()`/`.expect()`, and the untracked user-owned
`build/` directory was never touched. Full details are in
`docs/handoffs/HANDOFF-S40-slice-1.md` and
`docs/handoffs/HANDOFF-S40-slice-2.md`.

### Slice 3/12 — libwim CI/packaging contract, image-index validation and split progress

Two audit findings share this slice: (2) official CI and release builds
could silently lose all Windows WIM/ESD support, and (24) `wimlib-sys`
had an image-index cast that could apply every image and a split
progress callback that never saw intra-part bytes or abort requests.

**Why CI/release were crippled.** `crates/wimlib-sys/build.rs` probes
for `libwim`, and when the probe fails it compiles the unbound facade
so the rest of the workspace still builds. Neither workflow installed
`libwim-dev`, so `linked() == false` on every runner: no official test
exercised apply/split and release tarballs carried binaries with those
paths dead. Both workflows now install `libwim-dev` on every Ubuntu
runner that builds the workspace. In `release.yml` the aarch64 leg
builds *natively* on `ubuntu-24.04-arm` (there is no cross-compile),
so apt supplies the matching ARM library; no `libwim-dev:arm64`
multiarch install is needed. `WIMLIB_SYS_REQUIRE_LINKED: "1"` is set
on the `xtask ci`/`xtask qa` steps and on `xtask dist`, so a missing
library fails the build loudly instead of producing a crippled
artifact.

**`WIMLIB_SYS_REQUIRE_LINKED` (build-time opt-in).** The build script
now emits `cargo:rerun-if-env-changed` for it. A truthy value
(non-empty and not `"0"`) on the final "not found" branch panics with
an actionable message ("install libwim-dev or set WIMLIB_LIB_DIR").
`WIMLIB_SYS_FORCE_UNLINKED` still wins and stays graceful (an explicit
request to skip linking), and leaving the new variable unset keeps the
original optional-link behaviour — including local unlinked test
runs. This complements, but does not replace, the existing
`strict-link` Cargo feature: the env var gates CI/release without
changing any crate's feature set or dependency graph.

**libwim is a hard runtime dependency.** Because `wimlib-sys`
links `libwim` into the shipped binaries — `readelf -d` shows
`libwim.so.15` in `DT_NEEDED` for `furus` and `furus-helper`;
`furus-gui` links the crate but references no wimlib symbol, so the
linker drops the entry — it cannot be treated as optional at package
install time. `libwim15` moved from `Recommends:` to `Depends:` in
`packaging/deb/control`, `wimlib` from `Recommends:` to `Requires:`
in `packaging/rpm/furus.spec`, and `'wimlib'` from `optdepends` to
`depends` in `packaging/arch/PKGBUILD`; the descriptions now say it is
linked at build time. `xtask/src/packaging.rs` validators assert the
hard location *and* reject the weak location for each format (with
unit tests for both cases). **Trade-off:** distro packages will now
refuse to install on systems without the wimlib shared library, even
when the user only wants FAT32/exFAT. That is deliberate: a binary
with a missing `libwim` cannot start at all, so a "successful"
install with optional wimlib was a false promise. The other external
formatters (`ntfs-3g`, `e2fsprogs`, `udftools`) remain runtime-checked
recommendations. `README.md` and `packaging/README.md` were reworded
to match; stale statements in `TECHNICAL.md` §"Target / architecture
mapping" and the S28 CI-dependencies note were corrected too.

**Image-index validation.** `Wim::extract_image` used `image as c_int`,
so `0` became `WIMLIB_NO_IMAGE` and `u32::MAX` became `-1`
(`WIMLIB_ALL_IMAGES`): a caller asking for one image could apply them
all. The facade now validates with
`i32::try_from(image).ok().filter(|&n| n >= 1)` *before* converting
the path, registering the callback or calling `wimlib_extract_image`
(the error string comes from `wimlib_get_error_string`, a pure lookup),
and returns
`Code(WIMLIB_ERR_INVALID_IMAGE)` (18) on invalid indices. This
matches `image_name`/`image_property` (which refuse non-`i32` indices
without a library call) while keeping the numeric error contract the
apply layer expects. Unit tests cover `0`, `u32::MAX` and
`i32::MAX + 1`; a live integration test confirms nothing is extracted
into the target directory.

**Intra-part split progress and cancellation.** Since wimlib 1.13.4,
`wimlib_split` sends `WIMLIB_PROGRESS_MSG_WRITE_STREAMS` (12) with
byte counts that restart for each part; the old `split_trampoline`
only handled 19/20 and ignored 12, so a multi-GiB split showed no
progress between boundaries and could not be cancelled mid-part.
`ffi.rs` now declares `WimlibProgressInfoWriteStreams` field-for-field
from `/usr/include/wimlib.h` 1.14.5 (56 bytes, offsets pinned by a
C-compiler check and a Rust layout test) and adds it as a union
member (union size pinned at 112 bytes). `SplitCtx` gained
`part_base_bytes`, updated from `split.completed_bytes` at each 19/20
boundary. On message 12 the trampoline uses
`completed_compressed_bytes` when non-zero (falling back to
`completed_bytes`), saturating-adds it to the boundary base, clamps to
the WIM total and takes `.max` of the previous sample for monotonicity,
then invokes the callback and translates `false` into
`WIMLIB_PROGRESS_STATUS_ABORT`. Header note: the ticket described the
split messages as 15/16, but `/usr/include/wimlib.h` defines
`SPLIT_BEGIN_PART = 19` and `SPLIT_END_PART = 20` (15 is `RENAME`,
16 is `VERIFY_INTEGRITY`); the existing correct codes were kept. A C
probe against the installed 1.14.5 library confirmed the per-part
restart and that `completed_compressed_bytes == completed_bytes` for
incompressible data. Direct trampoline unit tests cover monotonic
advance, clamping, compressed fallback, mid-part abort, unknown
messages, null pointers and panic stashing; a live `Wim::split` test
verifies many intra-part advances and that a mid-part refusal yields
`ERR_ABORTED_BY_PROGRESS` (76) before all parts are written.

No new crate, dependency or unsafe site was introduced: the FFI struct
is data only, and the trampoline stays inside the crate's existing
two `#[allow(unsafe_code)]` modules. Full details are in
`docs/handoffs/HANDOFF-S40-slice-3.md`.

### Slice 4/12 — MBR-only gate for GRUB2 / GRUB4DOS on GPT disks

Root cause: both bootloaders install BIOS boot code into the post-MBR
gap and deliberately preserve the legacy partition-table window at
bytes `446..510`. That is correct on an MBR disk; on a GPT disk those
bytes hold the **protective MBR**, so the same write silently corrupts
the GPT layout. There was no scheme-vs-bootloader guard anywhere:
`gap_end` only refused a missing table, the planner had gates for other
bootloaders but not these two, and the helper mirrored only the
filesystem gates. The CLI and GUI both route through the planner, so
no front door rejected the pairing.

Three layers, each with a distinct job:

1. **Production invariant** (`pipeline::bootloader::gap_end`). It now
   refuses `TableKind::Gpt` before calling `single_data_window` — the
   shared bound both BIOS installers use — so no hand-built plan can
   reach a record write with a GPT table. The original no-table
   refusal and the MBR path are byte-for-byte unchanged; the doc
   comment records the MBR-only precondition and why.
2. **Front door** (`planner::build`). A `Grub2` or `Grub4dos` selector
   with `Scheme::Gpt` now returns `PlanError::Usage` at plan-build
   time, alongside the neighbouring filesystem gates. Both CLI and
   GUI consume this builder, so the user gets a clear usage error
   before any step can be sealed or authorised. `BootloaderOpt` doc
   comments name the MBR-only precondition too.
3. **Defence in depth** (`furus_helper::validate::check_steps`). The
   helper re-checks a signed hand-built plan JSON, so a plan that
   bypassed the planner cannot reach the executor. The guard mirrors
   the planner's wording and uses the same `invalid_step` code as its
   neighbouring bootloader rules; the existing Freedos/Kolibri/MsDos
   filesystem arm is untouched.

`boot/grub2.rs` and `boot/grub4dos.rs` module comments now state that
their preserved-table claims hold only on MBR disks. Tests cover all
three layers (including the unchanged `None` wording and `Auto` +
GPT) plus an end-to-end pipeline regression: a GPT plan stamped
through mkfs reaches the bootloader step, is refused there, and
leaves LBA0..2 — protective MBR and GPT header — exactly as stamped.

**Trade-off:** `--bootloader grub2 --scheme gpt` (and the `grub4dos`
form) is now an upfront usage error instead of a deferred write-time
failure. Users needing BIOS-on-GPT must choose an MBR scheme or a UEFI
path; **no attempt is made to support BIOS-on-GPT via a dedicated BIOS
boot partition** (the "BIOS boot partition" convention would require
a different GRUB payload/embedding flow that this codebase does not
ship). Full details are in `docs/handoffs/HANDOFF-S40-slice-4.md`.

### Slice 5/12 — `ri` index lists, the `lh` hash, and case-insensitive key names

Three independent defects in `crates/furus-core/src/windows/regf.rs`,
all in the registry-hive writer the BCD (boot configuration data)
editor mutates:

1. **`ri` subkey lists were read as if every entry were a key.** regf
   stores the subkeys of a key with many children in an `ri` ("index
   root") cell whose entries point at *other subkey-list cells*
   (`lf`/`lh`/`li`/`ri`), not at `nk` cells. `list_child` checked every
   entry's tag for `nk`, so a multi-level `ri` tree was rejected
   outright with `points at a non-key cell`. The bundled BCD template
   never contains one, which is why no test caught it; a real hive
   written by Windows with more than a few hundred subkeys does.
2. **`lh` lists were written with the `lf` hash.** `lf_hash` records the
   first four stored name bytes as a little-endian `u32`; that is what
   an `lf` cell stores and what all 101 entries of the bundled template
   verify. `write_subkey_list` stamped those same words into `lh`
   cells, whose documented convention is instead
   `hash = hash * 37 + upper(unit)` over the *whole* name. Windows
   filters `lh` lookups by that hash, so a rewritten `lh` list would
   stop being found by its own keys.
3. **Name lookup and ordering were case-sensitive.** The registry
   compares key names case-insensitively; `name_matches` compared raw
   bytes and `list_insert` sorted with `Vec<u8>` byte order, so
   `find_child(parent, b"description")` missed a stored `Description`
   and a rewrite reordered every sibling list in a way Windows would
   not.

The read path now flattens. `subkey_list`/`walk_subkey_list` walk a
list through its `ri` index cells into the leaf `nk` offsets, in list
order, and every production reader (`first_child`, `find_child`,
`list_leaves`) uses the flattened result. `list_head`'s count for an
`ri` root is the number of *sub-lists*, so the count cross-check every
caller performs is re-based on the flattened leaf count; a parent that
claims `n` subkeys whose list yields anything but `n` leaves is still
refused. `list_child` stays index-addressed (and `ri`-aware) for tests
only, because BCD's `element_ids` and `find_template_object` now
enumerate leaves directly.

The write path flattens too. `list_insert` and `remove_child` read the
existing leaves into `SubkeyEntry` values (name, encoding, child
offset), then rewrite the parent's list as one flat list. The tag is
preserved — `lf` stays `lf` and `lh` stays `lh` — and every hash is
recomputed from the entry's stored name with that tag's own convention,
so a list can never mix the two and a pre-existing `lh` list carrying
`lf` words is repaired by the next rewrite. An `ri` root is converted
to a flat `lf` list: regf accepts any of the four tags, and a flat list
needs no index cells, so the replacement is allocated, the parent is
repointed, and then every index cell the flattening passed through is
freed. Freed rather than orphaned matters because the hive writer
tracks cell sizes; an unreachable allocated `ri` cell is a leak that
`check_bins` cannot detect and that no future rewrite would reclaim.

Lookup and sorting share one comparator. `name_cmp` compares stored
names case-insensitively, code unit by code unit, without allocating,
across both storage forms (latin-1 bytes and UTF-16LE pairs), and
`name_matches` is now a thin `name_cmp(...).is_eq()` with an unchanged
signature. `sort_entries` uses the same comparison so the order a
rewrite produces is exactly the order a lookup expects, with raw bytes,
encoding flag and child offset as deterministic tiebreaks between names
that fold together.

Hostile hives fail closed. The walk refuses a list cell reached twice
(a cycle, or a shared sub-tree that would double-count the parent's
subkeys), refuses nesting deeper than `LIST_MAX_DEPTH` (16) and more
than `LIST_MAX_LEAVES` (1 048 576) leaves, and refuses an `ri` entry
whose target tag is not one of `lf`/`lh`/`li`/`ri`. `lk` cells are
deliberately not accepted: they are a legal regf tag but they point at
`nk` cells through a different layout, and this reader has no reason to
trust one. All refusals are `CoreError::invalid`, so a corrupt hive
produces an error instead of a hang, a stack overflow or a partial
write.

Honest limits: the case fold is ASCII-only (`a`..=`z`), so `É` and `é`
remain distinct names and a non-ASCII `lh` hash can disagree with
Windows' OS upcase table; every name furus writes is ASCII, and hashes
are never used to *find* a key here (`find_child` compares names).
Also, no Windows-produced `ri`/`lh` hive was available as a reference:
all coverage is synthetic, built in tests from `two_bin_hive` by
`alloc_list`, `alloc_index`, `make_two_level_ri` and `widen_name`. The
`lh` hash is checked against an independent reference loop in the test,
not against a captured Windows value. Full details are in
`docs/handoffs/HANDOFF-S40-slice-5.md`.

### Slice 6/12 — Windows path hardening, FAT32 split, architecture and reserved names

Five independent defects in the Windows write paths, all reachable from
an untrusted image or a hand-built plan:

1. **Leaf-only symlink checks.** `to_go.rs` checked the BCD template,
   the `SYSTEM` hive, the Panther directory and `unattend.xml` with
   `symlink_metadata` on the leaf only; `pipeline/write.rs` did the
   same for `autounattend.xml`, the `_EX` loader candidates and the
   `efi/boot/bootx64.efi` destination. `create_dir_all` and
   `File::create` follow a symlinked *ancestor*, so a crafted image
   that ships `Windows` (or `EFI`) as a link could write outside the
   mount even though every leaf checked out. `windows/boot_files.rs`
   already had the right shape in `require_prefix_inside`; that walk
   was extracted into `windows/safe_paths.rs` as
   `symlink_in_chain`/`refuse_symlink_chain` and reused by all three
   callers, rather than duplicating it twice. The shared helper checks
   every component from the mount root down (including the root and
   the leaf), refuses `..` and out-of-root targets lexically, and
   re-checks after `create_dir_all` so a link swapped in between
   refuses. `boot_files.rs` keeps its canonicalize-and-prefix check
   after directory creation as a second invariant; the new helper
   replaces only its nearest-existing-ancestor walk.
2. **`fat32_limit` renamed but did not split.** `copy::walk`'s
   FAT32 pre-flight refuses a file over 4 GiB - 1; the copy arm set
   that flag but never called `windows::split::split_for_fat32`, so a
   modern `sources/install.wim` could not land on FAT32 at all.
   `run_copy_mounted_with` now looks up `sources/install.wim`
   case-insensitively *before* the walk, streams it into a private
   temp directory (with the same throttled `"write"` progress and
   cancellation as any other streamed copy), calls `split_for_fat32`
   through a small `Fat32Splitter` seam, and hides the original from
   the walk via `WithoutInstallWim` so the `.swm` parts already on
   the mount are not duplicated. The splitter's byte count is
   charged to the walk's free-space check. Production uses wimlib;
   tests inject a tiny fake so neither branch needs a 4 GiB WIM.
   Files that already fit are never split (`needs_split` is strict
   about the limit), and non-FAT32 paths are untouched.
3. **Hard-coded amd64.** Neither the plan nor the protobuf carries an
   image architecture, so WUE rendering in both `to_go::install`
   (Windows To Go) and `apply_windows_customization` (standard
   install) passed the literal `"amd64"`, and `boot_files.rs` always
   wrote `EFI/Boot/BOOTX64.EFI`. The new `windows::arch::WindowsArch`
   derives the architecture from the image's own firmware loader
   file — `BOOTX64.EFI`, `BOOTAA64.EFI` or `BOOTIA32.EFI` in
   `EFI/Boot`, any ASCII case — through one matcher shared by a
   `Source` adapter (`from_source`, used by the copy arm) and a
   filesystem-tree adapter (`from_tree`, used by the To Go arm and
   boot-file placement). It supplies `wue_arch()` (WUE understands
   only amd64 and arm64, so x86 renders amd64 there) and
   `firmware_loader_name()`. When no loader is found, amd64 is now
   an *explicit fallback*, documented in code and docs rather than
   an assumption; existing synthetic fixtures therefore keep their
   behaviour.
4. **Case-mismatched EFI/BOOT.** `replace_with_ex_loader` looked up
   `efi/boot/bootx64.efi` by literal spelling, while boot-file
   placement writes `EFI/Boot/BOOTX64.EFI`. On a case-sensitive tree
   these are different files, so the CA-2023 swap could create a
   second loader that firmware never reads. The three `_EX`
   candidates keep their original order but are resolved through
   `find_case_insensitive`, which matches existing components
   ASCII-case-insensitively, backtracks over case-variant siblings
   in favour of the branch where more of the path exists, and never
   follows a symlink. The destination is the existing fallback
   loader (architecture-correct name) in its original spelling; if
   there is none, the historical lowercase `efi/boot/bootx64.efi`
   spelling (or its arm64/ia32 counterpart) is created.
5. **Reserved Windows device names.** `wue::validate_username`
   rejected eight reserved names but not the serial/parallel ports
   or console aliases. It now also refuses `COM1`..`COM9`,
   `LPT1`..`LPT9`, `CONIN$` and `CONOUT$`, case-insensitively, with
   the numbered names generated by a `1..=9` range so the set cannot
   drift. Near misses (`COM0`, `COM10`, `LPTA`) remain accepted; the
   error shape is unchanged.

Trade-offs and honest limits: detection is by loader *file name*,
not a PE/COFF machine-field read — the copy source exposes only
chunked reads, so the extra header reader was not justified, and a
medium that renames its loader falls back to amd64. The pre-split
materialises up to 4 GiB or more in the system temp directory before
writing the parts, so the host needs that much scratch space; the
capacity pre-flight refuses when the mount cannot hold the source
size. Split parts are written before the walk, so a cancelled or
failed copy leaves them on the target (the copy was never
transactional); `split_for_fat32`'s own cleanup covers failures
*within* the split. No real Windows image or real FAT32 mount was
used for this slice: every path, architecture and split test uses a
synthetic tree or an injected splitter, with wimlib's existing
real-WIM tests covering the split primitive itself. Full details are
in `docs/handoffs/HANDOFF-S40-slice-6.md`.

### Slice 7/12 — graceful symlink fallback on filesystems without symlink support

`DestDir::replace_symlink` removed any file already in the slot and
called `std::os::unix::fs::symlink(target, path)`, mapping every
failure to `CoreError::io`. The copy walk treated a link whose target
resolves strictly inside the tree as recreated unconditionally, so a
single in-tree link aborted the whole copy when the destination was
FAT32 or exFAT — filesystems with no representation for a symlink.
Those systems reject `symlink(2)` with `EPERM` (the usual case),
`EOPNOTSUPP`/`ENOTSUP`, or `ENOSYS`, depending on driver and kernel.

`dest.rs` now classifies by raw errno with
`symlink_unsupported(&io::Error)` (`pub(crate)` — no new public
surface). Those three values are the set kernel/filesystem drivers
use for "this filesystem cannot store a link"; anything else — an
unrelated `EACCES`, a full disk, an error with no raw code — keeps its
original `CoreError::Io` and still fails the walk. (A directory in the
way is rejected before the syscall.) `EPERM`, `EOPNOTSUPP` (equal to
`ENOTSUP` on Linux) and `ENOSYS` are named local `i32` constants,
following the crate's no-`libc` discipline already used by
`pipeline/write.rs`'s `EIO`/`ENOSPC`. `replace_symlink`'s `Result<()>`
contract is unchanged.

The walk's `strict_link_inside` arm now inspects a failed
`replace_symlink`: when the error is classified as unsupported it
warns once naming the link ("the target filesystem cannot store
symlinks; copying it as a regular file instead") and takes the same
dereference-and-copy path already used for outside/dangling links.
That body moved into one private `Copier::copy_link_as_file` helper —
replacement, streaming, file/byte counts and best-effort link
metadata — so the two arms cannot drift. Because `replace_symlink`
removes the old file *before* the failed syscall, the fallback's
`replace_file` finds an empty slot and leaves exactly one regular
file under the link's own name; a test puts a stale file in that slot
and checks both the resulting bytes and the absence of a second
entry. Genuine failures still return the original error with no
substituted file and no warning.

Test seam: a `#[cfg(test)]` thread-local in `dest.rs`
(`test_seam::with_symlink_error`) makes `symlink(2)` report a chosen
raw errno for one test thread and clears it on scope exit, including
a panic. It injects at the syscall rather than through `DestDir`, so
`walk` still opens its own destination and production code gains no
field or parameter. Coverage: all three errnos end-to-end, the
classifier's true and false cases, metadata on the dereferenced file,
pre-existing-file replacement, fail-closed `EACCES`, and the
unchanged symlink-supporting path (a direct `dest.rs` test and the
existing `inside_link_recreated_as_link` walk test).

Honest limit: the sizing pass measures an inside link as costing zero
bytes because it expects to recreate it. When the destination cannot
store links, the fallback writes the target's bytes anyway, so the
meter's `done` can finish above its pre-computed `total` (the summary
counts both files correctly). Sizing cannot know the target
filesystem at measure time; correcting the meter would need a second
pass or a filesystem-capability input the copier does not have. No
real FAT32/exFAT mount was used — the errnos are injected through the
seam. Full details in `docs/handoffs/HANDOFF-S40-slice-7.md`.

### Slice 8/12 — Linux mount/watch/wipe correctness fixes

This slice repaired eight related platform bugs found in the S40 audit.
They share one theme: a syscall identity must be the *kernel's* value,
never a display-sanitised copy, a different thread's view, or a guessed
spelling — and every wait must be bounded and cancellable.

1. **Raw mountpoint identity.** `MountEntry` gained `mountpoint_raw`, the
   kernel path with only the four documented octal escapes (`\040`,
   `\011`, `\012`, `\134`) decoded and no `device_text` rewriting. The
   old single field was sanitised for display and then used as the
   `umount2` target, so a bind/stacked/escaped mount could be unmounted
   at a *different inode* or not at all. `mountpoint` (sanitised) remains
   the only field logged; `unmount_path()` returns `mountpoint_raw` for
   syscalls. A pure test proves a `\011` tab is decoded into the target
   while the log carries `?`.
2. **The calling thread's mount table.** `MountTable::read_thread_mountinfo`
   reads `/proc/thread-self/mountinfo` first and falls back to
   `/proc/self/mountinfo` *only* when the thread-specific file is absent
   (`NotFound`/`NotADirectory`). `/proc/self` names the thread-group
   leader; a helper worker that unshared its namespace could otherwise
   release mounts in the wrong namespace. An existing-but-corrupt
   thread table is never hidden by the fallback. Both paths are
   injectable. The adapter's busy-open stale-mount release and the
   copy-mount pre-release both use this reader.
3. **One deepest-first unmount order, including stacked mounts.**
   `unmount_order` is the shared policy: deduplicate by exact kernel
   path, then sort by boundary-aware component depth descending, byte
   length descending, lexicographic. Every host-unmount path — the
   D-Bus helper (`furus-helper::unmount`), the adapter's stale-mount
   release, and the copy-mount pre-release — now calls it, so a path
   mounted twice is released once and a child is always released before
   its parent. The helper's protection check and logs use the sanitised
   twin while the syscall still names the raw path.
4. **Btrfs subvolume / alternate mount-source matching.** The adapter's
   stale-mount sweep used to trust the mount source string. A new
   fail-closed `kernel_device_name` resolves `/dev/<plain>`,
   `/dev/disk/by-*` (canonicalised and confined under an injectable
   `/dev` root), and btrfs' anonymous-superblock `0:N` spelling through
   the `/dev/block/<major>:N` alias to one plain device name. For `0:N`
   the mount's own `(0, N)` device number cannot name an alias, so the
   busy-open path reads the target disk's real devnum from its sysfs
   `dev` attribute and passes it into the resolver; its real major plus
   the source's minor select the alias. When sysfs has no devnum the
   mount is left alone. `LABEL=…`, nested paths, escaping symlinks and
   unparseable forms resolve to `None` and are left alone — a wrong
   guess here would unmount an unrelated filesystem. A multi-device
   btrfs whose backing device is not on this disk cannot be proven from
   the mount table; only a matching `/dev/block` alias is acted on. A
`0:N` whose minor is an anonymous superblock number is therefore left
in place only when no `/dev/block/<real major>:N` alias exists: if that
number coincides with a real partition minor on the target disk the
alias resolves and the mount is unmounted — a coincidental collision,
not a proven match.
5. **Unpredictable, private mount directories.** `fresh_mount_dir_in`
   creates the copy-mount directory with a fresh v4 uuid suffix and
   `DirBuilder::mode(0o700)` (`create`, never `create_dir_all`),
   retrying collisions within a bounded attempt budget. A predictable
   shared directory could be pre-created or watched by another user;
   `0o700` keeps other users out even if the name is known.
6. **Wait for the kernel device node after a partition table rewrite.**
   `wait_for_partition_device` polls for `/dev/<part>` with a bounded
   timeout and an injected cancellation probe, reporting a clear error
   naming the missing node. The adapter uses it for the target partition
   and ESP before formatting. Its cancellation probe is the new pure
   `signal::sigint_cancelled` atomic bit (no handler install), so a
   Ctrl-C during the wait is honoured.
7. **`p<N>` partition numbers.** `sysfs::partition_number` now parses
   both legacy (`sdb1`) and `p`-suffixed (`nvme0n1p1`, `mmcblk0p1`,
   `loop0p1`) kernel spellings, and sibling enumeration assigns the
   number to those partitions too. Previously they were reported
   without a number, breaking partition targeting on NVMe/mmc/loop
   devices.
8. **`NETLINK_KOBJECT_UEVENT` replaces sysfs inotify.** The old watcher
   attached inotify watches to `<sysfs>/class/block` and every device
   directory. sysfs is generated, so inotify reported attribute
   rewrites as CREATE/ATTRIB/MODIFY noise and could not be recursive;
   keeping the watch set in sync needed a re-attach on every scan. The
   new watcher subscribes to the kernel's own uevent multicast stream
   with one `NETLINK_KOBJECT_UEVENT` datagram socket (rustix `socket_with`
   + `bind` + `SocketAddrNetlink`; no `libc` shim, no unsafe site).
   `parse_uevent` is a pure seam that maps one datagram to `Add`/`Remove`/
   `Change` only for `SUBSYSTEM=block`, returning `None` for other
   subsystems, bad UTF-8, missing terminators or a truncated buffer.
   `drain` calls rustix `recv` with `RecvFlags::TRUNC` so the second
   return value is the real wire length; a datagram with fewer bytes
   copied than wire bytes was clipped and is ignored. Without `TRUNC`
   both values are always equal and the original truncation guard
   discarded every well-formed uevent, so the fast path never fired.
   A regression test sends real bytes through a datagram socket into
   `drain` rather than calling `parse_uevent` directly.
   `wait` is bounded by the caller's timeout, slices its poll so a
   cancellation probe is prompt, and fails closed on unexpected
   poll/recv/discovery errors. Hosts that deny the socket degrade to the
   existing 2 s snapshot poll.

Honest limits: no real block devices, root privileges or netlink socket
were used in tests — datagrams, mount tables, sysfs trees and `/dev`
fixtures are injected. A `UnixDatagram` pair now drives real bytes
through `recv` into `drain`, but the netlink socket open/bind and live
multicast reception are **not** exercised; `RecvFlags::TRUNC` is
verified only on that datagram socket. On a host where
`NETLINK_KOBJECT_UEVENT` needs privileges, the watcher silently uses
the slow poll fallback (`uses_poll_fallback()` reports it). The btrfs
`0:N` wiring is verified through a fixture sysfs `dev` attribute and a
scratch `/dev/block` alias, not against real btrfs hardware; an
anonymous source whose `N` does not name a real block alias remains
unmatched, but if `N` coincides with a real partition minor on the
target disk the alias does exist and the mount is unmounted — a
coincidental collision, not a proven identification. Full record:
`docs/handoffs/HANDOFF-S40-slice-8.md`.

### Slice 9/12 — helper session, image, plan and claim hardening

Five independent helper-side fixes, all behind the same rule: a
privileged helper must base a decision on the *kernel object it will
use*, never on a pathname or pid text it merely looked at earlier.

1. **Race-free single-session lock.** `claim_lock` used `create_new` on
   root/`.lock`, read a pid, and — when the pid looked dead — unlinked
   that path and retried. A second helper could therefore unlink the
   inode a live process still held and create a fresh inode of its own,
   so both helpers believed they owned the lock. `session.rs` now opens
   the path **once** (`O_WRONLY|O_CREAT|O_CLOEXEC|O_NOFOLLOW`, mode 0600)
   and holds an exclusive `flock` on that single fd for the whole run;
   `Session` owns the fd and closes it on drop. A second non-blocking
   `flock` fails with code `"busy"`; the pid text is only a human hint,
   never the authority. When a holder dies the kernel drops its flock
   and the next claimant overwrites the stale pid **in place** on the
   same inode. Nothing unlinks `.lock`, neither on claim, in `sweep`,
   nor on drop: unlinking a path another process holds a flock on is
   exactly the race being removed. `O_NOFOLLOW` also stops a planted
   symlink from redirecting the pid write. Trade-off: the lock file is
   now a persistent on-disk artifact after a run (the session directory
   is still removed); tests assert the inode survives and is reclaimable.
   Deterministic serialization tests use two acquisitions on one fd,
   no sleeps or subprocesses.
2. **Image TOCTOU / `msdos_dir`.** `check_image` used `fs::metadata`,
   which follows symlinks, and the digest phase reopened the path
   separately, so a link swapped between the two could redirect the
   privileged read. Both phases now use one `open_image` helper with
   `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`; the fast facts come from `fstat` on
   that fd, and the digest hashes the same fd through a cancellable
   progress-reading adapter over `furus_core::hash::hash_reader`. A
   symlink at the plan path is refused by the kernel at open time in
   both phases with `image_unreadable`. The MS-DOS directory rules in
   `check_steps` were *extended* (not duplicated): a hand-built plan
   must supply an absolute path, with no `..` component and no symlink
   anywhere in the existing ancestor chain (each prefix is checked
   with `symlink_metadata`, never canonicalised). Trade-off: a plan
   whose `msdos_dir` is relative is now refused even if a caller would
   have resolved it against the helper's cwd — fail closed is the
   required behaviour for a root reader.
3. **`Mkfs.filesystem` consistency.** The CLI pre-flight rejects a
   step that formats a filesystem different from `options.filesystem`,
   but a hand-built plan could bypass it and name one step while the
   rest of the plan described another. `check_steps` now repeats the
   check helper-side, refusing with `invalid_step` and a message naming
   both values. Existing bootloader-pairing tests were updated to
   keep the mkfs step consistent with the options they mutate, so each
   rule remains tested in isolation.
4. **D-Bus plan cap and claim release.** The D-Bus `Execute` method
   hands the helper an owned `String` before any helper code runs; it
   was parsed without a size limit, unlike the CLI's 1 MiB file
   pre-flight. `Registry::execute` now calls `check_plan_size` before
   claiming the slot or parsing, reusing `validate::MAX_PLAN_BYTES`
   (1,048,576 bytes) and returning `invalid_plan` for oversized input.
   On `Opening::Failed` (and on a disconnected worker channel),
   `execute` also releases the busy claim explicitly instead of relying
   on the worker's `ClaimGuard` dropping at an arbitrary later time —
   a failed open could otherwise look `Busy` to a caller that arrived
   in between. Trade-off: a check on string length cannot undo the
   transport's own allocation; it does prevent the large `Plan` parse
   and the wedged slot.
5. **Dead `Action::Serve(RunArgs)`.** `serve()` takes no arguments and
   `main` ignored the payload; `parse` constructed a bogus empty
   `RunArgs{plan: "", progress: false}` only to satisfy the variant.
   The variant is now a unit `Action::Serve`. `RunArgs` itself stays —
   it is the real payload of `Action::Run` and of `run(&RunArgs)`.

Honest limits: the `flock` tests exercise two claims from one process
on a scratch inode; they prove serialization and in-place reclaim but
not cross-process behavior (Linux flock is associated with the open
file description, so separate `open()` calls in one process do contend).
`O_NOFOLLOW` is verified with a planted symlink, not with an attacker
swapping a live image mid-hash; the bytes of a regular file can still
change between digest and S17's write, which remains the open PLAN §6
"pass the image as an fd" obligation. The D-Bus cap is checked after
zbus has materialised the `String`, so it bounds helper-side parsing,
not the transport's own buffering. No system bus, polkit daemon,
privileged device or real block node was used in tests: everything is
a fixture. Full record: `docs/handoffs/HANDOFF-S40-slice-9.md`.

### Slice 10/12 — O_DIRECT tail, bounce zeroing, aligned I/O buffer and device data ranges

Four independent fixes in the `furus-linux` write adapter, all behind
one invariant: **a direct fd may only see aligned geometry, and its
last byte is the device's declared extent — never a block rounded up
past it.**

1. **The final partial block is now handled, not delegated.** The
   pre-slice `direct_write_all_at`/`direct_read_at`/`direct_write_cancellable`
   sent any request whose end equalled or exceeded the device extent
   straight to the sink. On a 512e disk whose byte size is not a
   4096 multiple, the bounce's read-modify-write asked for a full
   4096-byte block that ran past `Sink::size()` and failed (or, on a
   sink without bounds checks, wrote past the medium). The three
   bounce helpers now clamp each final block to `min(block_start +
   bounce_len, sink.size())` and route it through the new
   [`Sink::read_tail_at`/`write_tail_at`] capability: those keep the
   window check but drop only the conservative 4096 gate, because the
   kernel's real O_DIRECT rule is the *logical sector size*. On
   `BlockDevice` a `check_tail` guard verifies sector-multiple offset
   and length before the syscall; the buffer still comes from an
   `AlignedBuf` window, so its address stays aligned. Every edge block
   reads the whole valid window before overlaying caller bytes, so
   no uninitialised bounce remainder and no neighbour byte can reach
   the device. Tests cover aligned total lengths, a 512-byte final
   block, and a write straddling the boundary into the tail, plus a
   cancellable bulk write that proves the surrounding sectors survive.
2. **`zero_range` bounces through the same aligned window.** The old
   `SinkTarget::zero_range` delegated unconditionally; on a direct
   sink that means a `BLKZEROOUT` ioctl or a fallback whose last piece
   can be a non-block-multiple length, which the kernel rejects. It
   now bounces on direct sinks through a 256 KiB zero-filled
   `AlignedBuf`: full interior blocks get all-zero aligned writes,
   edge and final partial blocks get a read-modify-write so only the
   requested bytes become zero. Length 0, an overflowing window and
   an out-of-bounds window still delegate to the sink for its
   canonical error. Tests assert the exact bytes before, inside and
   after a short range, a range ending at the tail, and a range
   spanning several 256 KiB buffers on a 512 KiB+ fixture.
3. **The bulk I/O buffer is 4096-aligned and exactly 256 KiB.**
   `AlignedBuf::IO_BUFFER_LEN = 256 * 1024` (64 × alignment) and
   `AlignedBuf::io_buffer()` build the writer's canonical direct-I/O
   window from the existing safe over-allocated-`Vec` strategy — no
   `alloc::alloc`, no `posix_memalign`, no unsafe site. The canonical
   buffer is now what `direct_write_cancellable` uses, so a whole
   256 KiB image chunk crosses to the kernel in one aligned request
   instead of being chopped into 4096-byte read-modify-writes. The
   alignment matters because the kernel checks the *address* at the
   syscall, long after the device was claimed: a heap `Vec` would be
   refused with `EINVAL`. A test pins pointer modulo 4096, the exact
   256 KiB length, its block/sector divisibility, and the 512-byte
   alignment of the tail window.
4. **`DeviceOpener` data ranges are exact and the trait conflict is
   explicit.** A pure `device_data_ranges(layout, table, sector,
   size)` helper derives the one writable `(byte offset, byte len)`
   window from the same `data_window` planner call `Mkpart` stamps
   and `Shared::partition_volume` formats, so MBR/GPT reserved
   areas, the ESP and the MSR are excluded by construction — never by
   a second hand-written formula. It returns an empty map for a
   zero-size device, refuses zero-length and unplannable geometries,
   and re-checks `offset + len` against the device extent with
   checked arithmetic. `DeviceOpener::writable_data_ranges()` is an
   **inherent** method (geometry, in bytes). The `Opener::data_ranges`
   trait method is different: its `path` names the *image file* and
   `furus_core::pipeline::write::raw::check_ranges` validates the
   answer against `plan.image.size_bytes`. Returning device partition
   windows from that trait method would zero the wrong bytes or
   refuse every valid image, so the impl delegates to
   `data_ranges_of_file(path)` exactly as the file seam does. This
   distinction is documented in the code and must not be "fixed" by
   collapsing the two. Table-driven tests pin exact byte windows for
   MBR/GPT layouts (including 4096-byte sectors and the
   Windows-to-go ESP+MSR floor), zero-size, sub-sector, boundary,
   unsupported-pair and `u64::MAX` geometries, plus an opener test
   proving the inherent answer is device geometry while the trait
   answer is the image's hole map.

Honest limits: no real block device, loop node or root privileges were
used in tests. The alignment rule is exercised against a hand-built
`BlockDevice` over a scratch regular file with its `direct` flag forced
on (the syscalls are plain positional file I/O) and against a RAM
direct sink that refuses unaligned geometry like the kernel does.
That double models the conservative 4096 rule and a 512e tail
exception; it cannot prove a specific driver's O_DIRECT behaviour,
`BLKZEROOUT` support, or that a real filesystem accepts the tail
request. Sparse hole queries are filesystem-dependent, so the image
tests accept `None` where `SEEK_DATA`/`SEEK_HOLE` is unsupported.
No unsafe site was added. Full record:
`docs/handoffs/HANDOFF-S40-slice-10.md`.

### Slice 11/12 — persistence layout, filesystem sizing, badblocks and cancellable decompression

Four audit groups, all in `furus-core` except the two group-D findings
that needed no code change (explained below). The common theme is that
a plan's *options* must reach the bytes on the medium, and a long
operation must stay interruptible at every wait point.

1. **`options.persistence` now reaches the partition table, and the
   impossible combinations fail closed.** `steps()` stamps
   `Step::Mkpart.layout` with
   `BootloaderOpt::layout_with_persistence(options.persistence)`, so a
   true value reserves the 256 MiB ext4 tail on the disk itself — the
   executor derives the data window and the partition node from that
   same layout — instead of merely recording the flag in `plan.options`
   for the UI. `layout_with_persistence` only upgrades a plain
   `Layout::Single`; `uefi-ntfs` and `windows` already own an ESP (and
   an MSR), so `build` refuses persistence there with `PlanError::Usage`
   rather than silently planning a table with no tail. The harder
   case is the FAT32-only DOS family: `Layout::Persistence` used to pin
   **both** partitions to `DataType::Linux` (`0x83`), so a
   persistence-enabled FreeDOS/Kolibri/MS-DOS plan would stamp its
   FAT32 data partition as Linux, which those loaders cannot read. The
   fix keeps the caller's `data_type` for the data partition and pins
   only the ext4 tail to Linux; `build` additionally refuses
   persistence with `Freedos`/`Kolibri`/`MsDos`, because an ext4 tail is
   useless to them and accepting it would hide a broken request. The
   trade-off is deliberate: persistence remains available for Linux
   live media (its intended use), a FAT32 data partition under a
   Linux loader stays `0x0c`, and a request that cannot be honoured
   honestly is refused up front. Tests pin both partitions' MBR/GPT
   types for FAT32/Linux/exFAT data, the reserved tail's size and the
   data partition paying for it, and each refusal (including that the
   same bootloader without persistence still seals).
2. **Filesystem sizing honours the caller's explicit sizes.**
   `fs::fat32::geometry_with_cluster_bytes(total, sector, Option<u32>)`
   replaces the volume-derived tier only when a size is supplied. The
   explicit value must be a power of two within `512..=65536` and a
   whole number of the volume's sectors — the BPB stores
   `sectors_per_cluster`, never a byte count, so a partial sector would
   have to be silently rounded. Every other refusal (sector sizes, the
   2 TiB ceiling, the FAT32 cluster-count law) is shared with the tier
   path, so an explicit size cannot bypass the invariants.
   `format_with_cluster_bytes` is the matching wrapper; validation
   happens before any byte is written, so an illegal request leaves the
   volume untouched. `pipeline::mkfs` passes the step's
   `--cluster-bytes` into the native FAT32 arm as it already did for
   exFAT/NTFS/UDF. For UDF, the device-logical → `mkudffs` block choice
   moves into the pure `BlockSize::for_logical_block_size` mapping
   (512 → 512; 2048/4096 → 2048; everything else refused naming the
   value) so mkfs can pin it in a test without opening a device. Tests
   cover tier replacement, 4Kn media, both inclusive bounds, and each
   refusal fragment.
3. **Bad-blocks passes are separated and defects are counted once.**
   Each pattern now runs as a full write pass, an explicit `flush`
   barrier, then a full read-and-compare pass; comparing before the
   write cache drains would call healthy sectors bad (or hide real
   ones). `BadReport::record` merges overlapping and adjacent ranges
   across passes and adds only bytes not already covered, so the same
   bad sector under two patterns is one defect, not two. A recording
   target pins the exact `write, flush, read` sequence for all four
   patterns; injected seams prove a defect seen in two passes reports
   one 512-byte range, and the pre-existing multi-range merge test
   still passes.
4. **Decompression stays cancellable inside a stdout wait.** The
   former `ToolStream` pulled stdout with a blocking `read`; a tool
   that slept without producing a byte could not be cancelled at all,
   and the child was left alive. Stdout is now drained by a bounded
   channel reader and `read_cancellable` checks the flag before each
   `recv_timeout(10 ms)` wait, killing and reaping the child on a set
   flag. Crucially, `pipeline::write::Source::fill` passes the real
   `pump` cancellation flag into every pull — the never-cancelled
   `read()` remains only for tests and callers with no signal — so the
   capability is reachable from a real write, not just unit-tested. A
   tool stalled on stdout is cancelled from inside the pull and
   reported as `CoreError::Cancelled` with no orphan.

**Group D findings that needed no code change (recorded, not skipped).**
`fs::tool.rs` needs no trusted-path constants or shell quoting: every
family builds a `std::process::Command` from a `PathBuf` plus separate
argv (`Command::new(candidate).arg(flag)`, never a shell and never a
`PATH` mutation), so there is no shell-metacharacter surface to quote
and no single trusted path to pin — tool discovery from `PATH` is the
documented design. `furus-helper/src/process.rs` is already
cancellable and zombie-free (process-group kill, wait, drain, join);
its module-level `#![allow(dead_code)]` is *justified*, not accidental:
the whole supervised-process seam is complete but only wired by the
writing executor, and the comment says to remove the allow when that
consumer arrives. Both decisions are documented rather than left as
silent non-changes.

Honest limits: no hardware, block device, loop node or root privileges
were used. The FAT32/UDF/badblocks/persistence proofs are RAM/regular-
file fixtures and synthetic seams, so they pin geometry, type bytes and
pass ordering but cannot prove a real loader accepts the partition type
or that a real device's write cache needs the flush. The cancellation
test uses a synthetic silent tool under `sh -c 'exec sleep 30'`, not a
real decompressor under a stalled kernel pipe. No unsafe site was
added. Full record: `docs/handoffs/HANDOFF-S40-slice-11.md`.

### Slice 12/12 — GUI IPC cancellation, mount facts, picker Cancel, clipboard reaping

Five audit fixes, all in `furus-gui`, all verifyable without root, a display,
a bus or a real device. This is the final S40 slice; the tree is left
uncommitted for the reviewer (coder never commits).

1. **Cancel reaches pkexec while it is still waiting for polkit.** The GUI's
   `CancelBridge` now owns an `early_cancel: Arc<AtomicBool>` alongside its
   one-shot latch. `CancelBridge::request()` sets the flag before the latch,
   so a Cancel pressed while `start` blocks on authorization reaches the
   transport even though no `CancelHandle` exists yet. `open_helper_with_cancel`
   shares the flag with both the preferred and the fallback pkexec transport;
   D-Bus needs no flag (its `start` does not wait on polkit).
   `PkexecTransport::first_message` now polls in `CANCEL_POLL = 20 ms` slices
   against the 120 s budget and returns `FirstMessage::Cancelled`, `TimedOut`
   or `Ready`. Both abnormal outcomes share one `abort_start`: kill, reap and
   join the helper and remove the temporary plan. The timeout path therefore
   gains the same complete cleanup as cancellation.
2. **D-Bus sessions fail closed when their owner disappears.** The client
   subscribes to `NameOwnerChanged` on the system bus before calling
   `Execute`, and takes the session owner from the `Execute` reply's sender
   (a `GetNameOwner` pre-call fails `NameHasNoOwner` for bus-activated
   services and wrongly forced the pkexec fallback). The helper signal stream
   and the owner stream are polled together in one `zbus::block_on`. The pure
   `owner_change_ends(name, old, new, session_owner)` returns true only for
   this helper's name whose *old* owner is the answering connection and whose
   new owner differs: a release or replacement emits a transport error and
   ends the iterator, while activation (empty old owner) and re-announcement
   of the same owner stay benign. A malformed signal also fails closed.
3. **`mount_summary` handles every partition naming scheme and decodes kernel
   escapes.** `mount_source_matches` accepts `p<N>` suffixes (`nvme0n1p1`,
   `mmcblk0p1`, `loop0p1`) as well as plain digits (`sdb1`), and refuses a
   bare-digit match when the disk name already ends in a digit so that
   `nvme0n2` is not mistaken for a partition of `nvme0n1`.
   `unescape_mount_field` decodes `\040` and `\134` (space and backslash)
   while leaving `\011`/`\012` and unknown escapes verbatim: the summary is a
   one-line UI status, so it must not receive control characters. The pure
   `mount_summary_from_table` seam is what the tests drive; the public
   function still reads `/proc/self/mounts` and reports "mount state unknown"
   when the read fails. *Handover discrepancy:* this fix was reported as
   already landed, but inspection of the tree showed the original digit-only,
   unescaped implementation. It was implemented here so the slice is complete.
4. **zenity/kdialog Cancel is no longer reported as a failure.** The legacy
   fallback used to treat every non-success exit as "no picker found", which
   put a misleading note in the status line after the user dismissed the
   dialog. The pure `classify_legacy_output(exit_code, stdout)` maps exit 0
   plus a non-empty path to `Selected`, exit 1 plus empty/whitespace stdout to
   a terminal `Cancelled`, and everything else (signal kill, other codes,
   empty success) to `Retry` for the next helper — the same rule the portal
   path already uses for its response code 1.
5. **The clipboard helper child is always reaped.** `ReapOnDrop<C>` owns the
   spawned `Child` from the instant it exists; on `Drop` it kills the process
   best-effort and then waits. This covers the formerly leaking paths: a
   failed stdin write, a failed waiter-thread spawn and a panic on that
   thread. The small `ReapableChild` seam exists only so the kill-then-wait
   guarantee is unit-testable without `waitpid` (the crate forbids unsafe).

**S40 remediation summary — 12 slices.** The original audit produced 25
findings plus 5 minor observations; the findings were fixed one at a time
through the coder → reviewer loop, with no publication authorized.

| # | Commit | What it fixed |
|---|--------|---------------|
| 1 | `34f73ea` | Release the whole-disk handle before the copy mount (`EBUSY`); short-circuit FreeDOS before image-tree setup. |
| 2 | `fbde481` | Fail-closed pre-flight gates for `furus write --plan`: size, semantics, digest, live device identity, safety verdict. |
| 3 | `52904e5` | Require libwim in CI/packages; validate image index; report intra-partition split progress. |
| 4 | `4feda95` | Refuse BIOS GRUB2/GRUB4DOS on GPT disks (MBR-only gate). |
| 5 | `d112ff1` | Registry `ri` subkey lists, `lh` hashes and case-insensitive key names. |
| 6 | `610059d` | Windows path hardening via a symlink-free ancestor chain; split oversized FAT32 WIMs; detect image architecture; reject reserved device names in usernames. |
| 7 | `9fc7445` | Fall back to copying symlinks as files on filesystems without symlink support, with an honest warning. |
| 8 | `39e2ee3` | Linux mount identity, one shared deepest-first unmount order, fail-closed source resolution, unpredictable copy-mount modes, bounded partition wait, `p<N>` partition numbers, uevent watch. |
| 9 | `9db427f` | Helper single-session `flock`, `O_NOFOLLOW` image open with digest, helper-side filesystem consistency, 1 MiB plan cap and claim cleanup. |
| 10 | `67b103d` | Clamp the O_DIRECT tail to the device extent, zero through an aligned bounce window, use a 4096-aligned `AlignedBuf`, expose planner-derived writable data ranges. |
| 11 | `1d766c5` | Stamp persistence into the partition table and refuse impossible layouts; validate explicit cluster/UDF block sizes; separate bad-blocks passes and merge defects; make decompression cancellable inside stdout waits. |
| 12 | uncommitted | pkexec early cancellation, D-Bus `NameOwnerChanged`, `mount_summary` partition naming/octal decoding, zenity Cancel classification, clipboard child reaping. Final docs and gates; awaits reviewer commit. |

Honest limits: the IPC proofs use stub executables and a fake D-Bus signal,
not a real polkit prompt or a bus-activated helper; the mount facts test a
synthetic mount table, not this host's live `/proc`. No device, root, display
or network was used. No unsafe site was added (the crate keeps
`#![forbid(unsafe_code)]`). All four gates are green: `cargo fmt --all --
--check`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace` (2141 passed / 0 failed / 29 ignored over 30 result
lines) and `git diff --check`. Final record:
`docs/handoffs/HANDOFF-S40.md`.

## S40 (Rufus 4.16 parity) — slice 1/9: embedded asset refresh

Upstream Rufus released 4.16.2445 while `assets/` was pinned to
4.15.2396. This slice brings the 86 embedded payloads and their pins up to
the 4.16 release. Read this section with zero prior context:

**What drifted.** A payload-by-payload comparison of the 4.15 and 4.16
resource trees showed that exactly 8 of the 86 payloads changed; the other
78 are byte-identical and were carried over untouched. The drifted eight,
with old → new sizes and the new SHA-256 now pinned in
`assets/manifest.json`:

| File | Bytes | SHA-256 (first 12) | Identity |
|---|---|---|---|
| `RCDATA_451.bin` | 42742 → 43239 | `5f3ec6f568fc` | GRUB 2.16 `core.img` (per the S40 4.16 decompiled analysis; blob is LZMA-compressed, no readable version) |
| `RCDATA_500.bin` | 1357987 → 1358485 | `a040a6ab6de3` | `rufus.loc`, it-IT + nb-NO updates |
| `RCDATA_701.bin` | 5477 → 5559 | `a5157d1af1d1` | DBX update, i386 |
| `RCDATA_702.bin` | 24053 → 17256 | `524c796ade42` | DBX update, x86-64 |
| `RCDATA_703.bin` | 8645 → 4071 | `a8e538f81ff9` | DBX update, ARM |
| `RCDATA_704.bin` | 4613 → 4344 | `a9469ad3f349` | DBX update, ARM64 |
| `DIALOG_101.bin` | 2286 → 2286 | `2ea54522f480` | title string `Rufus 4.16.2445` |
| `VERSION_1.bin` | 892 → 892 | `e3518cb5924b` | version string `4.16.2445` |

The reference 4.16 files were copied verbatim from the read-only
extraction used for the drift analysis; nothing under that reference
directory was modified.

**DBX architecture mapping.** The four 701–704 payloads were previously
catalogued as content-inferred "Microsoft UEFI KEK/DB signed certificate
bundles". The decompiled 4.16 code settles both their role and their
per-file architecture: `FUN_140031290` and `FUN_140044e80` select the
resource id as `700 + arch index` over the PE machine values
`{0x14c, 0x8664, 0x1c0, 0xaa64}`, giving 701 = i386, 702 = x86-64,
703 = ARM Thumb-2, 704 = ARM64. All four are
`EFI_VARIABLE_AUTHENTICATION_2` DBX (Secure Boot revocation database)
updates signed by "Microsoft Corporation KEK 2K CA 2023". The manifest
names/notes, `LICENSES.md`, and the new `Resource::Dbx*` enum variants all
carry this verified mapping; the old "KEK/DB certificate bundle" wording
was wrong and is removed.

**Why every consumed payload is now an enum variant.** Before this slice
only the 7 bootloader payloads were pinned in
`crates/furus-core/src/boot/mod.rs` (`Resource::ALL`, size + SHA-256 per
variant, verified at load time by `load_from`). Later slices must consume
the setup wrappers (503/504), the uefi-md5sum EFI applications
(601–604, 606, 607) and the DBX updates (701–704); pinning them now as
`Resource::SetupWrapper*`, `Resource::UefiMd5sum*` and `Resource::Dbx*`
variants means any load goes through `load_from`, which refuses a file
whose size or digest does not match the manifest. A later slice therefore
cannot load unverified bytes without first adding a variant — and adding
a variant updates `Resource::ALL` (19 entries), which the exhaustive
file-name and id tests plus the anti-drift load test force to stay in
lockstep with `assets/manifest.json`.

**What changed, file by file.** `assets/resources/`: 8 payloads replaced.
`assets/manifest.json`: `meta.description`/`meta.source_binary` now cite
`rufus-4.16.exe (4.16.2445)`; `bytes`/`sha256` updated for the 8;
`name`/`notes` corrected (451 is GRUB2 `core.img`, not "Grub4DOS grldr";
701–704 are DBX updates with their architecture); ordering and
`resource_count: 86` untouched. `crates/furus-core/src/boot/mod.rs`:
`Grub2CoreImg` re-pinned (43239 bytes, `5f3ec6f5…`), 12 new variants,
`ALL` grown 7 → 19, the two exhaustive tests now assert 19 file names and
ids. `assets/README.md` and `LICENSES.md` updated to the 4.16 baseline.

**Gate results (all exit 0).** `cargo fmt --all -- --check`;
`cargo clippy -p furus-core --all-targets -- -D warnings`;
`cargo test -p furus-core boot` (331 passed / 0 failed / 2 ignored in the
lib suite, integration suites green); `cargo xtask assets --check`
(86 entries, 86 files verified). No new crates, no `unsafe`, no
`.unwrap()`/`.expect()` added to production code, and nothing was
committed.

## S40 (Rufus 4.16 parity) — slice 2/9, part a: Windows To Go ingestion

`run_windows()` used to hand `ImageRef.path` straight to `Wim::open`, so
picking a Windows `.iso` failed: wimlib needs a WIM container, not an ISO.
The pipeline now resolves the applied edition payload through
`crates/furus-core/src/windows/install_source.rs`.

**Source resolution.** A standalone regular file whose kind is not `Iso`
keeps the old direct-open path; everything else goes through
`copy::source::open_image_source`, which already implements the S38
UDF-first / ISO9660-fallback policy. The resolver walks the marker lists
(`report::INSTALL_WIM_PATHS`, then `_ESD_`, then `_SWM_`) ASCII-case-
insensitively, skipping directories and symlinks, so `SOURCES/INSTALL.WIM`
and `sources/install.esd` both resolve.

**Why extraction.** wimlib can only open a host path, so the payload (or
every contiguous `installN.swm` part) is streamed into a private `0o700`
temp directory under canonical lowercase names (`install.wim`,
`install.esd`, `install.swm`, `install2.swm`, …): wimlib's split-WIM
sibling discovery matches the first part's name and must not depend on
the case the media stored, so every part is renamed to the canonical
spelling whatever the volume kept; a gap in the numbering is refused
naming the absent part. `windows::scratch::ScratchDir` is now shared
with the FAT32
split path in `pipeline/write.rs`: one RAII guard type, removed on
success, error and cancellation. Free space in the temp filesystem is
checked against the payload size before any copy, and the stream checks
cancellation per chunk, returning `CoreError::Cancelled` without leaving
bytes behind.

**Index precedence.** `Options::wim_image_index` (last field, serde
default, `PLAN_VERSION` unchanged) wins, then the WIM's own `boot_index`,
then `1`. Both `0` and `> image_count` refuse with an error naming the
requested index and the count; there is no silent clamp.

**Case-insensitive boot files.** `windows/boot_files.rs` resolves
`Fonts_EX`/`Fonts`, `PCAT`/`DVD/PCAT`, the `_EX` boot managers and
`boot.sdi` through `find_case_insensitive`, because NTFS mounted by
`ntfs3`/`ntfs-3g` on Linux exposes Windows media with whatever case the
media used. Candidate order and refusal wording are unchanged.

## S40 (Rufus 4.16 parity) — slice 3/9, parts a and b: Windows User Experience

Rufus 4.16 grew three Windows-customization controls that furus did not
have: a time-zone picker, a "quality of life" tweak bundle, and the
`SkuSiPolicy.p7b` copy. All three are appended **last** on
`WindowsCustomization` with `serde` defaults, so a plan written before
this slice re-serializes byte-identically and keeps its confirm hash;
`PLAN_VERSION` stays 6.

**Time zone.** `validate_windows_timezone` refuses empty values, values
longer than 128 characters, control characters, and the `< > & " '` set that
would break the answer file. Host detection is a three-step fall-through:
`TZ`, then the `zoneinfo/` suffix of `/etc/localtime`'s target, then the
first line of `/etc/timezone`. The parsing is split into the pure
`resolve_host_iana_zone(tz, localtime_target, etc_timezone)` because
`std::env::set_var` is `unsafe` in edition 2024 and this workspace denies
`unsafe`; the public `host_timezone_to_windows_name()` only gathers the
three real inputs and calls it. A relative symlink target is rejected,
and a target naming the `posix`/`right` subtree directory itself yields
`None` (a target *inside* it still resolves, because that is a real zone
file). The IANA-to-Windows table is static data generated from CLDR
`windowsZones.xml`: 142 Windows key names covering 447 distinct IANA
ids, each mentioned once — no crate, no runtime download (Decision A12).
When a zone is set, one `<TimeZone>` element is emitted under
`oobeSystem` → `Microsoft-Windows-Shell-Setup`; a zone carrying markup is
refused before rendering.

**BitLocker — deviation from the S40 brief, following the binary.**
The brief asked for
`reg add "HKLM\SYSTEM\CurrentControlSet\Control\BitLocker" /v
TCGSecurityActivationDisabled ...` in `specialize`. The decompiled
`0x140063ac0.c` does not contain that command: Rufus 4.16 emits
`<TCGSecurityActivationDisabled>1</TCGSecurityActivationDisabled>` inside
the `Microsoft-Windows-EnhancedStorage-Adm` component and
`<PreventDeviceEncryption>true</PreventDeviceEncryption>` inside
`Microsoft-Windows-SecureStartup-FilterDriver`, both under `oobeSystem`.
`wue.rs` follows the binary. The pre-existing `specialize`
`PreventDeviceEncryption` registry command is kept as well.

**Quality-of-life tweaks (`MSG_324`, option bit `0x1000`).** A 17-command
`FirstLogonCommands` block reproduces the 4.16 set, including the two
additions: the classic Windows 10 context menu CLSID
`{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}` and
`PreventDeviceMetadataFromNetwork=1`. Rufus gates the block on the raw
option mask; furus opens `Microsoft-Windows-Shell-Setup` whenever the
block or the time zone needs it, because emitting `FirstLogonCommands`
outside a component would be malformed XML. The behavioural difference is
that furus never writes an orphan block — the same commands, well formed.

**Local account.** The account commands are
`net user "<user>" /logonpasswordchg:yes` followed by
`net accounts /maxpwage:unlimited`, in Rufus's order. `validate_username`
now also refuses `%` and `&`: `cmd` expands `%VAR%` inside double quotes,
and `&` would terminate the command if a quote were ever lost. The `.`
inside a name stays allowed (S37).

**SkuSiPolicy (`MSG_323`, option bit `0x400`).** The `oobeSystem` command
`cmd /c mountvol S: /S && copy %WINDIR%\system32\SecureBootUpdates\SkuSiPolicy.p7b
S:\EFI\Microsoft\Boot && mountvol S: /D` is emitted with `&&` escaped as
`&amp;&amp;`.

**Pre-existing fix.** `RunSynchronousCommand` wrote `<CommandLine>`;
Unattend's schema requires `<Path>`. Slices 1–2 shipped the wrong element
name in tests that never asserted it; this slice fixes the element and
the counts that depended on it.

**CLI.** Four `plan`-only flags, matching every other `--win-*` flag:
`--win-timezone <WIN_TZ>`, `--win-match-timezone`, `--win-qol-tweaks`,
`--win-sku-si-policy`. An explicit timezone wins over the host match; a
host that cannot be mapped under `--win-match-timezone` is a usage error
naming the flag, and a bad explicit value is refused without echoing
control characters. The human summary gained `time-zone=`,
`qol-tweaks` and `sku-si-policy`.

**GUI.** `GuiState` captures `host_time_zone` next to `host_locale_tag`
when the image is Windows and clears it when analysis restarts. The WUE
modal gained a "Match host timezone" checkbox plus a time zone field
(disabled while matching, host placeholder shown), and checkboxes for the
QoL bundle and `SkuSiPolicy.p7b`. `WueForm::into_customization` follows
the locale precedent: match uses the captured name, otherwise the typed
value is trimmed and validated, empty means `None`, and an invalid value
reports inline instead of panicking. Both new toggles default to off and
the time zone to `None` because the Rufus 4.16 fresh-install default mask
(`_DAT_1401a39b8`) is `0x15`: bit `0x1000` and bit `0x400` are not set.

**Tests.** 20 new `wue` tests (validation, zone resolution, XML shape and
escaping, command exactness, QoL/one-drive/bitlocker gating), two helper
pre-flight tests, CLI parse/integration tests (including a spawned binary
with an injected `TZ`, because `set_var` is unavailable), and headless
GUI tests for the form. Host resolution is covered through the pure
resolver plus that spawned binary; the remaining gap is that no test
mounts a real `tzdata`-less system.

### slice 3/9 part c: setup wrapper

The third Rufus 4.16 customization effect is media-side data placement, not
answer-file content: when the TPM/Secure-Boot/RAM bypass is on,
`crates/furus-core/src/windows/setup_wrapper.rs` replaces the media's root
`setup.exe` with an embedded wrapper and neutralises
`sources/appraiserres.dll`, so an in-place upgrade started from the stick skips
the Windows 11 24H2 hardware checks. It is called from
`apply_windows_customization` (the same place as the answer file and the `_EX`
loader swap) only when `WindowsCustomization::bypass_tpm_secure_boot_ram` is
set.

**Three gates.** Standard Install is structural, not a runtime check: a
Windows To Go plan is planned as `BootloaderOpt::Windows`, which carries *no*
`Step::Write` (the bootloader applies the WIM itself), so
`apply_windows_customization` — reachable only from `run_copy` — never runs
there, matching upstream, which never applies the wrapper on the To Go path.
The remaining two gates run inside `setup_wrapper::apply_with`, in upstream's
order, and each returns `Ok(())` after one info/warn line without writing
anything:

1. The build of the applied tree (see below) is unknown or below **26000**
   (Windows 11 24H2). Upstream swaps `appraiserres.dll` unconditionally in the
   bypass path; the checks the wrapper defeats only exist from 26000 on, so
   below the floor there is nothing to bypass and no write is made.
2. The root `setup.exe` is absent (or not a regular file). Rufus reads the root
   file only, so an ISO keeping its installer under `sources/` gets no wrapper.
3. `WindowsArch::X86` — the image arch detected from the EFI loader, not a PE
   sniff of `setup.exe` — warns with upstream's wording and adds nothing.

`find_case_insensitive` and `refuse_symlink_chain` guard every path: a
symlinked component (leaf included) refuses with `InvalidInput` instead of
being followed, so a crafted image cannot redirect the rename or the write. A
`setup.dll` beside `setup.exe` (checked with `symlink_metadata`, so a symlink
counts as present and is never followed) means a previous run already renamed
the original: the flow reports "already applied" and returns, which is what
makes a second run idempotent — renaming again would layer the wrapper over
itself or lose the original.

**Why the build comes from the applied tree.** The write-time `ImageRef`
carries no Windows build, and adding one would bump `PLAN_VERSION` (still 6)
for data the applied tree already holds. `report::windows_build_at_path(root)`
is therefore the write-time counterpart of `classify_windows`' payload scan:
it resolves `INSTALL_WIM_PATHS` → `INSTALL_ESD_PATHS` → `INSTALL_SWM_PATHS`
(plain WIM first, then ESD, then the SWM set's first part) case-insensitively
under the mounted root, skips a symlinked candidate, and reuses the existing
`read_wim`/`first_version` parse through a new `WimFile::Path` variant — no
second WIM parser. An unknown build (no payload, or no `<WINDOWS><VERSION>`)
yields `None`, not an error, and the gate skips.

**Write order.** The original `setup.exe` is renamed to `setup.dll` *first*
(the reverse order would strand the original bytes with nowhere to go), then
the wrapper is written to a sibling temp name
(`.furus-setup-wrapper-<pid>`) and renamed over `setup.exe`. `rename` replaces
the directory entry and never follows a symlink at the destination, so the
write cannot be tricked into writing through a link. The payload is the pinned
`Resource::SetupWrapperX64` (503) or `Resource::SetupWrapperArm64` (504),
loaded through `furus_core::boot` (size and SHA-256 verified at load, never
raw bytes from the image); `apply_with` additionally refuses a payload whose
`resource()` is not the arch's own. Both the x64 and ARM64 tests assert the
written bytes' SHA-256 against `Resource::sha256()`.

**`appraiserres`.** `sources/appraiserres.dll` is renamed to
`appraiserres.bak` (an existing `.bak` is replaced, as upstream's
`MOVEFILE_REPLACE_EXISTING` does) and an empty `appraiserres.dll` placeholder
is created so setup does not extract its own. It runs last, only once the
wrapper path proceeded. An already-empty DLL is the applied state and is left
alone (renaming a 0-byte file over `.bak` would destroy the real DLL); an
absent DLL is reported and skipped rather than created, a documented
narrowing of upstream's unconditional placeholder.

## S40 (Rufus 4.16 parity) — slice 4/9, part a: offline Secure Boot audit

Rufus 4.16 warns, before it writes a stick, when an image's UEFI binaries are
either below the current Secure Boot SBAT revocation floor or listed in
Microsoft's revocation database (DBX). This slice adds the same two checks
offline, in `crates/furus-core/src/uefi_sb.rs`, and surfaces their findings on
`ImageReport.secure_boot_warnings` (appended **last**, with
`serde(default, skip_serializing_if = "Vec::is_empty")`, so an image with
nothing to say keeps its old JSON byte-for-byte). `PLAN_VERSION` is untouched:
the audit is read-only over an image, never part of a plan, and hangs off the
tree index `analyze` already builds in both the ISO and UDF branches.
`udf_wants_entries` gained an `.efi` marker so the UDF path pays for its one
entry walk when there is anything to audit.

### What the two checks are

- **SBAT** is the shim SBAT revocation convention: a `.sbat` PE section holds
  CSV rows `component,version,...`, and a component built below a pinned policy
  generation is one the 2023+ revocations already distrust. Rufus 4.16 pins an
  exact floor table (below); a row below its floor is a `sbat-below-minimum`
  finding.
- **DBX** is Microsoft's UEFI revocation database: sets of SHA-256 hashes of
  *images* (not certificates) firmware must refuse. The four pinned
  per-architecture update payloads that already ship in `assets/resources`
  (`RCDATA_701..704`, manifest ids 701–704) are parsed into hash sets, and each
  audited PE's Authenticode SHA-256 image hash is matched. A hit is a
  `revoked-dbx` finding.

Nothing is verified against a signature: this is a byte-level audit, not a
signature validator, and it never touches firmware or the network.

### The SBAT floor table and its two field semantics

The floor, as the Rufus 4.16 decompiled analysis pins it (`S40.md` §S40.4):

| `.sbat` component (case-insensitive) | compared CSV field | minimum | meaning |
| --- | --- | --- | --- |
| `sbat` | 3rd (`sbat,<generation>,<date>`) | `2025051000` | policy date |
| `shim` | 2nd | `4` | generation |
| `grub` | 2nd | `5` | generation |
| `grub.proxmox` | 2nd | `2` | generation |
| `BOOTMGRSECURITYVERSIONNUMBER` | 2nd | `0xB0000` (=720896) | security version |

The `sbat` row is special: its fields are `sbat,<generation>,<date>`, the
generation is always `1`, and the value the revocation policy compares is the
*date* in the third field. Every other row compares its own second field (a
generation, or for bootmgr the numeric security version). The dispatch is by
**component name** — `sbat_rows` selects the third field only when the
component is literally `sbat` — never by the shape or magnitude of the number.
So a `shim` whose generation happens to be `2025051000` is still compared as a
huge generation (and passes), and an `sbat` date written in `0x` hex still
parses (`sbat_version` accepts decimal or `0x`-prefixed hex). A component
absent from the `.sbat` is not a finding, an unknown component is ignored, and
a malformed row is skipped rather than failing the file; only the five floor
names can produce a finding.

*Provenance note:* the checked-in decompilation is **4.15**
(`example/decompiled/functions/0x1400446a0.c` for the scanner and
`0x140028430.c` for the floor parser), which embeds the earlier table with
`BOOTMGRSECURITYVERSIONNUMBER,0x70000` and reads the **second** column for
every row (the `sbat` floor there is therefore `1`). The `0xB0000` value and
the date-for-`sbat` rule above come from the 4.16 analysis recorded in
`S40.md` §S40.4; the 4.16 artifact is not checked into this repo. On a real
metadata-format `.sbat` section the `sbat` row's third field is a description
(e.g. `sbat,1,SBAT Version,...`), so it parses to `None` and is skipped — the
same inert outcome as flooring `sbat` at `1` — while the generation floors for
shim/grub/grub.proxmox/bootmgr match the real extended rows, whose second
column is the generation.

### The PE32/PE32+ parser and its bounds

`PeImage::parse` is the workspace's first PE parser and the only place PE
structure is read. It is strictly bounds-checked and never clamps: a bogus
range is an error (`unparsable-efi`), never a guess. Caps, all refused rather
than truncated:

- **1 MiB** `.sbat` section content — over that is `unparsable-efi`.
- **64** sections — a COFF `NumberOfSections` over 64 is refused (the PE spec
  allows 96; real EFI images use a handful).
- optional-header size in **96..=512**, and the security data-directory entry
  must fit inside it.
- **32 MiB** per file *and* 32 MiB of total reads per run — a larger file is
  never read at all.
- **64** audited EFI files per image — the run stops. The per-file and total
  caps share the same 32 MiB constant, as the Rufus analysis does.

Each section's `SizeOfRawData` at `PointerToRawData` must lie inside the file
(refused, never clamped), and the section table itself must fit.

### The Authenticode image hash and its exact exclusions

`authenticode_sha256` hashes the file in order except exactly three ranges:

1. the 4-byte `CheckSum` at optional-header offset **64**;
2. the 8-byte security data-directory entry (data-directory index 4) at
   `dir_base + 4*8`, where `dir_base` is `opt + 96` for PE32 (`0x10b`) and
   `opt + 112` for PE32+ (`0x20b`) — chosen from the optional-header magic;
3. the certificate table `[VirtualAddress, VirtualAddress+Size)`, only when
   `Size != 0`; the VA is a *file* offset (the PE/COFF special case for this
   directory).

If the certificate table would overlap the checksum field, the security entry
or any section's raw data, the hash refuses (`unparsable-efi`) rather than
producing an ambiguous digest.

### The DBX container layout and `EFI_CERT_SHA256_GUID`

The pinned `RCDATA_701..704` blobs are **not** PKCS#7-with-embedded-list. Each
is an `EFI_VARIABLE_AUTHENTICATION_2`: a 16-byte `EFI_TIME`, then a
`WIN_CERTIFICATE_UEFI_GUID` whose `dwLength` (u32 LE at **offset 16**) counts
the 8-byte `WIN_CERTIFICATE` header, the 16-byte `CertType` GUID and the PKCS#7
signature. The variable payload — one or more `EFI_SIGNATURE_LIST`s — starts at
**`16 + dwLength`**; `parse_dbx` reads exactly that offset and refuses a
`dwLength` that runs past the file. Verified against the four bundled assets,
which each consume to the last byte: **47 / 291 / 16 / 22** SHA-256 entries for
701 / 702 / 703 / 704.

Each `EFI_SIGNATURE_LIST` is a 16-byte `SignatureType` GUID,
`SignatureListSize` / `SignatureHeaderSize` / `SignatureSize` u32s, the list
header, then `SignatureSize`-strided `EFI_SIGNATURE_DATA` entries (a 16-byte
owner GUID plus the data). The parser keeps **only** `EFI_CERT_SHA256_GUID`
(`C1C41626-504C-4092-ACA9-41F936934328`; mixed-endian GUID bytes
`26 16 c4 c1 4c 50 92 40 ac a9 41 f9 36 93 43 28`) and only each entry's
32-byte hash (the owner GUID is dropped). `EFI_CERT_SHA1_GUID` lists
(`826CA512-CF10-4AC9-B187-BE01496631BD`) are ignored outright. Zero-size lists,
sizes that overrun the payload, a `SignatureSize` under 16 or one that does not
divide the list body, and a SHA-256 entry without a full 32-byte hash all refuse
with `InvalidInput`; no input panics (a test walks every prefix of a synthetic
blob).

### Architecture → DBX resource mapping

The PE COFF `Machine` picks the resource (the Rufus mapping): `0x14c` →
`DbxI386` (701), `0x8664` → `DbxX64` (702), `0x1c0` → `DbxArm` (703), `0xaa64` →
`DbxArm64` (704). Any other machine is checked against the **union** of all
four — an unknown architecture must never skip the revocation check just
because the database cannot be narrowed.

### The silent DBX-skip rule

`DbxDatabase::load` parses all four payloads up front. If **any** of them is
missing or refuses to parse, DBX matching is disabled for the whole run and no
finding is emitted: test environments without `assets/`, and installs whose
payload tree is damaged, analyse images without DBX findings instead of failing
or emitting spurious warnings. SBAT still runs when DBX is disabled. The
Authenticode hash is only computed when a DBX database loaded, so a hash refusal
cannot surface on a run that could not match anything anyway.

### No analysis abort

The audit is a pure function over an index and a read closure; it is not
`Result`-returning. Every per-file read refusal, short read, or parse failure
becomes exactly one `unparsable-efi` finding and the run continues. A PE with
no `.sbat` is not a finding (silence), and a `.efi` name that resolves through
the ISO/UDF reader is opened by its walked path (a leading `/` is accepted by
`split_path`; the UDF side resolves through the walk's entries). Findings are
sorted by `(path, code)` for stable output.

### Deliberate limitations

- **The four SHA-1 signer thumbprints Rufus ignores are not implemented.**
  Rufus additionally suppresses warnings for four known-bad vendor signing
  certificates (SHA-1 thumbprints). Doing that needs an X.509/PKCS#7 parser to
  read the signer certificate out of the Authenticode blob, and it would only
  ever *suppress* warnings, while DBX matches here are literal PE image hashes.
  It is left out rather than half-built.
- **No real vendor ISO was exercised.** The SBAT floor, the DBX parse and the
  Authenticode exclusions are proven against synthetic PEs and the real pinned
  DBX bytes; the four real assets parse to the counts above. A first
  end-to-end pass over a shipping Ubuntu/Windows ISO is still owed.

### slice 4/9 part b: surfacing the audit

Part a produced `ImageReport.secure_boot_warnings` but nothing consumed it
visibly. Part b surfaces the findings in both frontends with no core change
and no new crate, keeping the JSON contract exactly as part a shipped it.

- **CLI human mode (`crates/furus-cli`)**: after the existing `report:` line
  (in *both* human branches of `cmd_analyze` — the image-only path and the
  `--device` path), each finding prints as one line in the existing list
  style, `secure boot:  <path>: <detail>` — two spaces after the label,
  matching the device `warning:` loop. The list is rendered by the pure
  helper `output::secure_boot_lines`, capped at the first ten findings plus
  a trailing `secure boot:  ... and N more` line, so a capped hostile image
  (the audit caps at 64 `.efi` files) cannot flood a terminal.
- **CLI summary counter**: `output::report_summary` appends a final
  comma-joined entry `secure boot: N warning(s)` (singular `1 warning`)
  after the `boot <mode>` entry, only when the vec is non-empty. The one-line
  summary therefore stays the all-clear surface; an audited-clean image
  prints neither a counter nor any list line.
- **JSON unchanged**: `AnalyzeOutput` already serialises the whole report,
  and part a's `skip_serializing_if = "Vec::is_empty"` keeps a clean report
  byte-identical. A round-trip test on `ImageReport` serde asserts the key
  appears exactly when findings exist and deserialises back losslessly.
- **GUI (`crates/furus-gui/src/state.rs`)**: the headless pure helper
  `secure_boot_notice(&ImageReport) -> Option<String>` (module-private; the
  only caller is `analysis_summary`) returns `None` for a
  clean report and otherwise a compact block — head line
  `Secure Boot: N warning(s)`, then up to three `  <path>: <detail>` lines,
  then `  ... and N more` when truncated. Both the CLI list lines and the
  GUI notice route every finding's `path` and `detail` through the shared
  sanitiser `furus_core::text::device_text` (trim, then map every control
  or non-ASCII char to `?`), so image-derived control characters (an ESC
  sequence from a Joliet/UDF name, a newline from `.sbat` text) can never
  reach the terminal or the status block; `analysis_summary` appends it
  after the existing `Analyzed: …` line; because every status transition
  (`apply_image_metadata`, `update_image_digest_progress`,
  `apply_image_digest`) rebuilds the summary from the current report, a
  fresh analysis without findings clears the notice with no extra state.
- **Why no banner and no new colour**: the GUI has no banner element, and
  the established analogue for multi-line user information is the
  `status` text (`ui/main.slint`, `Text { wrap: word-wrap; }`), which the
  notice rides for free. Adding a `Text` row would have needed a new
  visibility property, and the instruction forbids introducing a new colour;
  the status-text route keeps the whole change in the headless view model.
- **Caps mirror the audit's honesty**: the 10-line CLI cap and the
  3-finding GUI cap are display budget, not truth — the full vec is always
  in `--json`, and both "N more" lines say the truncation happened rather
  than hiding it.

## S40 (Rufus 4.16 parity) — slice 5/9, part a: runtime media validation

Rufus 4.16 keeps a `md5sum.txt` record true across its media edits
(`UpdateMD5Sum`, upstream `src/hash.c`, decompiled `0x140045a90`) and — when
the user asks for validation — installs the pinned uefi-md5sum EFI loader as
the firmware fallback so the stick verifies itself on every boot. This slice
lands that pass over the copied tree, in
`crates/furus-core/src/pipeline/media_validation.rs` (the pipeline wiring:
`RunContext.runtime_validation` from `plan.options.runtime_validation`, the
copy step calling `media_validation::apply` after the customization pass while
the mount is still held, with the production payload seam
`&|r| crate::boot::load(r)`).

### Format and tolerant parsing

The record is the classic `md5sum` layout with Rufus's one extension — an
optional `# md5sum_totalbytes = 0x…` header whose value is the sum of the
sizes of the files the list references — all held by the pure format layer
`crates/furus-core/src/md5sum.rs` (renderer, tolerant parser, streaming
`md5_file_digest`). Parsing never fails a media: CRLF endings, blank lines,
comments, garbage lines, short or non-hex digests are skipped per line;
absolute paths, `..`/`.` components, backslashes and empty components are
rejected outright so a hostile ISO cannot address outside the mount. Parsing
is decoupled from the tree: entries arrive size 0 and the pass fills sizes
from the walk. The digest region is validated over bytes before any `&str`
slicing: a line whose first 32 bytes are not all ASCII hex (a multi-byte
character striding byte 32, e.g. a lossy `U+FFFD` from a foreign record) is
skipped like any other garbage, never a slice panic.

### The pass

- **When it runs**: validation on, or a shipped record exists (`md5sum.txt`
  or the Debian-style `MD5SUMS`, probed case-insensitively); a record above
  the 64 MiB cap upstream enforces no-ops the pass with a warning, said out
  loud instead of silently. The cap is checked on the metadata and
  re-checked on the actual bounded read (`take(cap + 1)`), so a record
  growing past the cap mid-read still cannot be pulled into memory whole.
- **Loader install** (validation on): the image-arch payload always lands at
  `efi/boot/boot<arch>.efi`, the media's loader renamed to
  `boot<arch>_original.efi` first — a rename failure skips that loader (the
  upstream `MoveFileEx` + `continue`), a payload write failure renames back
  and fails the run. Any other `boot<suffix>.efi` the media implies gets its
  own payload the same way; an existing `_original` file means a previous run
  applied the pass, so the loader is left alone (idempotent rerun). The arch
  map is amd64→x64, arm64→aa64, and x86 **down-mapped to ia32** (furus has no
  separate i386 image arch, mirroring the WUE down-map); the ia64 and ebc
  suffixes have no pinned payload here and are left untouched. All loader
  writes go through the same symlink-refusing guard as every other write
  into the mounted tree.
- **Record update**: a fresh walk of the destination tree (symlinks skipped
  entirely — never descended, never listed) drives the list; a shipped
  entry for a still-present file keeps its shipped digest, everything the
  customization modified and every installed payload is hashed fresh,
  streaming, cancellation checked per chunk, progress on the `"write"` step
  (one final progress line even when every file reused a shipped digest
  and nothing was hashed).
  A shipped line naming a loader the pass just moved is rewritten to the
  `_original` path (the digest still describes those bytes). The record
  renders in path order and is written to `md5sum.txt` at the root, header
  omitted when the total is zero (as upstream does).

### Deliberate deviations from Rufus's own update pass

- **Sorted output** — Rufus rewrites in extraction order; furus renders in
  path order (deterministic, and the loader parses the whole file either way).
- **Fresh walk reusing shipped digests** — Rufus rewrites its record in place
  and keeps lines for files that may have vanished; furus rebuilds from the
  tree, so stale entries drop and case differences in the shipped spelling
  still match (case-insensitive keys).
- **`MD5SUMS` accepted** — Rufus reads only `md5sum.txt`; a media shipping
  the Debian spelling gets the same treatment, the rendered record is always
  `md5sum.txt` and a shipped `MD5SUMS` is left untouched beside it.

### slice 5/9 part b: config, CLI and GUI wiring

The validation pass itself lives in the copy step (part a); part b is how the
three front ends choose it and how the choice reaches the sealed plan.

- **Config key** — `AdvancedConfig.enable_runtime_validation`
  (`furus-core/src/config.rs`), default `false`. The whole struct is
  `#[serde(default)]`, so a `[advanced]` table written before the key
  existed loads unchanged with the flag off (forward compatibility, tested
  by `advanced_toml_without_runtime_validation_key_loads_defaults`), and a
  table carrying `enable_runtime_validation = true` round-trips through an
  atomic save untouched (backward compatibility,
  `advanced_runtime_validation_round_trips`). It is a GUI seed only: the
  CLI never reads it, it plans the choice explicitly (below).
- **Planner** — `planner::Options.runtime_validation: bool`
  (`furus-core/src/planner/mod.rs`). The field rides unchanged into the
  built plan's `Options`; `false` serializes to nothing, so a plan built
  without the flag keeps the exact pre-S40 bytes *and* pre-S40 confirm
  hash, and turning the flag on moves the hash (the flag is part of the
  canonical options). `planner::set_runtime_validation(&mut plan, enabled)`
  flips the flag and **re-seals** the plan by recomputing
  `plan.confirm` from the new canonical serialization — the only sanctioned
  way to change the flag on an already-sealed plan, so a caller can never
  hand out a plan whose confirm hash does not describe its options.
- **CLI** — `--runtime-validation` on both commands
  (`furus-cli/src/cli.rs`):
  - `plan` passes the flag into `planner::Options` before `build`; the
    sealed plan carries the choice (and its confirm hash reflects it).
  - `write` (`furus-cli/src/commands/mod.rs`, `cmd_write`) applies the
    override **after** the plan file's own confirm hash has been verified:
    the saved plan is authenticated first, then
    `set_runtime_validation(&mut parsed, true)` re-seals it, the re-seal
    being this stage's declared job (same `invalid_plan` failure class).
    The flag is deliberately gated on itself — `if runtime_validation` —
    so an absent flag never touches the plan: it can only ever turn
    validation on, never clear a `true` a plan already carries (mirrors
    the `win_image_index` override's one-way shape).
  - Human output (`furus-cli/src/output.rs`, `print_human_plan`) prints
    `runtime-validation: yes` **only when the flag is on**; the off case
    prints nothing, so disabled output stays byte-identical to the
    pre-S40 bytes. JSON output needs no line — the flag is in the plan
    serialization itself.
- **GUI** — `GuiState.runtime_validation` (`furus-gui/src/state.rs`)
  seeded at startup from `Config.advanced.enable_runtime_validation`
  (`furus-gui/src/main.rs`, `Session::with_prefs` — the startup
  constructor; `Session::new` is the test shim that delegates to it),
  surfaced as the advanced
  section's "Verify copied media at boot (uefi-md5sum)" checkbox
  (`furus-gui/ui/main.slint`, English literal — no i18n msgid was minted
  for it), routed through Rust like every other toggle
  (`on_runtime_validation_toggled`). `build_plan` copies the state field
  into `planner::Options.runtime_validation`, so the per-run choice rides
  into the sealed plan and its confirm hash. The checkbox is
  **deliberately not persisted on toggle**: the GUI writes no config back,
  the config value is only a seed — each run starts from the saved
  default and the user re-chooses (tests:
  `config_seeds_runtime_validation_into_the_session_state`,
  `runtime_validation_toggle_reaches_the_plan_and_off_keeps_the_key_absent`
  — the latter asserting the on-plan serializes
  `"runtime_validation":true` and the off-plan keeps the key absent
  entirely).

### slice 6/9 part a: extended label (autorun.inf and icon)

Rufus 4.16's `IDC_EXTENDED_LABEL` option, ported from `SetAutorun` /
`ExtractAppIcon` (`src/icon.c`). When the plan's
`Options.extended_label` is `true`, the copy step drops two files at
the **media root** while the data partition is still mounted (new
`furus-core/src/pipeline/autorun.rs`; the plan seam rides
`RunContext.extended_label` / `RunContext.label`, filled from
`plan.options.label` in `pipeline/mod.rs` — the same text the mkfs
step stored):

- **`autorun.inf`** — `render_autorun` emits exactly five
  newline-terminated lines: `; Created by <user agent>`
  (`furus-linux/<version> (<git hash>)`), `; https://rufus.ie`,
  `[autorun]`, `icon  = autorun.ico` (two-space alignment), and
  `label = <label>`. `encode_autorun` writes it **UTF-16LE with a BOM**
  (`FF FE` then every character little-endian), matching upstream's
  `fopen(..., "w, ccs=UTF-16LE")`; newlines stay bare `\n` — unlike
  the CRT's text mode there is no `\r\n` translation, and Windows'
  own .inf reader accepts that.
- **`autorun.ico`** — assembled from the pinned assets by
  `build_icon` exactly as `ExtractAppIcon` does: the 76-byte
  `GRPICON_120.bin` (verified: `00 00 01 00 05 00` — reserved 0, type
  1 = `RT_GROUP_ICON`, 5 entries — then 5 × 14 = 70 entry bytes) is
  the directory source. Its 6-byte header becomes the real ICONDIR,
  each `GRPICONDIRENTRY` is cut to its 12 leading bytes and gains a
  4-byte file offset, and the five `RT_ICON` payloads
  (`ICON_1..ICON_5.bin`) are written whole in entry order, so the
  file starts `00 00 01 00`. The `bytesInRes` cross-check that proved
  the id↔size mapping before anything shipped: the five entries
  declare 0x4228 / 0x25a8 / 0x10a8 / 0x988 / 0x468 bytes
  (16936 / 9640 / 4264 / 2440 / 1128) with trailing resource ids
  1..5 — exactly the file sizes of `ICON_1..ICON_5.bin`. `build_icon`
  re-checks every `dwBytesInRes` against the actual payload length
  and refuses a mismatch or a group that fails upstream's own shape
  rules (type 1, 1..=64 entries).

- **Sanitisation** — `sanitise_label` runs before rendering because
  the `label =` line is read back by Windows' .inf parser and shown
  as the Explorer label. Matrix: `\r`, `\n`, `\0`, `[`, `]` stripped
  outright; surrounding whitespace trimmed; interior whitespace runs
  collapsed to one space; a label that sanitises to nothing (empty,
  whitespace-only) writes **no file at all**. The surviving label is
  capped at **32 characters** — no upstream autorun limit was found
  (no fetched `src/format.c` exists in this tree to grep for
  `ToValidLabel` / `LABEL_LENGTH`), so the figure is 32, the NTFS
  label cap from upstream's `ToValidLabel`, chosen as a defensive
  bound rather than something Rufus enforces on the `autorun.inf`
  line. The cap counts
  characters, not bytes, so multi-byte Unicode labels are cut whole.
- **Ordering** — the pass runs inside the held mount, after the WUE
  customization and before `media_validation::apply`, and its
  media-relative paths extend the same `modified` list: a shipped
  `md5sum.txt` therefore hashes the *fresh* autorun bytes. (Upstream
  runs `SetAutorun` after its md5sum update; here the record update
  is fused into the validation pass, which forces the reverse order —
  the autorun files must exist before that pass walks the tree.)
  A failure releases the mount like every step before it.
- **Per-file skip (deliberate deviation)** — upstream stops the whole
  pass at an existing `autorun.inf`; this port applies the
  never-overwrite rule **per file**: a shipped `autorun.inf` is kept
  and the icon is still written, and vice versa, each matched
  case-insensitively (a crafted image cannot sneak a second spelling
  past the check). The shipped bytes survive byte-for-byte.
- **Symlink refusal** — both names resolve through
  `find_case_insensitive` and then `refuse_symlink_chain` from the
  mount root down; a link anywhere in the chain is a real error that
  tears the mount down, never a write through it.
- **Test-harness seam** — `run_copy_mounted_with` gained a
  `payloads: &dyn Fn(Resource) -> Result<Payload>` parameter next to
  the splitter: production passes `&|resource| crate::boot::load(resource)`
  and tests inject `dir_payloads`, which reads the real pinned bytes
  from `assets/resources/` via `boot::load_from` (the
  `media_validation.rs` test-module pattern), so no production seam
  knows a path and no test depends on the asset environment. New
  copy-arm tests: `extended_label_writes_autorun_and_icon_at_the_root`
  and `extended_label_skips_files_the_media_already_ships` (both
  subtests). `planner::Options.extended_label` /
  `furus_proto::Options.extended_label` ride the plan under the
  `false`-serializes-to-nothing rule (pre-S40 plans keep their
  confirm hash); the CLI/GUI flags that turn it on are part b.

### slice 6/9 part b: CLI and GUI wiring

The `planner::Options.extended_label` field from part a now has front
ends that turn it on:

- **CLI** — both `plan` and `write` gained `--extended-label`
  (`crates/furus-cli/src/cli.rs`), mirroring `--runtime-validation`:
  on `plan` it seeds the planner option so the sealed plan carries
  `extended_label: true` in its canonical options JSON (which moves
  the confirm hash); `false` serialises to nothing, keeping the
  pre-S40 bytes. The human rendering prints an
  `extended-label: yes` line only when the flag is set
  (`output.rs::print_human_plan`), same shape as
  `runtime-validation: yes`.
- **`write --extended-label` (turn-on-only override)** — after the
  saved plan's own confirm hash is verified,
  `cmd_write` calls the new `planner::set_extended_label(&mut plan,
  true)`, which flips the option and re-seals the confirm hash the
  same way `build` does. The flag is deliberately gated on itself:
  absent, the saved choice stands, so the flag can never clear a
  `true` a plan already carries, and there is nothing to validate —
  a plan's `extended_label` is legal in any shape, because upstream
  gates the pass on the checkbox alone. The re-seal happens in
  memory; the plan file's bytes are never rewritten.
- **GUI** — the checkbox already existed (bound to `IDC_EXTENDED_LABEL`,
  text "Create extended label and icon files"), but the `GuiState`
  field was never passed to the planner: `build_plan_inner` hardcoded
  `extended_label: false`. It now passes
  `extended_label: self.extended_label` so the checkbox's per-run
  choice rides into the sealed plan. Like `runtime_validation`, the
  GUI toggle is **not persisted back** (no config write); it is a
  per-run choice. `planner::Options`' doc comment now describes both
  front ends instead of deferring part b.
- **Upstream finding** — Rufus gates `SetAutorun` **only** on the
  `IDC_EXTENDED_LABEL` checkbox, with no filesystem or image-type
  restriction (it runs inside the file-copy path); furus matches.
- **Tests** — `planner::set_extended_label_flips_a_built_plan_and_reseals`
  (core: flip on moves the confirm hash, flip off restores the
  pre-S40 hash); `extended_label_parses_on_plan_and_write_and_defaults_to_off`
  (CLI parse, mirrors the runtime-validation parse test);
  `plan_extended_label_round_trips_and_stays_absent_by_default` and
  `write_extended_label_turns_on_a_saved_plan_and_leaves_the_file`
  (CLI integration, mirrors the runtime-validation pair);
  `extended_label_toggle_reaches_the_plan_and_off_keeps_the_key_absent`
  (GUI headless state, mirrors
  `runtime_validation_toggle_reaches_the_plan_and_off_keeps_the_key_absent`
  in `main_tests.rs`, reusing the `analyzed_state_with_label` helper).


### slice 6/9 part c: Syslinux replacer

The copy step now wires a real `Replacer`
(`crates/furus-core/src/copy/mod.rs`) for the one Syslinux file the
installer writes whole from the bundled payloads. Investigation
first: the
Syslinux install (`boot::syslinux::install`) lays the family's
embedded VBR and core, patched over the target volume's own sector
list, as `/ldlinux.sys` — and **refuses when the volume already
carries one** (`install_payloads`' present-`LDLINUX.SYS` check). The
companions (`ldlinux.c32`, `menu.c32`, `vesamenu.c32`,
`libutil.c32`) are **copied from the image tree, not bundled**
(`install_companions` reads them from the located payload
directory), and no `.c32` bytes exist in `assets/` — so the
obsolete-module table (`Obsolete`) still has no byte source in the
pipeline and **remains a declared gap** (same as the bootloader
step's header records; the earlier "wires both" note in the copy
module doc was wrong and is corrected here).

- **What is wired** — the `Replacement` seam gained a `Skip` variant
  (a decision, not only a payload): the sizing pass consults the
  replacer once per file as before, a `Skip` costs zero bytes and is
  stored like a payload, and the copy pass drops the entry entirely
  — nothing written, nothing counted, one
  `copy skips '<path>': the Syslinux install writes the loader stage
  itself` warning naming the source path. A payload decision keeps
  the exact old behaviour (bytes substituted, mode rule unchanged,
  one `Will replace obsolete '<path>'` warning), so a non-Syslinux
  plan's media is byte-identical to before.
- **[`StageSkip`](boot/syslinux/stage.rs)** — the skip policy: it
  answers `Skip` for a file named `ldlinux.sys`, ASCII
  case-insensitively, **in any directory** (name-only matching, like
  the obsolete-module policy: the installer lays the stage at the
  volume root whatever directory the payload sits in, so a stale
  stage anywhere is either the install blocker or a stray
  mixed-version artifact). It takes no bytes and no logger — the
  walk logs the skip itself.
- **Pipeline wiring** — `RunContext` gained `bootloader:
  Option<BootloaderMode>` (filled in `pipeline::run` from the plan's
  `Step::Bootloader`; `None` elsewhere), the same
  ride-the-context-not-the-signatures pattern as
  `runtime_validation`/`extended_label`/`label`.
  `run_copy_mounted_with` builds the replacer from it: explicit
  `Syslinux` skips unconditionally (the plan names Syslinux, so a
  Syslinux stage is never wanted from the image); **`Auto` gates on
  the same `boot_syslinux::locate` probe the bootloader step runs
  first** — a tree whose Auto lands on Syslinux skips, a tree that
  falls through to GRUB2/GRUB4DOS copies verbatim, and a listing I/O
  error in the probe fails the copy (releasing the mount through
  `release_after_failure`) instead of silently copying a tree the
  bootloader step could not read. Every other mode replaces nothing.
  The skip runs *before* the FAT32 `install.wim` split is charged to
  the capacity check (the sizing pass counts the skip as zero), and
  `replacer` is consulted on the same filtered source the walk uses.
- **Symlink edges (accepted)** — the `Replacer` contract already
  never consults for directories or symlinks, "not even dereferenced
  ones": a symlink named `ldlinux.sys` is therefore **not** skipped —
  it dereferences like any other link and lands with its target's
  bytes (proven by a test, not accidental). Conversely, a recreated
  symlink whose target file is skipped by the skip dangles on the
  destination — accepted as a vanishing edge (a strictly-inside
  symlink targeting `ldlinux.sys` under a Syslinux plan); the copy's
  merge semantics already tolerate orphans, and FAT32 media carries
  no symlinks anyway.
- **Test-layer limitation (stated, not hidden)** — the pipeline copy
  harness mounts a plain host directory, so a copy-level test cannot
  reach the Syslinux install step and the installed `/ldlinux.sys`
  bytes cannot be asserted on the same medium the copy walked. The
  proof is therefore adjacent-layer: `pipeline::write`'s tests prove
  the *absence* of `ldlinux.sys` on the copied media under a
  Syslinux plan (and byte-identical copies under Grub2/UefiNtfs/None,
  and the `Auto` probe gate), and
  `pipeline/bootloader/tests/syslinux.rs` proves the *write* side on
  a real formatted volume: a pre-placed `/ldlinux.sys` — what the
  un-skipped copy would leave — refuses the install, while the clean
  volume the skip produces takes the stage **exactly once**, with
  the length and default-ADV tail pinning the bundled payload (the
  core is *patched* over the volume's sector list before it lands,
  so a raw byte comparison against the embedded resource is not the
  installed bytes; the jump/OEM/patch-area pins live in the existing
  `install.rs` and `syslinux_604…` tests).
- **Tests** — `boot/syslinux/stage.rs` (decision matrix; walk drops
  both stages and copies the rest with one warning each in
  traversal order; the symlink case above);
  `pipeline::write::tests::{syslinux_plan_skips_the_image_loader_stage,
  non_syslinux_plan_copies_the_image_loader_stage_verbatim,
  auto_plan_skips_the_stage_only_over_a_syslinux_tree}` (new
  `StageSource` fixture + `run_stage_copy` driver, mirroring
  `run_split_copy`); `pipeline/bootloader/tests/syslinux.rs::
  preplaced_stage_refuses_but_the_skipped_copys_volume_installs_exactly_once`.
  No `Plan`/`Options` changes; `RunContext` only.



### slice 6/9 part d: ISO and UDF bounds

A bounds audit against Rufus found six places where a hostile image
could make the readers spend unbounded work or hand a hostile name to
the host; each now refuses (`CoreError` naming the structure and the
bound) instead of clamping, matching the repo's caps-refuse
convention. Images that carry none of the hostile shapes below parse
byte-identically — no record ordering, name or size changed — but the
new refusals are not purely additive for legal POSIX names: Rock Ridge
may carry `:` or `\` in a name, and such a directory now refuses to
read and the analysis reports its tree as truncated rather than
silently accepting a name that no host filesystem here can spell.

- **Directory length cap** — before: `read_dir_records`
  (`iso/reader.rs:1388-1392` at `bc6ccaac`) fed
  `u64::from(dir.data_len)` straight into `div_ceil(SECTOR_BYTES)`, so
  a record claiming a ~0xFFFFFFFF directory length demanded ~2M sector
  reads and grew the record vector to ~126M slots before anything
  parsed. Now: `dir.data_len > MAX_DIR_DATA_LEN` (`0xffff_f800`,
  Rufus's own cap, `UINT32_MAX - (ISO_BLOCKSIZE - 1)` in
  `src/libcdio/iso9660/iso9660_fs.c::iso9660_directory_block_count`)
  refuses naming the extent, the claimed length and the cap. Test:
  `iso::reader::tests::oversized_directory_length_refused`.
- **Rock Ridge separator names** — before: `assemble_target`
  (`iso/rock.rs:1135-1147`) accepted a symlink target starting with
  `\`, `?` or `:`, and `parse_nm_entry` (`iso/rock.rs:1006-1021`)
  accepted `NM` name bytes containing `\`, `:` or NUL. Those bytes are
  refused because they are the Windows and the ISO/Rock Ridge
  name separators and the C string terminator: a name carrying them
  cannot round-trip through any host path this program writes, and
  `\`/`:` is what a careless consumer would split on. `/` stays legal
  and is carried raw, matching libcdio; the asymmetry is deliberate
  because `/` is the one separator every consumer of these names
  already treats as such. No live consumer resolves these names today
  (`pipeline/write.rs` never calls `walk()`, and
  `windows/safe_paths.rs` refuses `..`/absolute components), so the
  rule fails closed against a future consumer rather than fixing a
  present escape. Now both refuse naming the offending byte; no
  rewriting.
  Tests: `iso::rock::tests::sl_target_starting_with_a_separator_refused`
  (all three leading bytes, plus separators past the first position
  staying legal) and
  `iso::rock::tests::nm_name_with_an_illegal_byte_refused`
  (`\`/`:`/NUL anywhere in a part, and part-by-part across a chain).
  Verified first that no existing fixture carries such bytes.
- **Uncapped NM join** — before: `rock_join_name`
  (`iso/reader.rs:527-570`) concatenated adjacent `NM` parts with no
  total bound (a `CE` area may carry unbounded-sized name parts, so a
  hostile chain could join into megabytes). Now: each part is
  checked-add into the join and `MAX_ROCK_NAME_BYTES` (1024, generous
  against any real name — a single `NM` part carries at most 251
  bytes on disk) refuses naming the path, the cap and the joined
  length; the name is refused, never truncated. Test:
  `iso::reader::tests::rock_nm_join_past_the_cap_refuses` (five
  250-byte parts in a `CE` area join to 1250 and refuse; two join to
  500 and survive — a record's own 255-byte system-use tail cannot
  hold the parts, so the fixture goes through `CE`, like the hostile
  case itself).
- **Entry cap enforced inside the walks** — before: `IsoReader::walk`
  (`iso/reader.rs:868`) and `UdfReader::walk` (`udf/reader.rs:755`)
  materialised the whole tree and only `report.rs` applied
  `MAX_ENTRIES = 200_000` afterwards. Now both `walk_dir`s refuse at
  the cap (checked per run before pushing) with
  `crate::report::MAX_ENTRIES` reused — the literal lives in one
  place — naming the cap and the path. `TreeIndex::from_iso/from_udf`
  already mark a refused walk as `truncated`, so the flag is unchanged;
  the contents are not: a tree past the cap now yields an empty
  truncated index instead of a prefix capped at 200 000 nodes, so
  name-based boot/WIM classification is lost on such a volume rather
  than computed from an arbitrary subset. That is the fail-closed
  choice — an arbitrary prefix could classify the wrong image. Tests:
  `iso::reader::tests::walk_past_the_entry_cap_refuses` builds the
  smallest real tree crossing the cap (flat root, 200100 children of
  alternating 1-byte identifiers `0x02`/`0x03` so adjacent records
  never group into one run, ~7 MiB fixture, no file data read — runs
  in the normal test budget) and asserts the refusal names 200000;
  `udf::reader::tests::walk_past_the_entry_cap_refuses` tests the
  counter helper directly (a `walk_dir` call whose `out` vector is
  pre-filled to the cap refuses on the first child), because a
  >200000-entry UDF fixture is not buildable: 200000 FIDs at ~40
  bytes each need ~8 MiB of directory data, past the existing
  `MAX_DIR_BYTES = 8 MiB` cap, so the direct call is the honest
  proof and this limitation is stated rather than hidden.
- **Zero-length identifiers** — before: `parse_record`
  (`iso/record.rs:202-216`) accepted `ident_len == 0`, producing a
  record with no name (an empty display name, an unresolvable path).
  Now refused naming the record length and the zero identifier
  length. Test: `iso::record::tests::zero_length_identifier_refused`.
- **1-byte identifiers: audit item refuted (user-approved)** — the
  audit asked to also refuse a 1-byte identifier other than
  `0x00`/`0x01`. That is wrong: a 1-byte identifier is an ordinary
  single-character name — ECMA-119 permits it, Rufus/libcdio treats
  it as a plain name (`_iso9660_dir_to_statbuf` maps only the exact
  bytes `0x00`/`0x01` to `.`/`..` and decodes everything else), and
  this repo's own fixture carries `b"A"` with tests asserting the
  `/A` listing and lookup. Refusing it would break valid images and
  the readers' byte-identical contract, so it was dropped with the
  user's explicit choice; `is_dot`/`is_parent` remain exact-byte
  comparisons, so no ambiguity arises. The decision is pinned by a
  test instead of a refusal:
  `iso::record::tests::one_byte_identifiers_are_plain_names`
  (`b"A"` and `0x02` parse byte-exact, neither is `.`/`..`).
- **Checked read-window arithmetic** — before: the opened-file read
  loop (`iso/reader.rs:1029,1031`) computed `pos + take_usize`
  unchecked (unreachable in practice at 64-bit, since the buffer is
  `u32`-sized, but still raw addition). Now `pos.checked_add`
  produces `end`, and both the slice bounds and the error message
  use it. No new test: the overflow branch is unreachable with
  `u32` file sizes on any supported target, and the surrounding
  window tests already pin the bounds errors.

Explicitly out of scope (unchanged, as before): UDF tag
version/checksum validation (documented deliberate scope in
`udf/tag.rs:50-54`), path tables (still unparsed), and
`IsoReader::open`'s tolerated root-read failure. No public API
changes; the walk caps reuse `report::MAX_ENTRIES`.


### slice 7/9 part a: read-back verification and persistence

The GUI previously hardcoded `verify: false` and `persistence: false`
in `build_plan_inner` even though `planner::Options` and the sealed
plan's proto (both required fields, always serialised) have carried
them since before S40 — the CLI has had `--verify` and
`--persistence` all along. Slice 7a gives the GUI its own advanced
checkboxes for the two toggles and routes them into the same plan
values, without touching the proto, the planner or the CLI.

- **`GuiState` fields** (`crates/furus-gui/src/state.rs`) — added
  `pub verify: bool` (read-back verification, `--verify`) and
  `pub persistence: bool` (the Linux persistence partition,
  `--persistence`), both defaulting to `false`. `verify` is seeded
  once at session start from `Config.advanced.verify`
  (`crates/furus-core/src/config.rs`, the `[advanced]` table key that
  already existed for the CLI) inside `Session::with_prefs`, exactly
  mirroring the S40 part b `enable_runtime_validation` seed; the GUI
  never writes the choice back. `persistence` has **no config key**
  (no such preference exists in `AdvancedConfig`), so it always
  starts off and is a pure per-run choice — deliberately not invented.
  `build_plan_inner` now passes `verify: self.verify` and
  `persistence: self.persistence && self.persistence_available()`.
- **Persistence gated by the image report** — the analysed image
  supports persistence only when `ImageReport.persistence` (the
  persistence-mode label, slice 4/6) is `Some`. The new
  `GuiState::persistence_available()` exposes that fact; the plan
  value is forced `false` whenever the report fills nothing, whatever
  the state field said, and the checkbox renders unchecked and
  disabled for such an image (`enabled:
  root.form-enabled && root.persistence-available` in the `.slint`
  file, with the same gate repeated in the `on_persistence_toggled`
  handler). This is the only GUI-side gate: the planner's own layout
  refusals (persistence needs a single data partition, no
  freedos/kolibri/msdos bootloader) stay surfaced at plan time like
  every other refusal rather than duplicated as checkbox rules.
  Re-analysis resets the selection — `self.persistence = false` was
  added to **both** analysis entry points, `begin_image_analysis`
  (the pending state while the worker runs) and `apply_image_metadata`
  (the fresh facts) — matching how `wim_image_index` is reset, so no
  stale choice can survive onto a new image. `verify` is not
  image-dependent and is deliberately not reset by re-analysis.
- **UI** (`crates/furus-gui/ui/main.slint`) — two new checkboxes in
  the advanced format-options section, below the runtime-validation
  row: "Read-back verification" and "Linux persistence", with
  `verify-checked`/`persistence-checked` (in-out) and
  `persistence-available` (in) properties plus
  `verify-toggled()`/`persistence-toggled()` callbacks. English
  literals like the runtime-validation row (no i18n msgid was minted
  for it); no colours were added — every control keeps the toolkit
  default styling, per the repo's `Palette.*`-only colour rule.
  Rust owns the truth: `render` mirrors
  `set_persistence_checked(state.persistence_available() &&
  state.persistence)` so a stale `true` can never display on an
  unsupported image.
- **Confirmation summary** (`crates/furus-gui/src/main.rs`) — the
  destructive-confirm dialog already renders a Windows-tweaks line
  (`confirmation_facts`'s `windows_options`); slice 7a appends the
  enabled toggles through the same mechanism instead of a new panel:
  `GuiState::format_options_summary()` returns `None` when both are
  off (and omits `persistence` when the image does not support it),
  uses the CLI's `options:` labels (`verify`, `persistence` —
  `crates/furus-cli/src/output.rs`), and `confirmation_facts` gained
  a third parameter printing one extra `Format options: …` line.
- **Tests** (all headless; no live click-through) —
  `state::tests::verify_toggle_reaches_the_plan_and_defaults_to_false`
  (default keeps `"verify":false` in the serialised plan; the toggle
  flips it, asserting the required field's value either way),
  `state::tests::persistence_rides_into_the_plan_only_when_the_image_supports_it`
  (a report with `persistence: Some("persistence")` plans
  `options.persistence == true` and stamps the two-partition
  `Layout::Persistence` mkpart; a report without the label forces
  `options.persistence == false` with the state field still set;
  re-analysis resets the selection),
  `state::tests::format_options_summary_lists_only_the_enabled_toggles`,
  `main_tests::config_seeds_verify_into_the_session_state_and_persistence_starts_off`
  (a temp `[advanced] verify = true` config seeds the state through
  `Session::with_prefs`; defaults leave both off),
  `main_tests::verify_reaches_the_plan_and_persistence_is_gated_by_the_report`
  (planned raw-image fixture: both keys serialise `false` by default
  as required fields; verify rides in when toggled, persistence is
  forced off because the raw report fills no mode),
  `main_tests::confirmation_facts_show_format_options_only_when_present`
  (the new line appears only when a toggle is enabled), and the three
  pre-existing `confirmation_facts` tests updated for the third
  parameter. The offscreen render smoke (`tests/render_smoke.rs`)
  still compiles and renders the window with the new controls wired
  but unexercised.
- **Limitation** — the checkbox enable/disable and toggle behaviour is
  verified headlessly (`GuiState` + `render` mirroring + handler
  gates) and the offscreen render smoke only proves the window still
  builds and paints; no interactive click-through of the new
  checkboxes was performed (no Wayland display budget in this
  environment). The planner-side persistence semantics (256 MiB ext4
  tail, layout refusals) are S12/slice-1 work and unchanged here.


### slice 7/9 part b: show all devices and serial confirmation

The GUI started its watcher and built its initial discovery with
`Filter { show_all: false }` and hardcoded `show_all: false,
confirmed_serial: None` in `build_plan_inner`, so a fixed/internal disk
could never be reached from the form even though the CLI has had
`--show-all` / `--confirm-serial` (and the proto's
`Options.show_all` / `Options.confirmed_serial`) all along, and
`furus_core::safety::judge` rule 11 re-checks both at write time.
Slice 7b exposes the toggle and the typed-serial confirmation in the
GUI, with every rule mirrored from existing owners: the device filter
from `sysfs::filter`, the serial gate from
`furus_core::safety::removable_confirmed`, and the warning text from
`furus_gui::devices::INTERNAL_DISK_WARNING`. No proto change, no
planner change, no CLI change, no new crates.

- **`GuiState` fields** (`crates/furus-gui/src/state.rs`) — added
  `pub show_all: bool` (default `false`), `pub confirmed_serial:
  Option<String>` (default `None`), and `pub serial_confirmation:
  String` (the typed field, default empty). `show_all` is a per-run
  choice, not a persisted pref: the config's top-level `show_all` key
  is CLI-owned and the GUI deliberately does not read or write it
  (the requirement fixed the default at off). `confirmed_serial` is
  never user-stored: `build_plan_inner` derives it fresh on every
  plan build, so a stale confirmation can never ride into a plan
  built for a different device.
- **`DeviceSelection.removable`** — the display-facts struct now
  carries the discovery `removable` bit, which is the only fact the
  GUI needs to tell a fixed disk (only listed under show-all) from a
  removable device. `GuiState::select_device` fills it and resets
  `confirmed_serial`/`serial_confirmation` **only when the identity
  actually changed** (`is_none_or(current.identity !=
  selection.identity)`): a hotplug snapshot re-selecting the same
  device must not erase what the user typed into the open modal,
  while a genuinely different selection starts clean.
  `clear_device` resets both as well.
- **The single serial gate** — `GuiState::confirm_serial(show_all,
  typed, device)` is the one comparison, used by three callers:
  `build_plan_inner` (which maps `Err` to the new
  `GuiError::SerialConfirmation`), `serial_confirmation_required()`
  (the START-button/modal decision), and the modal's OK handler. It
  mirrors the CLI exactly: `typed` is trimmed once here (the CLI
  trims once at `--confirm-serial` acceptance), must be non-empty,
  and must equal the device's own `Device.serial` **exactly and
  case-sensitively** — the same field `furus-core`'s
  `Target::serial` (via `furus_linux::inspect`) and therefore the
  helper's `removable_confirmed` compare against, and the same
  comparison rule (`safety.rs`'s case-shifted test). A device that
  reports no serial can never be confirmed. `build_plan_inner`
  stores `Some(typed)` only for a non-removable device; **a
  removable device never carries `confirmed_serial`**, whatever the
  typed field holds. Fail-closed order: without show-all the gate
  refuses before any comparison is attempted.
- **`start_enabled` keeps START clickable while the modal can still
  supply the serial** — `start_enabled()` clones the state and,
  when `serial_confirmation_required()` is true and the device
  reports a serial, pre-satisfies the typed field with the device's
  own serial *on the clone only*, then builds. Without this, the
  START button (enabled from `build_plan`) would be disabled
  whenever the gate was unsatisfied and the confirmation modal could
  never open. Planning itself stays fail-closed: `build_plan` on the
  real state refuses with `GuiError::SerialConfirmation` until the
  serial matches. A fixed device with no serial is never enabled.
- **Show-all re-filtering** (`crates/furus-gui/src/main.rs`) — the
  startup discovery and the live watcher both now run with the
  show-all filter (`discover_candidates(found, true)` and
  `start_live_watcher(true, …)`), so every snapshot carries fixed
  disks. `Session::with_prefs` re-filters that **raw** snapshot with
  the current `show_all` (off for a fresh session) before building
  `DeviceListState`, and `Session::push_devices` re-filters every
  later watcher publication the same way through the same
  `discover_candidates`/`sysfs::filter` path the CLI uses — the
  filter is never reimplemented. The toggle lands immediately:
  `Session::set_show_all` re-filters the remembered raw snapshot
  (`Session.raw_devices`) as the newest update of the current epoch
  instead of waiting for the next publication. The
  epoch/sequence staleness guard is preserved: each accepted update
  is renumbered with a session-owned counter (`device_sequence`),
  because the worker's own counter only orders its publications
  while the toggle path interleaves re-filters; a rejected update
  returns the counter.
- **Toggle never keeps a hidden selection** — the re-filtered list
  goes through the device list's existing selection rules
  (`DeviceListState::apply` clears a vanished identity), and
  `Session::sync_selected_device` (factored from the old
  `apply_devices` tail) clears the *planning* selection via
  `GuiState::clear_device`. `set_show_all` additionally sets a
  transient note — "'Show all devices' is off: the selected device
  is no longer listed and was deselected." — so the reset is
  explained, not silent. A selection that survives the stricter
  filter (a removable stick) is untouched and sets no note. The
  show-all destruction warning rides the re-filter
  (`discover_candidates`' `warning`), so the existing
  `status_with_device_warning` rendering shows
  `INTERNAL_DISK_WARNING` whenever fixed disks are listed.
- **Slint** (`crates/furus-gui/ui/main.slint`) — a "Show all
  devices" `CheckBox` in the device section (below the device-info
  text; `show-all-checked` in-out property,
  `show-all-toggled()` callback) and a typed-serial confirmation
  modal copying the confirm/checksum/WUE persistent-scrim +
  centered-card pattern verbatim (`serial-visible`,
  `serial-device-path`, `serial-device-serial`, `serial-warning`,
  `serial-typed`, `serial-error` properties;
  `serial-cancel-clicked()`/`serial-ok-clicked()` callbacks). The
  card shows `INTERNAL_DISK_WARNING` as the consequence text, the
  device path plus the serial to retype, a `LineEdit` for the typed
  serial and an inline error field. No colours were added —
  `Palette.*` only, per the repo's colour rule; English literals
  like the slice-7a checkbox rows (no i18n msgid was minted).
- **Modal wiring** (`crates/furus-gui/src/main.rs`) — `on_start_clicked`
  routes through `serial_confirmation_required()` first and opens
  the serial modal instead of planning; the WUE prefill was
  extracted into `open_wue_modal` unchanged, and on serial OK the
  flow continues through `continue_start` (Windows image → WUE form,
  everything else → `Session::start()`), exactly as START would
  have. The OK handler validates through the same
  `GuiState::confirm_serial` (wrong serial: modal stays open with an
  inline error, nothing planned; a previous attempt's typing is
  prefilled on reopen). Cancel hides the modal and changes no
  planning state. `render` mirrors `set_show_all_checked` only;
  `serial-visible`/`serial-error` are handler-owned like
  `wue-visible`/`wue-error` (render never touches them).
- **Tests** (all headless; no live click-through) —
  `state::tests::fixed_device_refuses_until_the_serial_is_typed_exactly`
  (show-all off → fail-closed; no typed serial and a case-shifted
  serial both refuse with `GuiError::SerialConfirmation`, the
  message naming the serial field and the case-sensitive rule;
  a padded `" ABC123 "` is trimmed and succeeds with
  `plan.options.confirmed_serial == Some("ABC123")` and
  `options.show_all == true`),
  `state::tests::removable_device_never_carries_a_confirmed_serial`
  (a removable device plans with the typed field filled and
  `show_all == true`, and `confirmed_serial` stays `None` both on
  and off),
  `state::tests::selecting_a_different_device_resets_the_typed_confirmation`
  (same identity re-selected by a hotplug refresh keeps the typing;
  a different identity starts clean),
  `state::tests::serial_confirmation_required_tracks_the_gate`
  (removable never requires it; fixed requires it until show-all +
  exact typed serial),
  `state::tests::start_enabled_stays_actionable_only_while_the_modal_can_supply_the_serial`
  (START stays enabled for an unconfirmed fixed disk that reports a
  serial while `build_plan` still refuses; a serial-less fixed disk
  is never enabled),
  `main_tests::show_all_toggle_reveals_and_hides_fixed_disks_and_never_keeps_a_hidden_selection`
  (the raw snapshot is re-filtered at startup so the fixed disk is
  hidden; the toggle reveals it with the warning; the revealed disk
  is selectable as a fixed device; toggling off clears the
  `DeviceListState` identity and the planning selection with the
  explanatory note),
  `main_tests::show_all_toggle_off_keeps_a_surviving_removable_selection`
  (a removable selection and its typed field survive both
  directions with no note), and
  `main_tests::start_refuses_a_fixed_device_until_the_serial_is_confirmed`
  (START on an unconfirmed fixed disk refuses with a note naming
  the serial field and never opens the confirmation gate; after the
  typed serial is stored, START plans with
  `options.confirmed_serial == Some("serial-sda")` and
  `options.show_all == true`). The `helper_wire.rs` fixture
  `DeviceSelection` literal gained `removable: true` (no behaviour
  change; the fixture device is a stick).
- **Limitation** — everything above is verified headlessly
  (`GuiState` unit tests, `Session`-level tests, and the offscreen
  render smoke still passing proves the `.slint` file compiles and
  the window still builds/paints with the new controls present).
  The serial-confirmation modal's rendering is covered only by
  compilation (the render smoke does not open it); **no interactive
  click-through of the checkbox, the modal or the START flow was
  performed** (no Wayland display budget in this environment). The
  write-time enforcement is unchanged `furus-core::safety` +
  `furus-helper` work: the GUI gate is a front-end pre-check, and
  the helper still re-judges `allow_fixed`/`confirmed_serial` from
  the sealed plan.

### slice 7/9 part c: standalone boot modes

The GUI's Boot selection combo already listed `FreeDOS`, `MS-DOS` and
`None (non-bootable)`, but `build_plan` required an analysed image for
every choice, so those three modes could never produce a plan without
an ISO. Slice 7c makes them standalone: selecting one plans a freshly
formatted medium with no image content at all — the analysed image
stays selected (CHECKSUM keeps working) but nothing reads it. The
analysed-image planning paths are unchanged: the planner's pre-existing
pin "freedos with an image still plans its transfer step"
(`build_refuses_msdos_without_its_directory`) passes untouched, so
standalone behaviour is purely additive.

- **Planner** (`crates/furus-core/src/planner/mod.rs`) —
  `planner::Options` gained `pub no_image: bool` (a front-end-side
  struct; the proto is untouched and `PLAN_VERSION` stays). `build`
  refuses `no_image` with any bootloader other than `Freedos`, `MsDos`
  or `None` ("planning without an image needs the freedos, msdos or
  none bootloader; <mode> transfers an image") and refuses
  `no_image` + persistence ("persistence is a Linux live-medium tail
  and needs an image; plan standalone media without --persistence").
  `steps()` plans no write step for the accepted standalone modes:
  the FreeDOS installer reads embedded payloads, MS-DOS reads the
  user's `msdos_dir`, and a non-bootable plan is plain formatting —
  nothing reads an image that was never supplied. New public
  `standalone_plan(plan) -> bool` is the write-time signal, a triple:
  the image reference is the empty placeholder (an empty path) AND the
  plan's bootloader step carries one of the image-less modes AND the
  plan holds no `Step::Write`. A real image path is never standalone,
  whatever the bootloader — the CLI's `msdos` plans carry (and still
  re-verify) their detection-record image — and neither is a
  hand-built plan that smuggles a write step behind an image-less
  bootloader: it falls out of the standalone set, so the pinned
  empty-path refusal fires before the wipe instead of the image checks
  being skipped. `steps()` plans no write step for any standalone
  mode, so every plan the front ends can build keeps the signal. The
  CLI never sets `no_image`; its `Options` literal gained
  `no_image: false` only.
- **Executor gate** (`crates/furus-core/src/pipeline/bootloader/mod.rs`)
  — the bootloader step's FAT32 filesystem gate runs before its
  image-kind gate (`Iso|Raw` only): a plan carrying both a non-FAT32
  filesystem and an ungateable image kind is refused with the
  filesystem error first (filesystem-then-kind ordering). The
  empty-path FreeDOS/MS-DOS short-circuit sits between the two gates —
  right after `check_mode` and the FAT32 gate, before the kind gate —
  so a standalone plan's `Unknown` placeholder is never seen by the
  kind gate; `none` returns earlier and `planner::build` refuses the
  empty placeholder with any other bootloader, so the bypass is
  unreachable for image-bound modes.
- **MS-DOS file gate** (`crates/furus-core/src/boot/msdos.rs`) — new
  public `check(dir)`: metadata-only validation of the user's folder —
  names matched ASCII-case-insensitively against a directory listing,
  each entry a regular file by `symlink_metadata` (a symlink refuses,
  never resolves) and within the 8 MiB read cap. `read_one` was split
  into that shared `check_one` plus the byte read, so `MsDosFiles::load`
  (the executor's install-time gate) and `check` are literally one
  contract: `boot::msdos::tests::check_refusals_match_the_load_contract_
  exactly` pins byte-equal refusal messages for missing file /
  directory slot / symlink slot / oversize file. The deeper path-shape
  rules (absolute path, no `..`, symlinked ancestors) stay the helper's
  write-time job (`furus_helper::validate::check_msdos_dir`); the GUI
  never re-writes them.
- **GUI state** (`crates/furus-gui/src/state.rs`) — `GuiState` gained
  `pub msdos_dir: Option<String>`; `select_boot_mode(BootloaderOpt)` is
  the combo's update path (standalone modes set the status line and
  clear stale errors; leaving MS-DOS drops its folder;
  `begin_image_analysis`/`apply_image_metadata` clear it too — an image
  selection ends any standalone state); `set_msdos_dir` stores the
  picked folder verbatim and validates it immediately through
  `boot::msdos::check`; `build_plan_inner` re-validates on every build
  (a folder emptied after the pick can never seal a plan), skips the
  image/digest gate for standalone modes, pins `iso_mode` false, drops
  the Windows customization and the WTG override, and passes
  `no_image: standalone` to the planner. `image_digest_pending` is
  standalone-aware (a pending hash cannot hold START back for a plan
  that reads no image). The sealed plan carries the empty placeholder
  `ImageRef { path: "", size_bytes: 0, sha256: "", kind: Unknown }`
  (`imageless_ref()`) — the proto has no "no image" shape. New
  `GuiError::MsDosDir` surfaces the refusals; the pre-existing
  `planner_usage_disagreements…` test now seeds a valid folder for its
  MS-DOS row, because GUI MS-DOS refuses the missing folder before the
  planner's FAT32 check runs.
- **GUI wiring** (`crates/furus-gui/src/main.rs`,
  `crates/furus-gui/ui/main.slint`, `crates/furus-gui/src/picker.rs`) —
  `on_boot_selected` routes through `select_boot_mode`; a new
  `on_msdos_browse_clicked` handler runs `picker::pick_directory_path()`
  on a worker thread (the same busy-flag pattern as the SELECT picker),
  with the portal's `directory: true` variant and zenity
  `--file-selection --directory` / kdialog `--getexistingdirectory`
  fallbacks (the shared `legacy_pick` chain keeps the cancel rules).
  `main.slint` gained an MS-DOS folder row (path + `Browse…` button,
  `visible: root.msdos-visible`, `enabled: root.form-enabled`,
  `Palette.*` colours only) — the Boot combo model itself is unchanged,
  the new modes were already listed.
- **Write-time support (fail closed)** — a plan the GUI can produce must
  also be executable, so the gates key on the documented signal
  (`standalone_plan`: empty image path + freedos/msdos/none bootloader
  step + no write step). `furus_helper::validate` skips rule 6
  (`check_image`) and `verify_image_digest` for such a plan;
  `furus-cli`'s preflight skips `check_image` the same way. The
  fail-closed complement: an empty image path with an image-bound
  bootloader is refused by both gates with the **same pinned
  message**, code `invalid_step` in the helper and kind `invalid_plan`
  in the preflight: "the plan carries no image reference; this
  bootloader transfers an image - rebuild the plan".
  Every other rule still runs: travel shape, options/filesystem
  compatibility, `msdos_dir` shape (rule 7), device identity, the
  independent safety verdict and the `show_all`/serial gate. The
  executor still validates the folder *contents* (`IO.SYS`,
  `MSDOS.SYS`, `COMMAND.COM`) at install time through `MsDosFiles::load`,
  which the GUI's `check` mirrors exactly.
- **Tests** (all headless) —
  `planner::tests::build_plans_standalone_media_without_a_write_step`,
  `build_refuses_no_image_with_an_image_bound_bootloader`,
  `build_refuses_persistence_without_an_image`,
  `standalone_plan_keys_on_the_empty_path_and_the_imageless_modes`;
  `boot::msdos::tests::check_accepts_a_complete_folder_without_reading_
  bytes` and `check_refusals_match_the_load_contract_exactly` (the
  parity pin); helper
  `validate::tests::a_standalone_non_bootable_plan_passes_validation`,
  `a_standalone_freedos_plan_passes_validation`,
  `a_standalone_msdos_plan_with_a_folder_passes_validation`,
  `an_empty_image_path_with_an_image_bound_bootloader_refuses`,
  `a_wiped_then_failed_plan_with_a_write_step_refuses_before_the_wipe`
  (the refused-before-any-step shape); CLI
  `commands::tests::preflight_image_skips_a_standalone_non_bootable_
  plan`, `preflight_image_skips_a_standalone_freedos_plan`,
  `preflight_image_refuses_an_empty_path_with_an_image_bound_
  bootloader`,
  `preflight_image_refuses_a_wiped_then_failed_plan_with_a_write_step`;
  GUI `state::tests::standalone_freedos_and_non_bootable_
  plan_without_an_image`,
  `standalone_msdos_plans_with_a_complete_folder`,
  `standalone_msdos_refuses_each_missing_file_by_name` (each missing
  file refuses naming it; the symlink slot refuses, parity delegated to
  the core pin),
  `switching_modes_clears_msdos_dir_and_stale_errors`,
  `standalone_plans_never_smuggle_windows_options` (Windows
  customization, WTG override and persistence all asserted absent), and
  `main_tests::start_plans_a_standalone_freedos_stick_without_an_image`
  (Session-level: the combo handler + START + confirmation gate).
- **Limitations** — everything is verified headlessly: `GuiState` /
  `Session` unit tests plus the offscreen render smoke (the window
  still builds and paints with the new row present, compile-checked
  only). **No interactive click-through was performed and the folder
  picker itself was never exercised without a display** (no Wayland
  display budget): the portal/fallback chain is compile-checked and its
  shared cancel rules are the already-tested ones. Helper-level
  acceptance of standalone plans is proven by unit tests over seeded
  fixtures, **not** by a privileged end-to-end write; the executor's
  standalone arms were not driven against real media here. Write-time
  behaviour beyond the gates (a real run of a standalone plan on a
  stick) remains unverified on hardware.

### slice 8/9 part a: filesystem and firmware magic probes

Rufus 4.16 grew a large magic-identification table for embedded and
SoC images (`FUN_14000b810`, `drive.c`); Furus's [`fsprobe`] knew none
of those families and its image report had no way to say "this raw
file is a U-Boot image". Slice 8a extends both halves of the magic
story, strictly as *recognition*: the filesystem kinds join
`fsprobe::FsKind` (the device-sampling path), the firmware tags get a
separate informational classifier (`fsprobe::FwKind`) surfaced on the
image report, and **nothing new refuses a write except the MD RAID
member**. No new crates; `furus-proto` and `PLAN_VERSION` untouched.

- **Five new `FsKind` variants** (`crates/furus-core/src/fsprobe.rs`),
  each with its exact probe window inside the pre-existing 64 KiB
  `Sample::prefix` — the read budget needed **no growth**, because
  `furus-linux`'s `WINDOW_MAIN` (64 KiB, one pread, one per area) and
  the per-partition windows already reach `0x1004`, the farthest new
  offset (`0x1000 + 4`):
  - `Cramfs` — magic `0x28cd3d45` (little- **or** big-endian) at
    offset `0x0` only, plus the 16-byte `signature` field
    `"Compressed ROMFS"` at superblock+16. Evidence: the magic
    `0x28cd3d45` from the decompiled Rufus 4.16 `FUN_14000b810` table
    (`~/.gemini/antigravity/brain/dd40b066-6def-4edd-958c-610bfb8bf2bb/scratch/rufus-4.16/decompiled/functions/0x14000b810.c`);
    the signature field from the Linux UAPI header
    `/usr/include/linux/cramfs_fs.h`
    (`__u8 signature[16]; /* "Compressed ROMFS" */`, offset 16 in
    `struct cramfs_super`). The tag requirement is stricter than
    Rufus (which compares the bare `u32`): images built with the
    reserved `CRAMFS_FLAG_WRONG_SIGNATURE` flag deliberately fail
    here — a false negative by design, never a false positive. A
    second placement at `0x200` ("behind a preamble") was considered
    during review and **dropped for lack of evidence**: the decompile
    only compares offset 0 and the UAPI header defines no preamble
    before the superblock, so nothing in the evidence supports the
    variant (pinned by a test that a well-formed superblock at
    `0x200` stays unrecognised).
  - `Apfs` — ASCII `NXSB` at `0x20` (the APFS container "NX superb
    block"; Rufus's `strncmp("NXSB", buffer+8*4, 4)` in the same
    decompile).
  - `Erofs` — little-endian `u32` `0xE0F5E1E2` at `0x400`; `F2fs` —
    little-endian `u32` `0xF2F52010` at `0x400` (both from the same
    `FUN_14000b810` second-window read at `base+0x400`, constants
    `-0x1f0a1e1e` and `-0xd0adff0` in the decompile).
  - `MdRaid` — little-endian `u32` `0xa92b4efc` at `0x1000` (the
    Linux MD v1.2 superblock location for a member device) **and**
    at `0x0` (the v1.1 location); the same magic serves both
    placements (constant from the decompile's `0xa92b4efc` = "MD
    RAID"; the offsets are the md v1.x layouts the scope pins). The
    `fc 4e 2b a9` magic at offset 0 is disjoint from every other
    offset-0 magic already probed (CramFS `45 3d cd 28` LE /
    `28 cd 3d 45` BE, XFS `58 46 53 42` — everything else probes at
    a non-zero offset or a different window), so the v1.1 slot
    cannot reclassify an existing answer. The v1.0 placement
    (superblock at the **end** of the device) remains uncovered.
  Detection order: the five run after the established families in
  `probe()` (after LVM2, before the `+64K`/`+128K` far windows) —
  their magics and windows are disjoint from everything above, so
  every pre-S40 answer is byte-identical (pinned by the untouched
  negative-set tests).
- **Refusable policy** — only `MdRaid` joins
  `FsKind::refusable()` alongside `Lvm2`/`Btrfs`/`Xfs`/`Zfs`: an
  active RAID member is volume-manager metadata exactly like an LVM2
  physical volume (the array's identity lives in the superblock, so
  a wipe is not a reformat but destruction). `Apfs`/`Erofs`/`F2fs`/
  `Cramfs` are filesystems — erasable data like FAT or ext — and are
  deliberately **not** refusable, matching the existing policy where
  only the systems the rewrite cannot create are protected. The
  verdict chain (`safety.rs` rule 9 `refused_filesystem`) picks them
  up unchanged through `FsKind::refusable()`; no verdict code moved.
- **Firmware/embedded classifier** (`fsprobe::FwKind` +
  `fsprobe::probe_firmware`, same file) — purely informational,
  never consulted by any write path and never refusable. Every tag
  is exactly four bytes at offset 0, so the kinds are mutually
  exclusive and a short buffer answers `None`. Constants all come
  from the decompiled `FUN_14000b810` table, which compares the
  little-endian read `u32` at offset 0 — so the byte order below is
  the **on-disk** order:
  - `uimage` — `27 05 19 56` (U-Boot legacy `uImage`, BE
    `0x27051956`);
  - `fdt` — `d0 0d fe ed` (Flattened Device Tree / U-Boot FIT, BE
    `0xd00dfeed`);
  - `android_sparse` — `3a ff 26 ed` (LE `0xed26ff3a`);
  - `avb` — ASCII `AVB0` (Android Verified Boot);
  - `qualcomm` — ASCII `QCDT` (Qualcomm Device Tree);
  - `rockchip_resource` / `rockchip_kernel` / `rockchip_parameter` /
    `rockchip_firmware` — ASCII `RSCE` / `KRNL` / `PARM` / `RKFW`;
  - `amlogic` — ASCII `@AML`;
  - `allwinner` — ASCII `eGON`;
  - `mediatek` — `88 16 88 58` and `mediatek_extension` —
    `88 16 89 58` (LE encodings of the decompile's `0x58881688` /
    `0x58891688`; the extension bytes were mis-pinned as
    `89 16 88 58` in the first draft and corrected — the two tags
    differ only in the third byte, pinned by a literal-bytes test).
  **Deliberately omitted** (present in Rufus 4.16's table, outside
  this slice's scope, not invented — stated plainly): the Device
  Tree Overlay tag `0xd7b7ab1e` (on-disk `d7 b7 ab 1e`), SquashFS
  (`0x73717368`, on-disk `hsqs`), and the LUKS1 tag (`0x534b554c` —
  the little-endian read of ASCII `LUKS`, `4c 55 4b 53`, the LUKS1
  header magic; the first draft wrongly glossed it as `LUSB` and the
  correct name was recovered in review). A LUKS-encrypted volume is
  therefore currently **neither recognised nor refused**: it is out
  of scope for this slice, and nothing in the report implies it is
  safe — it is simply not named, like any other unrecognised magic.
  All five scope-listed vendors (Rockchip, Amlogic, Allwinner,
  MediaTek, Qualcomm) were readable in the evidence and are all
  implemented; nothing was invented.
- **Report surface** (`crates/furus-core/src/report.rs`) —
  `ImageReport` gained `firmware: Option<FwKind>`, appended last,
  `#[serde(skip_serializing_if = "Option::is_none")]`, so
  `analyze --json` stays byte-compatible for every image that carries
  no tag (all ISO/UDF images, and raw images without a tag). It is
  filled only on the **raw** arm of `analyze` (`analyze_file`
  delegates there): one `read_exact_at` of at most `0x2000` bytes at
  offset 0, window-clipped to the volume length (a short image reads
  the bytes it has; a zero-byte image skips the read), then
  `probe_firmware`. 8 KiB is the slice's bounded budget — the
  `0x1000 + 4` reach the filesystem offsets need rounds up to one
  8 KiB window; one pread, no loops. The field is a label only: no
  write path, gate or verdict reads it, and "nothing is refused" is
  pinned by the raw-uImage test asserting `kind` stays `"raw"` and
  analysis returns `Ok`. Human `analyze` output adds exactly one
  line, `firmware: <tag>`, only when a tag matched
  (`crates/furus-cli/src/output.rs` `firmware_line`, printed in both
  human arms of `cmd_analyze`; the tag is an in-code literal, never
  image text, so no sanitising is involved).
- **Tests** — `fsprobe`: EROFS/F2FS at `0x400` with a decoy and a
  truncated 0x403-byte buffer; CramFS in **both byte orders at
  offset 0** with the signature, plus bare-magic, wrong-magic,
  truncated negatives and a `0x200`-placement negative pinning the
  dropped variant; APFS at `0x20` with an off-by-one decoy and a
  truncated 0x23-byte buffer; MD RAID at both `0x0` (v1.1) and
  `0x1000` (v1.2) with an offset-0 disjointness pin, a `0x0FFC`
  decoy and a truncated 0x1003-byte buffer; all 13 firmware tags
  matched plus first-tag-byte decoys and short/empty-buffer
  negatives; the two MediaTek tags additionally pinned against
  literal on-disk bytes (`88 16 88 58` / `88 16 89 58`), not
  constant-vs-constant; `as_str` JSON-tag pins for both enums; the
  `refusable` table now covers all 20 kinds. `report.rs`:
  `raw_uimage_carries_the_firmware_tag_informationally_only` (uImage
  magic at 0 → tag set, `kind: "raw"`, toml round-trip present;
  blank raw volume → field absent from the serialised form) and
  `iso_image_with_a_uimage_magic_takes_the_iso_arm_without_a_firmware_field`
  (uImage magic spliced into an ISO fixture's system area → `kind:
  "iso"`, no `firmware` key serialised). CLI:
  `firmware_line_prints_only_when_present`.
- **Verification** — all headless, all gates green at HEAD `1159efa`
  plus this slice (re-run after the review fixes), nothing committed:
  `cargo fmt --all -- --check` (exit 0), `cargo clippy --workspace
  --all-targets -- -D warnings` (exit 0), `cargo test -p furus-core
  fsprobe` (24 passed), `cargo test --workspace` (2347 passed,
  0 failed), `cargo xtask contract --check` ("contract: all
  identifiers match the single source of truth").
- **Limitations** — magic-only recognition, like the rest of
  `fsprobe`: a deliberately hostile buffer can still carry a magic
  far from any real superblock, and the CramFS signature requirement
  trades coverage of `CRAMFS_FLAG_WRONG_SIGNATURE` images for a
  lower false-positive rate. The firmware tags are checked at
  offset 0 of the *raw image only* — a tag inside a partition (or
  behind a partition table) is out of scope for this slice, as is
  any Rufus tag beyond the four-byte offset-0 set listed above.

### slice 8/9 part b: USB link diagnostics

Rufus 4.16 labels every device with its USB generation and negotiated
speed (the 4.16 ChangeLog: *"Finally report USB 3.2+ devices (USB 3.2 =
20 Gbps, USB 4.0 = 40 Gpbs, USB 4.1 = 80 Gbps - See, USB Forum, it's
really NOT that hard!)"*). On Linux the kernel publishes both facts for
free on the USB device node — the `speed` attribute (Mbps, e.g. `480`,
`5000`) and the `version` attribute (the device's `bcdUSB`, e.g. `2.00`,
`3.20`). Slice 8b reads both during discovery and surfaces them in the
CLI list, the GUI device list and the status line. No new crates; no
protocol or plan changes; `--json` output only grows the two new `Device`
fields.

**Evidence base** (all read directly, not inferred): Rufus 4.16
`src/dev.c` carries the two display tables —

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

— and `dev.h` pins the speed enum (`USB_SPEED_LOW_1_5M // USB 1.0` …
`USB_SPEED_HIGH_480M // USB 2.0` … `USB_SPEED_SUPER_80G // USB 4.1`).
The device list labels a device with `usb_version[props.current_speed]`,
i.e. **Rufus keys the generation label off the negotiated speed, not the
device's own `bcdUSB`**, and its downgrade note (`dev.c`) prints
`NOTE: This a %s (%s) device operating at %s speed (%s)...` whenever
`max_speed > current_speed` (`max_speed` = `version_to_speed(bcdUSB)`).

- **The `USB 2.1` ambiguity, stated plainly** — because Rufus keys the
  label off speed, its 480 Mbps rung *displays* `USB 2.1` for **every**
  high-speed device, including one reporting `bcdUSB 2.00`
  (`version_to_speed` folds `0x0200`/`0x0201`/`0x0210` into
  `USB_SPEED_HIGH_480M`). Its own `dev.h` comment calls that same rung
  `USB 2.0`, which contradicts the display table. So: `2.10` →
  `USB 2.1` is the one 2.x mapping the display table evidences;
  `2.00` → `USB 2.0` is **inferred** (from the `dev.h` comment and the
  bcdUSB semantics), not from any Rufus display string. Furus resolves
  the conflict by deriving the label from the version the device itself
  reports (`crates/furus-linux/src/model.rs::usb_generation_text`) and
  never from the speed; the speed is only ever used for the Mbps/Gbps
  text (`usb_speed_text`). Every other rung (`1.0`, `1.1`, `3.0`–`3.2`,
  `4.0`, `4.1`) is speed-index evidence from the same table. The parse
  is bcdUSB-aware: the minor's **tens digit** carries the generation
  step (`3.20` = USB 3.2, `2.01` folds into USB 2.0 — the same folding
  Rufus's `version_to_speed` applies), and a one-digit spelling (`4.1`)
  already carries it. A version the table does not know yields `None`
  everywhere — no guessed label.
- **Reading the facts** (`crates/furus-linux/src/sysfs.rs`) —
  `usb_link_of` walks the *resolved* device path upward (the transport
  chain) until one sysfs node carries **both** `speed` and `version` —
  the USB device node, the same level `vid_pid_of` finds
  `idVendor`/`idProduct` on — and reads both. Both attributes go through
  the shared `attr_text` boundary (`device_text` sanitiser), so a
  hostile `version` can never fake a generation ("3.20\x1b" parses as
  nothing, and `usb_link_text` degrades to the speed alone). The walk
  is gated on `device.usb` (final, post-udev-merge), which keeps
  "a non-USB device reads `None`" true even for a non-USB chain with
  same-named decoy attributes. Missing attributes / missing node /
  non-USB ⇒ `(None, None)` — a normal fact, never an error, like every
  other discovery read.
- **Model fields** (`model::Device`, appended last, each
  `#[serde(default, skip_serializing_if = "Option::is_none")]`) —
  `usb_version: Option<String>` (the raw sysfs spelling, e.g. `"3.20"`)
  and `usb_speed_mbps: Option<u32>` (integral Mbps; the fractional
  low-speed value `1.5` **cannot be carried in an integer field and
  reads as `None`** — the Rufus wording `1.5 Mbps` is still pinned by
  `usb_speed_text`, which classifies on the raw sysfs spelling, the
  same decimal string an integral `usb_speed_mbps` renders to).
  `--json` therefore only changes for devices whose link was actually
  read; and because `serde_json`'s map is alphabetical, the wire keys
  appear as `usb_speed_mbps` then `usb_version` (presence is what the
  skip-attrs pin, not order).
- **Pure formatting** (`model.rs`, shared by CLI and GUI):
  `usb_speed_text` (the Rufus speed wording, unknown ⇒ `None` instead
  of the `"???"` placeholder), `usb_generation_text`, `usb_link_text`
  (`USB 3.2 (10 Gbps)`; part-alone when only one fact is known; the
  `version` passes `device_text` again here, defence in depth) and
  `usb_speed_warning` — the non-fatal downgrade note, firing only when
  a *known* 3.x/4.x version runs at ≤ 480 Mbps and both facts are
  readable; message
  `USB 3.2 device running at USB 2.0 speed (480 Mbps); check the
  cable/port` (Rufus's note shape, reduced to one sentence; a speed the
  wording table does not know still warns with a plain `N Mbps`
  rendering). It never fires at 2.x, at 3.x on 5 Gbps, with either fact
  missing, or for an unknown future major (no label, no guess).
- **CLI** (`furus list`) — the seven-column human line keeps its exact
  shape; the link info is appended (`  USB 3.2 (10 Gbps)`, Rufus
  casing) only when read (`commands::list_device_line`, pure and
  unit-tested because `cmd_list` prints via `println!`). The downgrade
  note prints right after its device's line in the established
  `warning:  ` style (`commands::usb_warning_line`). `--json` is
  untouched apart from the two fields.
- **GUI** — the device row label (`device_label`) and the info line
  both append the link text only when read; `DeviceSelection` carries
  `usb_version`/`usb_speed_mbps` so the rendering needs no second
  lookup. The downgrade note rides the existing transient note (status
  line) at the moment it matters — user selection
  (`Session::select_device`) — replacing that path's previous
  unconditional `note = None`; a healthy link keeps the note cleared.
  No new colours, text only, everything headless-testable (the text
  building lives in the shared `model.rs` helpers plus `GuiState`'s
  selection copy, both tested).
- **Tests** — `model.rs`: the full speed table incl. `1.5 Mbps` and
  `80 Gbps` with unknowns, the generation table incl. `2.00`/`2.01`/
  `2.10` and `4.1`, link-label join/part-alone/hostile-byte cases, and
  the warning firing exactly at 3.x/4.x ≤ 480 (and not at 2.x, 5 Gbps,
  missing facts or unknown majors). `sysfs.rs` (fixture trees):
  speed/version variants `480`/`5000`/`20000`/`80000`/`1.5` ×
  `2.00`/`3.00`/`3.20`/`4.00`, the missing-node ⇒ `None` case, and the
  non-USB decoy-attribute gate. CLI: human line with/without link info,
  the `warning:` line (and its absence on healthy links), and the two
  JSON fields only-when-present. GUI: label with/without link (incl.
  the hostile-version degradation) and the note on selection (warn /
  stay silent).
- **Verification** — all headless, nothing committed. Gates quoted in
  the handoff (`docs/handoffs/HANDOFF-S40-4.16-slice-8b.md`); one
  pre-existing environmental failure is documented there.
- **Limitations** — the generation label is derived from `version`
  only; when a node carries only `speed` (both must be present to stop
  the walk) no generation is claimed. `usb_speed_mbps` cannot carry the
  fractional `1.5`, so a low-speed device's speed is unknown to the
  field (the wording itself stays testable in `usb_speed_text`); real
  storage devices do not negotiate at 1.5 Mbps. The downgrade note is
  discovery-time information: it does not feed the safety verdict, the
  planner or any write path.

### slice 9/9 part a: device export core

Rufus 4.16's last functional gap is the *inverse* of a write: "Save
drive to image" — read a source once, top to bottom, and hand it back
as a raw file or a Fixed-VHD container. Slice 9a delivers the
furus-core half of that job (the CLI wiring is part b, waiting on a
separate handoff): a new `crates/furus-core/src/export.rs` with the
streaming copy, the Fixed-VHD footer builder and the export-destination
open rules. No new crates; no protocol, plan or helper changes;
`furus-proto` untouched; `unsafe` still forbidden crate-wide.

- **Streaming copy** (`export_to_raw`): any `Read + Seek` source is
  rewound to offset 0 and copied through one fixed 1 MiB buffer (the
  S03 digest budget) into any `Write` sink with exact-length
  semantics — every chunk is filled to its full size, an EOF before
  `length` refuses naming *both* counts ("export source ended after
  2097152 of the 4194304 requested bytes"), never zero-padded —
  `cancelled` (the `&dyn Fn() -> bool` convention every pipeline step
  uses) is checked before each chunk and reports bare
  `CoreError::Cancelled`, and `progress` is called once per written
  chunk with `(done, total)`. It never writes past `length`. I/O
  failures keep the errno via `CoreError::Io` under the pathless
  placeholders `<export source>` / `<export destination>` (the
  `"<sha256 reader>"` convention from the digest helpers — a generic
  `R: Read` carries no path to name).
- **Fixed-VHD export** (`export_to_vhd`): raw export first, then the
  512-byte `conectix` footer appended; the return value is
  `length + 512` and progress covers the data chunks only. The
  footer's original/current size is the *exact* source length, so a
  save-to-image job never invents bytes the source did not carry.
- **Footer builder** (`fixed_vhd_footer`, 512-byte array, every field
  a fixed-length `copy_from_slice`): cookie `conectix` big-endian,
  features `0x00000002`, version `0x00010000`, data offset
  `0xFFFFFFFFFFFFFFFF` (fixed disks carry no dynamic header), caller
  timestamp (the VHD epoch: seconds since 2000-01-01 00:00:00 UTC),
  creator app `frus`, creator version packed major<<16|minor from the
  workspace version via the new `version::version_u32` (the patch
  segment has no footer slot), creator host OS `Lnux`, both sizes
  big-endian, CHS geometry, disk type 2, the caller's GUID copied
  verbatim, saved state `0`, then the one's-complement big-endian
  checksum over the first 511 bytes (checksum field excluded) stored
  at offset 64. A zero virtual size refuses.
- **CHS geometry** (`chs_geometry`): the VHD spec's algorithm as
  QEMU implements it (`block/vpc.c calculate_geometry`, identical in
  master and v11.1.2, whose comment says exactly that). Sector count
  capped at `65535 × 16 × 255`; ≥ `65535 × 16 × 63` sectors takes 16
  heads / 255 sectors per track; smaller disks start at 17 sectors
  per track and fall back to 31, then 63, to keep cylinders under
  1024. **Measured cross-check** (real `qemu-img 11.1.2` footers,
  `qemu-img create -f vpc -o subformat=fixed`): 4 MiB → 121/4/17,
  64 MiB → 964/8/17, 512 MiB → 1041/16/63, 2 GiB → 4162/16/63,
  8 GiB → 16645/16/63 — each is this same algorithm after QEMU's
  *create-only* round-up loop (its convert must not truncate, so it
  bumps the requested sector count until the geometry covers it).
  The un-rounded algorithm (what a footer for an exact source length
  gets) is what `chs_geometry` implements: 4 MiB → 120/4/17,
  64 MiB → 963/8/17, 512 MiB → 1040/16/63, 2 GiB → 4161/16/63,
  8 GiB → 16644/16/63, the cap → 65535/16/255. The S15 VHD validator
  parses no geometry, so the difference is documented, not
  load-bearing.
- **Checksum**: the spec's one's-complement sum over the first 511
  footer bytes with the checksum field excluded. For a conforming
  footer with a zero reserved tail — this builder's always is — that
  equals the sum over all 512 bytes with the field zeroed, which is
  what both the S15 validator and QEMU's `vpc_checksum` compute.
- **Destination rules** (`open_output`): the path is examined with
  `symlink_metadata` (a symlink target refuses whether or not
  overwrite was asked), an existing entry is refused without
  `overwrite` (and only a regular file is overwritten — a directory
  or device node refuses), a fresh path is `create_new(true)` with
  mode `0o600`, and the parent must already exist. The overwrite arm
  deliberately does **not** open with `truncate`: a truncating open
  re-resolves the path without `O_NOFOLLOW`, so a leaf swapped for a
  symlink after the inspection would be followed and the link's
  target destroyed. Instead the existing file is opened `write(true)`
  *untruncated*, the descriptor's own metadata (`File::metadata`,
  i.e. `fstat`) is checked by `validate_opened_handle` — regular file
  plus equal `dev()`/`ino()` with the inspected `symlink_metadata` —
  and only then is `set_len(0)` issued on that validated handle, so
  nothing downstream re-resolves the path. A mismatch refuses naming
  the path and "the file changed while it was being opened"; the
  create-new arm needs none of this because `O_CREAT|O_EXCL` fails on
  an existing entry, symlink leaves included. Reuses the
  symlink-refusal stance of `windows::safe_paths` but is a small
  standalone helper because the mount-tree chain walker is scoped to
  paths under a mount root. `safety::judge` is deliberately **not**
  called on the export path: it is the *write-target* verdict (wipe
  semantics, mounts, system disk) and an export destination is an
  ordinary user-chosen file — the read side of a device (the
  eventual source) needs no judge either, because nothing here opens
  devices; the CLI in part b decides what may be read.
- **Tests** (15 in `export::tests`, all headless): every footer field
  at its spec offset; checksum equality with an independent
  full-512-except-field recompute plus a flipped-byte mutation
  mismatch; zero-size refusal; CHS vectors at 1 byte, 4 MiB,
  64 MiB, 512 MiB, 2 GiB, 8 GiB and the cap (both sides of it);
  raw export byte-identical with per-chunk `(done, total)` progress
  incl. a tail chunk; short source refusing with both counts named;
  cancellation before a chunk (and from the very start) returning
  `CoreError::Cancelled` with the partial output accounting kept;
  VHD export = source + footer, byte-compared, and round-tripped
  through `image::open_image` as `ImageKind::Vhd` with the exact
  virtual size; the builder's footer on a sparse 4 MiB file
  round-tripping the same way; `open_output` fresh-path `0o600`,
  existing-file refusal (file untouched) + overwrite truncation,
  symlink refusal under both overwrite settings, missing-parent and
  non-regular-target refusals, and `validate_opened_handle` with
  metadata captured from two distinct files (the same inode passes;
  a different inode refuses naming the path and leaving the
  inspected file untouched — the swap race itself needs a second
  process, so the comparison is what the test can reach).
- **External cross-check** (not a repo test, run by hand against
  `qemu-img 11.1.2`): a `furus-core`-built 4 MiB Fixed VHD opens
  under `qemu-img convert -f vpc -O raw` (qemu verifies the footer
  checksum at open) and the converted payload is byte-identical to
  the raw export; `qemu-img info` reads the exact 4 MiB virtual size
  from `current_size` (creator `frus` is not in qemu's CHS-size
  table, so current_size wins — the same reading Hyper-V and
  disk2vhd images get). qemu-img *info* without `-f` still labels
  the file "raw" because qemu's format probe only sniffs byte 0 and
  a fixed disk keeps its footer at the end — furus's own detector
  probes at size − 512 and is the authoritative reader here (the
  round-trip test pins that).
- **Verification** — all headless, nothing committed. Gates quoted in
  the handoff (`docs/handoffs/HANDOFF-S40-4.16-slice-9a.md`).
- **Limitations** — the streaming functions are pure plumbing: no
  buffering beyond the 1 MiB chunk, no fsync (a save job that dies
  mid-write leaves a partial file the caller owns; part b decides
  cleanup), no compression, no dynamic VHD (a save always produces a
  fixed container, which is also what Rufus does), and the creator
  version drops the patch segment because the footer field has only
  16+16 bits. Real-device read behaviour (reading from an actual
  block device through the CLI) is part b's slice; this slice's
  sources are ordinary `Read + Seek` values.

### slice 9/9 part b: helper and CLI export

The other half of slice 9: the save now runs **on the helper** and is
driven from the **CLI**, over the same D-Bus contract a plan write
uses. The unprivileged front end never reads the device itself (a
`/dev` node needs root anyway); the helper never opens an output
*path* — the front end owns the destination file, the helper receives
it as an already-open descriptor. No new crates; `unsafe` still
forbidden crate-wide (the workspace `deny` holds; no new `allow`).

- **Wire contract** (`furus-proto`): two new single-sourced
  identifiers in `crates/furus-proto/src/service.rs` —
  `POLKIT_SAVE_ACTION = "org.furuslinux.read-device"` and
  `ERROR_INVALID_SAVE = "org.furuslinux.Error.InvalidSave"` — plus a
  new `save` module exporting `SaveFormat { Raw, Vhd }`, the one
  spelling of the container tags the CLI flag, the D-Bus argument and
  the helper's parser all share (ASCII case-insensitive
  `raw`/`vhd`; anything else refuses). The request is deliberately
  *not* a `Plan`: a save is one read-only stream, and a plan's
  confirm-hash machinery would be dead weight.
- **Polkit**: the read action is **separate from the write action**
  on purpose — reading a device into an image is a smaller grant than
  writing one, so a caller allowed to save must not thereby be
  counted as one allowed to wipe, and vice versa (the helper refuses
  to guess; each method carries its own action). Declared in
  `packaging/polkit/org.furuslinux.policy` as
  `org.furuslinux.read-device` ("Read a disk device and save it to an
  image file", `auth_admin_keep`, same defaults as the write action)
  — `xtask contract --check` stays green because it only asserts the
  write action's presence. `PolkitAuthorizer` gained
  `for_action(action, connection)` (`new` keeps the write action);
  `Registry` gained a `read_authorization` gate plus a
  `with_read_authorization` builder, whose default is **the write
  gate** — a stricter fail-closed fallback, so a registry that never
  says otherwise refuses saves rather than serving them through an
  unintended hole; `serve()` wires the real read action
  (`PolkitAuthorizer::for_action(furus_proto::POLKIT_SAVE_ACTION, …)`).
- **`StartSave`** (`Helper1` at `/org/furuslinux/Helper1`): takes
  `(device: String, format: String, length: u64, destination:
  zbus::OwnedFd)` and replies with the session id, exactly like
  `Execute` (polkit-prompting authorization plus parsing run on a
  short-lived `furus-save-accept` thread behind the `Handoff`; the
  runtime task only awaits). The **destination is an already-open
  write fd the unprivileged caller opened itself** with
  `furus_core::export::open_output` (symlink refusal whether or not
  overwrite was asked, `create_new` at mode 0600, dev/ino-validated
  overwrite — never a silent replace); the helper converts the wire
  fd to an owned fd and a `File`, and **never opens an output path
  string** — so the caller keeps full control over what file receives
  the image and what happens to its partial remains.
- **Service layer** (`Registry::start_save`): mirrors `execute` in
  order — read-action authorization first (an unauthorized caller
  learns nothing about the source), then the **same single busy
  claim** (a save occupies the service like a plan run: one job at a
  time; a running write refuses a save `Busy` and vice versa), then
  request parsing (`SaveRequest::parse` → `InvalidSave` on a blank
  device, an unknown format, a zero length, claim released before the
  error returns), then a `furus-save` worker thread whose shape is
  `WorkerRun`'s minus everything a *write* needs and a read does not:
  no image-digest verify, no host unmount (mounts never gate a read),
  no mount-namespace isolation. The session is
  `session::Session::create(root, None)` — the signature became
  `Option<&Plan>` so a save session claims the **same single-session
  flock** and 0700 directory without sealing a plan copy it does not
  have; publish-before-report, the shared `Claim`/`Opening`/
  `finish_run` plumbing and therefore the owner-scoped
  `Cancel(caller, session_id)` all work unchanged.
- **Read side** (`furus-helper/src/save.rs`, `open_source`): the
  `symlink_metadata` leaf gate runs **before any open** and refuses a
  symlink with its own sentence, and a leaf that is neither a regular
  file nor a block device (directory, fifo, socket, char device) with
  the kind sentence — no fd is opened for a refused kind. The open
  itself is `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` (rustix)
  — **never write** — where `O_NOFOLLOW` catches a link swapped in
  after the check and `O_NONBLOCK` keeps a swapped-in FIFO from
  parking it: a bare `O_RDONLY` open of a writer-less FIFO blocks
  until a writer appears, which no `Cancel` can interrupt, while the
  non-blocking open returns at once (the flag has no effect on regular
  files and block devices, per `open(2)`). Belt and braces over the
  pre-open gate, the *opened handle* (fstat, not a path re-read) must
  also be a regular file or a block device, so a leaf swapped in after
  the check is refused rather than streamed. `safety::judge` is
  deliberately **not** called: it is the *write-target* verdict
  (wipe semantics, mounts, system disk) and none of those questions
  applies to a read — the checks above are the complete read-side
  identity gate (a link may not redirect a root read, and only the
  two node kinds the export streams over are accepted; the actual
  length re-check below closes the size race). The advisory length
  is re-checked against the **actual** length — a regular file's own
  fstat, a block device's sysfs capacity via
  `furus_linux::probe_device` over the same discovery view a plan
  validates with (a block node's fstat size is 0); a block device
  outside sysfs discovery refuses rather than guessing. A mismatch
  refuses **naming both counts** ("save source X is N bytes but the
  caller planned M bytes: the inspection changed under the request;
  nothing was written") before a byte moves.
- **The read grant's real scope (review note)**: `open_source`
  checks the leaf's *kind* and identity, not *which* device was
  named — the path is not matched against a fresh `furus_linux`
  enumeration the way a plan's device is (`validate::resolve_device`:
  the kernel name and the `/dev/<name>` node path must both match).
  So `org.furuslinux.read-device` buys "the helper opens this path
  read-only as root and streams it to a file the caller already
  owns": any block device (the internal disk and LVs included) *and*
  any regular file root can read (`/etc/shadow`, another user's
  keys). Under the shipped policy that is not a boundary crossing —
  `auth_admin_keep` means the caller authenticated as an
  administrator, who can read those files directly — but it is wider
  than the action's own description ("Read a disk device") implies,
  so a deployment must not delegate `read-device` to a group it would
  not delegate root-level *reads* to: it is a smaller grant than
  `write-device` in what it can *destroy* (nothing, the source is
  opened `O_RDONLY`), not in what it can *disclose*. Narrowing it to
  enumerated block devices — and letting the unprivileged CLI copy a
  regular-file source itself — is the follow-up. The destination side
  is sound either way: the helper writes only through the fd the
  caller opened, so what it may write stays bounded by the caller's
  own file permissions.
- **A FIFO source no longer hangs the open (review note, fixed)**:
  slice 9b made the node-kind refusal on the *opened handle*, so
  `open(2)` ran first and `O_RDONLY` without `O_NONBLOCK` parked the
  `furus-save` thread on a FIFO until a writer appeared — with the
  busy claim held and no `Cancel` able to interrupt `open`, so a
  direct `StartSave` caller holding the read grant could keep the
  helper busy until it was restarted (`furus save` never reached it:
  the CLI pre-checks the source kind, `source_length`, exit 2). The
  kind gate now runs on the pre-open `symlink_metadata` and the open
  carries `O_NONBLOCK`, so a FIFO — named directly or swapped in after
  the check — is refused instead of parked;
  `save::tests::a_fifo_source_refuses_instead_of_parking_the_open`
  creates a real FIFO (`mkfifo`) and pins the refusal.
- **Streaming and events**: `furus_core::export` (slice 9a) runs
  unchanged; progress is one `Progress` event per 1 MiB chunk on the
  dedicated step op **`"save"`** (step index 0, `total` = the checked
  length), bracketed by `save: opening …` / `save: wrote …` log
  lines, all through the existing `SignalSink` → `Progress`/`Log`/
  `Done` signals. Cancellation is the shared `exec::Cancel` the
  D-Bus `Cancel` method sets, probed before every chunk. On
  cancellation or failure the partial destination is **left as is** —
  the helper never deletes a caller-owned fd's file — and the error
  says so: a bare cancellation gets a `warn` log ("cancelled: the
  partial destination file is left as is (the caller owns it)") plus
  `Outcome::Cancelled`; a failure's message gets
  "; the partial destination file is left as is (the caller owns it)"
  appended by the reused `pipeline::outcome_from_core_error` mapping.
  The VHD flavour draws a fresh GUID per export (`Uuid::new_v4`) and
  the footer timestamp from the clock clamped into the footer's u32.
- **CLI** (`crates/furus-cli/src/save.rs`):
  `furus save --device <DEV> --output <PATH> [--format raw|vhd]
  [--overwrite]`; an omitted `--format` defaults from the output
  name — a `.vhd` extension (ASCII case-insensitive) means Fixed VHD,
  anything else raw. Order of refusals, all bus-free: the advisory
  source length (block device → the same `probe_device` facts `plan`
  uses; regular file → its own metadata; anything else device class,
  exit 2), then the `open_output` destination (an existing file
  without `--overwrite` exits 1 with open_output's "pass overwrite
  to replace it" sentence; a symlink refuses outright) — only then
  the bus. The command installs the write path's SIGINT flag
  (`furus_linux::Cancel`) and turns it into exactly one
  `Cancel(session_id)`; a cancel of an already-finished session is
  success (the GUI's rule). `--json` streams one `Event` object per
  stdout line — the same JSONL contract `write --json` keeps — and
  failures go to **stderr in both modes** so the stream stays
  parseable (the `write` rule extended to `Save`); human mode
  prints the `HumanReporter`-shaped progress line (1 Hz throttle) on
  stderr and one outcome line on stdout. Exit codes are the outcome
  table: 0 ok, 3 refused (polkit denial is safety class, naming the
  read action), 4 failed, 6 cancelled; transport failures (no bus,
  helper went away, signal stream ended) are I/O class with the
  partial-file sentence where it matters.
- **The D-Bus client** mirrors `furus-gui/src/ipc/dbus.rs` rather
  than inventing a new one: both signal streams (the helper's events
  and the bus driver's `NameOwnerChanged`) are subscribed **before**
  the `StartSave` call, the reply's sender is recorded as the
  session's owner, and a release/replacement of exactly that owner
  fails the run closed instead of waiting for a `Done` that can
  never come. zbus 6 is async-only; the client drives it with
  `zbus::block_on` on the CLI's own (non-runtime) thread, the same
  rule the GUI transport obeys.
- **Tests** (all headless, no bus, no root): the helper's
  `save::tests` cover request parsing (blank device, unknown format,
  zero length, trimming), the raw save of a fixture file
  byte-identical with the per-chunk `(done, total)` progress pinned
  on the `"save"` step, the VHD save = bytes + footer accepted by
  `furus_core::image::open_image` with the exact virtual size, a
  mid-stream cancellation (a sink that sets the shared flag on the
  first progress event) ending `Cancelled` with exactly one
  partial-file warning and a real 1 MiB partial file left on disk, a
  symlinked source refused with its target untouched, a directory
  source refused, and an advisory-length mismatch refusing naming
  both counts with nothing written. `dbus::tests` gains the wire
  pins for the two new identifiers, the denied-save refusal naming
  `org.furuslinux.read-device`, the malformed-request refusals
  releasing the claim, the busy cross-claim in **both** directions
  (a parked write refuses a save, a parked save refuses a write),
  owner-scoped cancellation of a parked save (a foreign caller is
  refused without learning the save exists), and one end-to-end save
  through `Registry::start_save` **with a real opened fd passed as
  the destination** — byte-identical output and the exact progress
  stream. The CLI's `save` tests cover the format defaulting, the
  source-length rules, the exit mapping, the human outcome line and
  the pure D-Bus signal decoding (`zbus::Message` builders, the GUI
  tests' style) plus the owner-watch and error-class decisions.
- **fd-over-a-real-bus round trip**: this environment has **no
  system bus and no polkit**, so no in-repo test can exercise the
  live helper; the fd plumbing is pinned in-repo by the
  direct-call harness above (a real opened fd flows into
  `run_save`/`start_save` and the export writes through it). A
  throwaway probe *outside the repo* (`/tmp/opencode/fdprobe`, zbus
  6.2.0, a two-connection server/client pair over the session bus at
  `DBUS_SESSION_BUS_ADDRESS`, one method taking `zbus::OwnedFd` plus
  a payload and writing through the received descriptor) ran green:

  ```
  REPLY wrote
  FD_ROUND_TRIP_OK 64 bytes through the fd
  ```

  — i.e. zvariant 5.15.1 / zbus 6.2.0 pass a file descriptor inside a
  method argument over a real bus in both directions (the caller's
  fd is cloned out of the message, the server writes through its own
  copy). The probe says nothing about the *system* bus or polkit,
  which it did not exercise; system-bus fd forwarding (dbus-daemon's
  fd negotiation) is the one link still only documented, not
  measured.
- **Verification** — gates all green, nothing committed: `cargo fmt
  --all -- --check` clean; `cargo clippy --workspace --all-targets
  -- -D warnings` clean; `cargo test -p furus-helper` 181+11 passed /
  0 failed; `cargo test -p furus-cli` 36+75 passed / 0 failed;
  `TMPDIR=/var/tmp/furus-test-tmp cargo test --workspace
  --no-fail-fast` 30 suites, 0 failures; `cargo xtask contract
  --check` all PASS. (One pre-existing CLI integration test fails
  under a full `/tmp` with `Disk quota exceeded` and passes under
  the gate's `TMPDIR` — an environment note, not a code change.)
- **Limitations** — a save is whole-node only (a partition path
  resolves no sysfs facts and refuses naming the size, which is
  honest but could name "whole disk" more kindly); the source path is
  trusted as named (see "the read grant's real scope" above); the CLI
  cannot cancel without the SIGINT handler reaching the bus (a hung
  bus call blocks the loop, like the GUI's); no fsync before the `Done`
  (the kernel's own writeback is trusted, as `write`'s pipeline does);
  and the partial-file sentence is the helper's only cleanup statement
  — the caller's file is never touched, which is the contract, not a
  gap.

### slice 9/9 part c: GUI save action

The GUI half of the read-only device export (Rufus 4.16's "Save drive
to image"): a **SAVE** button beside the drive selector that picks a
destination with a save dialog, opens it with the export rules, and
streams the helper's `StartSave` events into the existing run
machinery. The write path's UI logic is reused rather than forked:
`Run::begin_save` moves the same state machine straight to `Running`
(a save has no plan and no confirmation gate — polkit authorizes the
helper's `StartSave` on its own `org.furuslinux.read-device` action),
the helper's `save`-tagged progress maps onto a new
`StepLabel::Save`, `Run::cancel` and the footer Cancel button cancel a
save exactly like a write, and `run_view`/`render` render it unchanged.

**Everything that decides** is pure and headless-tested in the new
`furus_gui::save` module; the Slint side only mirrors:
- `format_from_extension` — `.vhd` (ASCII case-insensitive) means
  Fixed VHD, everything else (`.img`, no extension) is raw, the same
  default `furus save` applies;
- `default_save_filename(path, date_compact)` —
  `<device-basename>-<YYYYMMDD>.vhd`; the basename is sanitised
  (non-portable characters → `_`; an empty or all-underscore stem
  degrades to `device`) and the date is **UTC** via
  `furus_core::log::format_timestamp` (std has no local timezone
  database; the name is a suggestion, so a UTC today is honest);
- `save_button_enabled` / `save_disabled_reason` — the matrix
  (device selected ∧ no run in flight ∧ no save dialog open), with the
  first blocking reason appended to the status line when disabled;
- `overwrite_policy(confirmed, path)` — an existing destination is
  replaced only when **the dialog itself confirmed the replacement**
  (the portal's save mode, `zenity --confirm-overwrite` and
  `kdialog --getsavefilename` all ask before returning). The existence
  probe is `symlink_metadata`, matching
  `furus_core::export::open_output`, which then applies its own rules
  again on the opened handle.

**Dialog** (`picker::pick_save_path`): the XDG portal
`FileChooser.SaveFile` with `current_name` and an extension-hint
filter list (`vhd_only_hint` restricts the hint to `*.vhd`), falling
back to `zenity --file-selection --save --confirm-overwrite
--filename=…` then `kdialog --getsavefilename` under the picker's
established chain rules (a user cancel is terminal; only a technical
failure falls through). A non-absolute result is refused instead of
opening a second dialog. `portal_open` was factored into a shared
`portal_file_dialog` so the save variant adds only `current_name` and
the `SaveFile` method; `legacy_pick` now takes owned argument strings.

**Transport** (`ipc`): `SaveRequest { device, format, length }` plus a
`HelperTransport::start_save(request, fd)` trait method whose default
is `Unavailable`; `TransportChoice::Pkexec` refuses explicitly (the
one-shot pkexec mode has no save channel — **a save is D-Bus only**).
`DbusTransport::start_save` mirrors `start`: both signal streams are
subscribed before `StartSave`, the reply's sender becomes the watched
owner (a release/replacement fails the run closed), and the shared
event pump was factored out of `run_session` as generic
`stream_events` (zbus 6 yields plain `Message` from `SignalStream` and
typed `NameOwnerChanged` from the generated stream). The GUI opens the
destination itself (`open_output`, symlink refusal, create-new at
0600, dev/ino-validated overwrite) and passes the fd in the method
call, like the CLI.

**Threading** mirrors SELECT: the dialog runs on a dedicated
`furus-save` worker thread; a session-owned `save_busy` flag prevents
a second dialog *and* a racing START (START refuses with an
explanation while a save is being prepared). `SaveStarted` /
`SaveAbandoned` ride the existing run channel, so the run dispatcher —
the only place `Run` is mutated — applies them in order with the
events; only an *accepted* save locks the form, every pre-session
failure (dialog cancelled, destination refused, helper unavailable)
abandons silently or with a note and leaves the run `Idle`. A finished
run is retired before the fresh cancel bridge is cloned, so the
worker's `Cancel` handle lands in exactly the bridge the new run owns.

**Honest limits**: this environment has **no file dialog, no system
bus and no polkit**, so no dialog, no live helper round trip and no
polkit prompt was exercised; the fd plumbing is the helper side's
direct-call harness from slice 9b, and this slice's proof is the
pure-decision tests, the picker/transport unit tests and the
session-level run-channel tests (which feed `RunMessage`s the worker
would publish). **Cancel during the authorization wait is not wired
for save**: the D-Bus transport has no early-cancel seam (that is the
pkexec path's `authorization_cancel`), so `Cancel` fires only once the
session id exists, via `bridge.install`; while `start_save` blocks on
polkit the form stays unlocked and the busy flag keeps the buttons
consistent. The partial-destination ownership statement is the
helper's ("left as is", slice 9b); the GUI adds no cleanup of its own.
