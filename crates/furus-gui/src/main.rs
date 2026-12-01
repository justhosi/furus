//! `furus-gui`: the Slint front end for the Furus-for-Linux rewrite.
//!
//! Slice S24-C C2 wires the declarative shell (`ui/main.slint`) to the
//! headless [`GuiState`] view model from `src/state.rs`. The window is
//! pure presentation plus callbacks: every value the UI shows is pushed
//! from `GuiState`, every interaction is routed back through `GuiState`
//! (whose rules live behind the S23 planner), and START only ever
//! *plans* — this crate never writes to a device.
//!
//! Startup policy (contract 0.4.3/0.4.6, S24-T4):
//! * `--version` and `--help`/`-h` exit `0` before any Slint or display
//!   initialization, so they work with `DISPLAY` and `WAYLAND_DISPLAY`
//!   both absent;
//! * the GUI refuses to run as root (pure [`startup_refusal`] of the
//!   euid): the GUI is the unprivileged half of the split, all
//!   privileged device work belongs to the separate `furus-helper`
//!   privileged helper.
//!
//! Lint note (S24-C C2 deviation, recorded in the handoff):
//! `src/lib.rs` keeps `#![forbid(unsafe_code)]`; this binary target
//! uses `#![deny(unsafe_code)]` because Slint's generated code (via
//! `slint::include_modules!()` → `vtable-macro`'s
//! `ItemTreeVTable_static!`) hardcodes `#[allow(unsafe_code)]`, which
//! is the hard error E0453 under a crate-level `forbid`:
//!
//! ```text
//! error[E0453]: allow(unsafe_code) incompatible with previous forbid
//!     ItemTreeVTable_static ! (static VT for self :: InnerComboBox_root_1_popup_9) ;
//! ```
//!
//! `deny` keeps every hand-written line in this file free of `unsafe`
//! (no `#[allow(unsafe_code)]` appears anywhere in this crate's
//! sources); only Slint's macro expansions — which `forbid` cannot
//! legally coexist with in any crate — are exempt. The alternative is
//! moving `include_modules!` into a separate codegen-only crate.
//!
//! S24-C C3 adds the hotplug path: `src/devices.rs` (Slint-free, in the
//! library) owns discovery, the candidate filter, the watcher worker and
//! the epoch/sequence selection guard. This binary only marshals the
//! worker's publications onto the event loop through
//! `slint::invoke_from_event_loop`, so every `GuiState` and Slint
//! mutation still happens on the UI thread, and joins both threads
//! (`DeviceWorker::shutdown` + the dispatcher) after `ui.run()` returns.

#![deny(unsafe_code)]

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use furus_core::planner::BootloaderOpt;
use furus_core::windows::wue::{validate_locale_tag, validate_username, validate_windows_timezone};
use furus_gui::analyzer::{AnalysisCoordinator, AnalysisResult, AnalyzerSender, AnalyzerWorker};
use furus_gui::checksum::{
    ChecksumCoordinator, ChecksumOutcome, ChecksumResult, ChecksumSender, ChecksumWorker,
};
use furus_gui::clipboard::ClipboardOutcome;
use furus_gui::config_bridge::GuiPrefs;
use furus_gui::devices::{INTERNAL_DISK_WARNING, discover_candidates};
use furus_gui::i18n_bridge::LocaleCatalog;
use furus_gui::ipc::{
    HelperTransport, IpcError, PkexecTransport, SaveRequest, open_helper, open_helper_with_cancel,
    start_with_fallback,
};
use furus_gui::picker::PickerOutcome;
use furus_gui::run::{CancelRequest, DeviceFacts, LogEntry, Run, RunState};
use furus_gui::state::{GuiState, WindowsImageOption};
use furus_linux::Device;
use furus_linux::model::usb_link_text;
use furus_linux::model::usb_speed_warning;
use furus_linux::sysfs::{self, SysfsRoot};
use furus_proto::{
    Completion, EVENT_STREAM_VERSION, Event, Filesystem, Outcome, Plan, Scheme, Step, Target,
    WindowsCustomization,
};
use rustix::process;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

slint::include_modules!();

/// Pure startup policy: refuse to run the GUI as root (A9).
///
/// The GUI is deliberately unprivileged; everything that needs root
/// (device writes, mkfs, bootloader installation) belongs to the
/// separate `furus-helper` privileged helper. There is no override
/// flag. Takes the effective uid so the rule is unit-testable without
/// being root.
#[must_use]
fn startup_refusal(euid: u32) -> Option<String> {
    if euid == 0 {
        Some(
            "furus-gui refuses to run as root (euid 0).\n\
             The GUI runs unprivileged by design; all privileged work\n\
             (device writes, mkfs, bootloader installation) belongs to\n\
             the separate furus-helper privileged helper, which the GUI\n\
             contacts over a restricted protocol. Run furus-gui as a\n\
             normal desktop user — there is no override flag."
                .to_string(),
        )
    } else {
        None
    }
}

fn print_version() {
    println!("furus-gui {}", env!("CARGO_PKG_VERSION"));
}

fn print_help() {
    println!(
        "furus-gui {} — graphical USB imaging front end (Slint)\n\
         \n\
         usage: furus-gui [OPTION] [IMAGE_PATH]\n\
         \n\
         options:\n\
         \x20 --version   print the version and exit\n\
         \x20 --help, -h  print this help and exit\n\
         \n\
         With no argument the GUI window opens. An optional positional\n\
         IMAGE_PATH pre-selects and analyzes the image at startup (e.g.\n\
         from a file manager's \"Open With\"). The GUI runs unprivileged\n\
         and refuses to start as root: privileged device work belongs to\n\
         the separate furus-helper privileged helper.",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> std::process::ExitCode {
    // Fast paths first: no Slint, no display, no euid check — these
    // must work headless in CI (contract 0.4.6). Parse OsString so an
    // arbitrary (non-UTF-8) filesystem path is accepted verbatim.
    let first = std::env::args_os().nth(1);
    if let Some(flag) = first.as_deref().and_then(|arg| arg.to_str()) {
        match flag {
            "--version" => {
                print_version();
                return std::process::ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                print_help();
                return std::process::ExitCode::SUCCESS;
            }
            _ if flag.starts_with('-') => {
                eprintln!("furus-gui: unknown option '{flag}'");
                print_help();
                return std::process::ExitCode::FAILURE;
            }
            _ => {}
        }
    }

    if let Some(message) = startup_refusal(process::geteuid().as_raw()) {
        eprintln!("{message}");
        return std::process::ExitCode::FAILURE;
    }

    let startup_path = first.map(PathBuf::from);
    match run_gui(startup_path) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("furus-gui: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// Label tables: the pure display domain of the form values. The strings
// shown in every combo are provided by Rust; `ui/main.slint` never holds
// lists or defaults. All compatibility rules stay in `furus_core::planner`
// behind `GuiState`.
// ---------------------------------------------------------------------------

const SCHEME_LABELS: &[&str] = &["MBR", "GPT"];
const TARGET_LABELS: &[&str] = &["BIOS", "UEFI", "Dual (BIOS/UEFI)"];
const FS_LABELS: &[&str] = &["FAT32", "exFAT", "NTFS", "UDF", "ext2", "ext3", "ext4"];
const IMAGE_OPTION_LABELS: &[&str] = &["Standard Windows installation", "Windows To Go"];
const BOOT_LABELS: &[&str] = &[
    "Auto",
    "Syslinux",
    "GRUB 2",
    "GRUB4DOS",
    "UEFI:NTFS",
    "FreeDOS",
    "KolibriOS",
    "MS-DOS",
    "Windows installer",
    "None (non-bootable)",
];
const CLUSTER_LABELS: &[&str] = &[
    "Default",
    "512 bytes",
    "1 KB",
    "2 KB",
    "4 KB",
    "8 KB",
    "16 KB",
    "32 KB",
    "64 KB",
];
const CLUSTER_BYTES: &[Option<u32>] = &[
    None,
    Some(512),
    Some(1024),
    Some(2048),
    Some(4096),
    Some(8192),
    Some(16384),
    Some(32768),
    Some(65536),
];
const PASSES_LABELS: &[&str] = &["1", "2", "3", "4"];

fn scheme_label(value: &Scheme) -> &'static str {
    match value {
        Scheme::Mbr => "MBR",
        Scheme::Gpt => "GPT",
    }
}

fn scheme_value(label: &str) -> Scheme {
    match label {
        "GPT" => Scheme::Gpt,
        _ => Scheme::Mbr,
    }
}

fn target_label(value: &Target) -> &'static str {
    match value {
        Target::Bios => "BIOS",
        Target::Uefi => "UEFI",
        Target::Dual => "Dual (BIOS/UEFI)",
    }
}

fn target_value(label: &str) -> Target {
    match label {
        "BIOS" => Target::Bios,
        "Dual (BIOS/UEFI)" => Target::Dual,
        _ => Target::Uefi,
    }
}

fn fs_label(value: &Filesystem) -> &'static str {
    match value {
        Filesystem::Fat32 => "FAT32",
        Filesystem::Exfat => "exFAT",
        Filesystem::Ntfs => "NTFS",
        Filesystem::Udf => "UDF",
        Filesystem::Ext2 => "ext2",
        Filesystem::Ext3 => "ext3",
        Filesystem::Ext4 => "ext4",
    }
}

fn fs_value(label: &str) -> Filesystem {
    match label {
        "exFAT" => Filesystem::Exfat,
        "NTFS" => Filesystem::Ntfs,
        "UDF" => Filesystem::Udf,
        "ext2" => Filesystem::Ext2,
        "ext3" => Filesystem::Ext3,
        "ext4" => Filesystem::Ext4,
        _ => Filesystem::Fat32,
    }
}

fn image_option_label(value: &WindowsImageOption) -> &'static str {
    match value {
        WindowsImageOption::Standard => "Standard Windows installation",
        WindowsImageOption::WindowsToGo => "Windows To Go",
    }
}

fn image_option_value(label: &str) -> WindowsImageOption {
    match label {
        "Windows To Go" => WindowsImageOption::WindowsToGo,
        _ => WindowsImageOption::Standard,
    }
}

fn boot_label(value: &BootloaderOpt) -> &'static str {
    match value {
        BootloaderOpt::Auto => "Auto",
        BootloaderOpt::Syslinux => "Syslinux",
        BootloaderOpt::Grub2 => "GRUB 2",
        BootloaderOpt::Grub4dos => "GRUB4DOS",
        BootloaderOpt::UefiNtfs => "UEFI:NTFS",
        BootloaderOpt::Freedos => "FreeDOS",
        BootloaderOpt::Kolibri => "KolibriOS",
        BootloaderOpt::MsDos => "MS-DOS",
        BootloaderOpt::Windows => "Windows installer",
        BootloaderOpt::None => "None (non-bootable)",
    }
}

fn boot_value(label: &str) -> BootloaderOpt {
    match label {
        "Syslinux" => BootloaderOpt::Syslinux,
        "GRUB 2" => BootloaderOpt::Grub2,
        "GRUB4DOS" => BootloaderOpt::Grub4dos,
        "UEFI:NTFS" => BootloaderOpt::UefiNtfs,
        "FreeDOS" => BootloaderOpt::Freedos,
        "KolibriOS" => BootloaderOpt::Kolibri,
        "MS-DOS" => BootloaderOpt::MsDos,
        "Windows installer" => BootloaderOpt::Windows,
        "None (non-bootable)" => BootloaderOpt::None,
        _ => BootloaderOpt::Auto,
    }
}

fn cluster_label(value: Option<u32>) -> &'static str {
    CLUSTER_BYTES
        .iter()
        .position(|bytes| *bytes == value)
        .map_or("Default", |index| CLUSTER_LABELS[index])
}

fn cluster_value(label: &str) -> Option<u32> {
    CLUSTER_LABELS
        .iter()
        .position(|candidate| *candidate == label)
        .and_then(|index| CLUSTER_BYTES[index])
}

fn passes_label(value: u8) -> &'static str {
    match value {
        2 => "2",
        3 => "3",
        4.. => "4",
        _ => "1",
    }
}

fn passes_value(label: &str) -> u8 {
    match label {
        "2" => 2,
        "3" => 3,
        "4" => 4,
        _ => 1,
    }
}

// ---------------------------------------------------------------------------
// Display helpers (presentation only).
// ---------------------------------------------------------------------------

fn human_size(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / 1_000_000_000.0)
}

fn device_label(device: &Device) -> String {
    let mut label = format!("{} ({})", device.dev_path, human_size(device.size_bytes));
    if let Some(model) = &device.model {
        label.push(' ');
        label.push_str(model);
    }
    if let Some(serial) = &device.serial {
        label.push_str(&format!(" [{serial}]"));
    }
    // S40.8 part b: the USB link diagnostics ride the row label only
    // when discovery read them (`USB 3.2 (10 Gbps)`, Rufus 4.16
    // wording); the helper sanitises the device-derived `version`.
    if let Some(link) = usb_link_text(device.usb_version.as_deref(), device.usb_speed_mbps) {
        label.push(' ');
        label.push_str(&link);
    }
    label
}

/// Whether a `/proc/self/mounts` source names the selected disk or one of its
/// partitions. Classic disks append the number (`sdb1`); NVMe, mmc/SD and
/// loop nodes append a `p` separator (`nvme0n1p1`, `mmcblk0p1`, `loop0p1`).
/// A bare-digit suffix is only unambiguous when the disk name itself does not
/// end in a digit (`nvme0n2` is another namespace, not a partition of
/// `nvme0n1`).
fn mount_source_matches(source: &str, dev_path: &str) -> bool {
    if source == dev_path {
        return true;
    }
    let Some(tail) = source.strip_prefix(dev_path) else {
        return false;
    };
    if let Some(digits) = tail.strip_prefix('p') {
        return !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    }
    !tail.is_empty()
        && tail.bytes().all(|byte| byte.is_ascii_digit())
        && !dev_path.as_bytes().last().is_some_and(u8::is_ascii_digit)
}

/// Decode the two octal escapes worth showing in a one-line status: `\040`
/// (space) and `\134` (backslash). Tab/newline escapes stay verbatim so a
/// hostile mountpoint cannot inject a control character into the status line.
/// Splitting is done on the raw field first, so an escape never becomes a
/// field boundary; an unknown escape is left as written rather than guessed.
fn unescape_mount_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(index) = rest.find('\\') {
        out.push_str(&rest[..index]);
        let after = &rest[index..];
        let decoded = match after.as_bytes().get(1..4) {
            Some(b"040") => Some(' '),
            Some(b"134") => Some('\\'),
            _ => None,
        };
        match decoded {
            Some(ch) => {
                out.push(ch);
                rest = &after[4..];
            }
            None => {
                out.push('\\');
                rest = &after[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Pure form of [`mount_summary`] over an already-read mount table, so the
/// matching and escaping rules are testable without a real mount namespace.
fn mount_summary_from_table(mounts: &str, dev_path: &str) -> String {
    for line in mounts.lines() {
        let Some((source, rest)) = line.split_once(' ') else {
            continue;
        };
        if mount_source_matches(source, dev_path) {
            let target = rest.split(' ').next().unwrap_or("?");
            return format!("mounted at {}", unescape_mount_field(target));
        }
    }
    "not mounted".to_string()
}

/// Read-only mount-state summary from `/proc/self/mounts` (display
/// facts only; reads of `/proc` are allowed for the GUI).
fn mount_summary(device: &Device) -> String {
    match std::fs::read_to_string("/proc/self/mounts") {
        Ok(mounts) => mount_summary_from_table(&mounts, &device.dev_path),
        Err(_) => "mount state unknown".to_string(),
    }
}

fn step_name(step: &Step) -> &'static str {
    match step {
        Step::Wipe => "wipe",
        Step::Mklabel { .. } => "mklabel",
        Step::Mkpart { .. } => "mkpart",
        Step::Mkfs { .. } => "mkfs",
        Step::Write { .. } => "write",
        Step::Bootloader { .. } => "bootloader",
        Step::Finalize => "finalize",
    }
}

/// Read-only description of a planned `Plan` for the status line: the
/// plan the GUI *reports* (START never writes anything).
fn describe_plan(plan: &Plan) -> String {
    let steps: Vec<&str> = plan.steps.iter().map(step_name).collect();
    format!(
        "steps: {} (scheme {:?}, target {:?}, fs {:?})",
        steps.join(" → "),
        plan.options.scheme,
        plan.options.target,
        plan.options.filesystem
    )
}

// ---------------------------------------------------------------------------
// S25 slice 5 presentation infrastructure. The rules stay in `run` and the
// transports in `ipc`; everything below is formatting or threading glue.
// ---------------------------------------------------------------------------

/// One-shot bridge from the UI thread to the worker's `CancelHandle`.
///
/// The `Run` owns a `CancelRequest` whose action is `bridge.request()`. The
/// handle only exists once the worker has started the transport, so an early
/// cancellation is latched and delivered at `install` instead of being lost.
/// The same request also sets `early_cancel`, which the pkexec transport reads
/// while it waits on polkit — before any `CancelHandle` can be installed.
#[derive(Clone, Default)]
struct CancelBridge {
    inner: Arc<Mutex<CancelBridgeInner>>,
}

#[derive(Default)]
struct CancelBridgeInner {
    requested: bool,
    fired: bool,
    sink: Option<Box<dyn Fn() + Send>>,
    early_cancel: Arc<AtomicBool>,
}

impl CancelBridge {
    fn request(&self) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.early_cancel.store(true, Ordering::Release);
        if inner.fired {
            return;
        }
        inner.requested = true;
        if let Some(sink) = inner.sink.as_ref() {
            sink();
            inner.fired = true;
        }
    }

    /// Flag watched by the transport while `start` is still waiting on the
    /// helper. The worker holds a clone; a Cancel from the UI reaches it
    /// without waiting for `install`.
    fn early_cancel(&self) -> Arc<AtomicBool> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .early_cancel
            .clone()
    }

    /// Install the worker's cancellation action. A request made before the
    /// transport was ready is delivered exactly once here.
    fn install(&self, sink: impl Fn() + Send + 'static) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.sink = Some(Box::new(sink));
        if inner.requested && !inner.fired {
            inner.sink.as_ref().expect("sink was just installed")();
            inner.fired = true;
        }
    }
}

/// Every display value the window needs from the run machine, in one
/// snapshot so `render` never has to interpret a `RunState` itself.
struct RunView {
    progress: f32,
    detail: String,
    locked: bool,
    cancel_enabled: bool,
    start_enabled: bool,
    /// False while a write is in flight (Confirming/Running); true at Idle and
    /// for every Finished outcome. Gates the footer CLOSE button and the
    /// window-manager close request.
    close_enabled: bool,
    terminal: Option<String>,
}

/// Pure render-input helper: format progress, derive the lock flags and the
/// terminal status. No reference to Slint, a transport or a device.
fn run_view(run: &Run) -> RunView {
    let locked = run.configuration_locked();
    let mut progress = 0.0_f32;
    let mut detail = String::new();
    let mut cancel_enabled = false;
    let mut start_enabled = false;
    // Conservative default: only Idle and a terminal Finished state allow the
    // window to close. Any new in-flight state stays close-blocked by default.
    let mut close_enabled = false;
    let mut terminal = None;
    match run.state() {
        RunState::Idle => {
            start_enabled = true;
            close_enabled = true;
        }
        RunState::Confirming => {}
        RunState::Running {
            step,
            percent,
            rate,
            eta,
        } => {
            cancel_enabled = true;
            progress = percent.map_or(0.0, |percent| f32::from(percent) / 100.0);
            let mut parts: Vec<String> = Vec::new();
            if let Some(step) = step {
                parts.push(format!("step {}", step.as_str()));
            }
            if let Some(percent) = percent {
                parts.push(format!("{percent}%"));
            }
            if let Some(rate) = rate {
                parts.push(rate.clone());
            }
            if let Some(eta) = eta {
                parts.push(format!("ETA {eta}"));
            }
            detail = parts.join(" · ");
        }
        RunState::Finished(outcome) => {
            progress = 1.0;
            start_enabled = true;
            close_enabled = true;
            terminal = Some(outcome_text(outcome));
        }
    }
    RunView {
        progress,
        detail,
        locked,
        cancel_enabled,
        start_enabled,
        close_enabled,
        terminal,
    }
}

fn outcome_text(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Ok => "Completed successfully.".to_string(),
        Outcome::Cancelled => "Cancelled.".to_string(),
        Outcome::Refused { code, message } => format!("Refused ({code}): {message}"),
        Outcome::Failed { code, message } => format!("Failed ({code}): {message}"),
    }
}

/// Facts shown in the destructive confirmation dialog: exactly the ones the
/// user saw on the form, plus an explicit irreversibility warning.
///
/// `windows_options` is `GuiState::windows_options_summary()` when a Windows
/// image with S37 tweaks is selected; it adds one extra line so the user can
/// see what the WUE form will apply before CONFIRM AND WRITE. `format_options`
/// is `GuiState::format_options_summary()` (slice 7a) when read-back
/// verification or Linux persistence is enabled; same shape, one extra line.
fn confirmation_facts(
    facts: &DeviceFacts,
    windows_options: Option<&str>,
    format_options: Option<&str>,
) -> String {
    // The helper's fast validation will unmount an ordinary mount before
    // writing, so say so in the destructive confirmation. The other two
    // mount states are display facts only and stay untouched.
    let mounts = if facts.mount_summary.starts_with("mounted at ") {
        format!("{} (will be unmounted automatically)", facts.mount_summary)
    } else {
        facts.mount_summary.clone()
    };
    let mut text = format!(
        "Model: {}\n\
         Path: {}\n\
         Serial: {}\n\
         Capacity: {} ({} bytes)\n\
         Existing mounts: {}\n\
         \n\
         WARNING: this will DESTROY all data on this device.\n\
         The operation cannot be undone.",
        facts.model.as_deref().unwrap_or("unknown model"),
        facts.path,
        facts.serial.as_deref().unwrap_or("no serial"),
        human_size(facts.size_bytes),
        facts.size_bytes,
        mounts,
    );
    if let Some(options) = windows_options
        && !options.is_empty()
    {
        text.push_str(&format!("\nWindows options: {options}\n"));
    }
    if let Some(options) = format_options
        && !options.is_empty()
    {
        text.push_str(&format!("\nFormat options: {options}\n"));
    }
    text
}

/// Pre-fill for the WUE local-account field: `$USER` when the shared SAM
/// validator accepts it, otherwise a guaranteed-valid fallback. Sanitising
/// here means the user never has to fix an invalid environment value just
/// to open the modal; the final value is still validated on OK.
fn wue_username_prefill() -> String {
    std::env::var("USER")
        .ok()
        .and_then(|name| {
            let name = name.trim().to_string();
            validate_username(&name).is_ok().then_some(name)
        })
        .unwrap_or_else(|| "User".to_string())
}

/// Whether "Match host timezone" re-opens checked. Only a stored zone
/// that is exactly the captured host zone means matching was on: a
/// user-typed zone must re-open unchecked so OK keeps it instead of
/// silently replacing it with the host zone (or erroring without one).
fn wue_match_time_zone_checked(stored: &Option<String>, host: &Option<String>) -> bool {
    stored.is_some() && stored == host
}

/// One WUE form snapshot, read from Slint on OK and mapped to the plan
/// value by [`WueForm::into_customization`]. Keeping the mapping pure makes
/// validation timing and the host-locale toggle testable without a window.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct WueForm {
    bypass_tpm: bool,
    bypass_nro: bool,
    create_local: bool,
    username: String,
    match_locale: bool,
    match_time_zone: bool,
    /// Whatever the user typed into the timezone field. Meaningless
    /// while `match_time_zone` is on (the field is disabled then) and
    /// never erased by toggling the checkbox.
    time_zone: String,
    qol_tweaks: bool,
    sku_si_policy: bool,
    disable_privacy: bool,
    disable_bitlocker: bool,
    ca_2023: bool,
}

impl WueForm {
    fn from_ui(ui: &MainWindow) -> Self {
        Self {
            bypass_tpm: ui.get_wue_bypass_tpm(),
            bypass_nro: ui.get_wue_bypass_nro(),
            create_local: ui.get_wue_create_local_account(),
            username: ui.get_wue_local_username().to_string(),
            match_locale: ui.get_wue_match_locale(),
            match_time_zone: ui.get_wue_match_time_zone(),
            time_zone: ui.get_wue_time_zone().to_string(),
            qol_tweaks: ui.get_wue_qol_tweaks(),
            sku_si_policy: ui.get_wue_sku_si_policy(),
            disable_privacy: ui.get_wue_disable_privacy(),
            disable_bitlocker: ui.get_wue_disable_bitlocker(),
            ca_2023: ui.get_wue_ca_2023(),
        }
    }

    /// Validate the three text values with the shared core validators and
    /// build the value stored in `GuiState`. `host_locale_tag` and
    /// `host_time_zone` are the values captured when the Windows image
    /// was analysed; the checkboxes never invent a locale or zone of
    /// their own, and unchecking either does not clear what the user
    /// typed (the caller keeps it in `GuiState`).
    fn into_customization(
        self,
        host_locale_tag: Option<&str>,
        host_time_zone: Option<&str>,
    ) -> Result<WindowsCustomization, String> {
        // Trim once at acceptance, then validate and store the trimmed
        // value: the SAM validator deliberately refuses padded raw input.
        let username = self.username.trim();
        let local_account_username = if self.create_local {
            validate_username(username)
                .map_err(|error| format!("Invalid local account username: {error}"))?;
            Some(username.to_string())
        } else {
            None
        };
        let regional_locale = if self.match_locale {
            let Some(tag) = host_locale_tag else {
                return Err(
                    "No regional locale was detected from this host; leave this option unchecked."
                        .to_string(),
                );
            };
            validate_locale_tag(tag)
                .map_err(|error| format!("Invalid regional locale: {error}"))?;
            Some(tag.to_string())
        } else {
            None
        };
        // Same precedence as the locale checkbox: matching wins over the
        // typed value, and the typed value is validated (never guessed).
        let time_zone = if self.match_time_zone {
            let Some(zone) = host_time_zone else {
                return Err(
                    "No Windows time zone was detected from this host; leave this option unchecked."
                        .to_string(),
                );
            };
            validate_windows_timezone(zone)
                .map_err(|error| format!("Invalid Windows time zone: {error}"))?;
            Some(zone.to_string())
        } else {
            let typed = self.time_zone.trim();
            if typed.is_empty() {
                None
            } else {
                validate_windows_timezone(typed)
                    .map_err(|error| format!("Invalid Windows time zone: {error}"))?;
                Some(typed.to_string())
            }
        };
        Ok(WindowsCustomization {
            bypass_tpm_secure_boot_ram: self.bypass_tpm,
            bypass_microsoft_account: self.bypass_nro,
            local_account_username,
            regional_locale,
            disable_data_collection: self.disable_privacy,
            disable_bitlocker: self.disable_bitlocker,
            use_ca_2023_bootloaders: self.ca_2023,
            time_zone,
            qol_tweaks: self.qol_tweaks,
            apply_sku_si_policy: self.sku_si_policy,
        })
    }
}

/// Prefill and open the S37 Windows User Experience modal from the
/// state's stored customization (extracted from `on_start_clicked` so
/// the slice 7b serial-confirmation modal can continue into the same
/// flow). The state already holds Rufus-aligned defaults from image
/// analysis; the modal is a suggestion form the user may clear.
fn open_wue_modal(session: &SessionHandle, ui: &MainWindow) {
    let guard = session.borrow();
    let wue = &guard.state.windows_customization;
    ui.set_wue_bypass_tpm(wue.bypass_tpm_secure_boot_ram);
    ui.set_wue_bypass_nro(wue.bypass_microsoft_account);
    ui.set_wue_create_local_account(wue.local_account_username.is_some());
    ui.set_wue_local_username(SharedString::from(
        wue.local_account_username
            .clone()
            .unwrap_or_else(wue_username_prefill),
    ));
    ui.set_wue_match_locale(wue.regional_locale.is_some());
    ui.set_wue_disable_privacy(wue.disable_data_collection);
    ui.set_wue_disable_bitlocker(wue.disable_bitlocker);
    ui.set_wue_ca_2023(wue.use_ca_2023_bootloaders);
    // S40: the timezone field shows the stored plan value (the
    // host name when matching was on); the placeholder carries
    // the captured host zone so the user sees what matching
    // would fill in. Unchecking never erases what they typed.
    ui.set_wue_time_zone(SharedString::from(
        wue.time_zone.clone().unwrap_or_default(),
    ));
    ui.set_wue_match_time_zone(wue_match_time_zone_checked(
        &wue.time_zone,
        &guard.state.host_time_zone,
    ));
    ui.set_wue_host_time_zone(SharedString::from(
        guard.state.host_time_zone.clone().unwrap_or_default(),
    ));
    ui.set_wue_qol_tweaks(wue.qol_tweaks);
    ui.set_wue_sku_si_policy(wue.apply_sku_si_policy);
    drop(guard);
    ui.set_wue_error(SharedString::from(""));
    ui.set_wue_visible(true);
}

/// Continue the START flow once the device gate is clear (no serial
/// confirmation needed): a Windows image opens the WUE form first,
/// everything else plans straight away through `Session::start`.
fn continue_start(session: &SessionHandle, ui: &MainWindow) {
    let is_windows = session
        .borrow()
        .state
        .image
        .as_ref()
        .is_some_and(|image| image.is_windows);
    if is_windows {
        open_wue_modal(session, ui);
        render(&session.borrow(), ui);
    } else {
        session.borrow_mut().start();
        render(&session.borrow(), ui);
    }
}

/// Open the slice 7b typed-serial confirmation modal for the selected
/// non-removable device: it shows the device path, the serial that must
/// be retyped exactly and the destruction consequence. The comparison
/// itself is `state::confirm_serial` (exact, case-sensitive).
fn open_serial_modal(session: &SessionHandle, ui: &MainWindow) {
    let guard = session.borrow();
    let Some(device) = guard.state.device.as_ref() else {
        return;
    };
    ui.set_serial_device_path(SharedString::from(device.path.clone()));
    ui.set_serial_device_serial(SharedString::from(
        device
            .serial
            .clone()
            .unwrap_or_else(|| "no serial".to_string()),
    ));
    ui.set_serial_warning(SharedString::from(INTERNAL_DISK_WARNING.to_string()));
    // A previous attempt's typing is shown so the user can correct it.
    ui.set_serial_typed(SharedString::from(guard.state.serial_confirmation.clone()));
    drop(guard);
    ui.set_serial_error(SharedString::from(""));
    ui.set_serial_visible(true);
}

fn log_line(entry: &LogEntry) -> String {
    format!("[{}] {}", entry.level.as_str(), entry.message)
}

fn log_lines<'a>(entries: impl IntoIterator<Item = &'a LogEntry>) -> Vec<String> {
    entries.into_iter().map(log_line).collect()
}

// ---------------------------------------------------------------------------
// S25 slice 6 checksum modal display helpers (presentation only). The
// coordinator in `checksum.rs` owns every state decision; these only turn a
// `ChecksumResult` snapshot into the strings and fraction Slint renders.
// ---------------------------------------------------------------------------

/// Copyable hex strings in MD5 / SHA-1 / SHA-256 / SHA-512 order. Only a
/// finished result fills them, so a cancelled/failed run shows no partial
/// digests as if they were complete.
fn checksum_digests(result: Option<&ChecksumResult>) -> [String; 4] {
    match result {
        Some(result) if result.outcome == Some(ChecksumOutcome::Finished) => [
            result.digests.md5.clone().unwrap_or_default(),
            result.digests.sha1.clone().unwrap_or_default(),
            result.digests.sha256.clone().unwrap_or_default(),
            result.digests.sha512.clone().unwrap_or_default(),
        ],
        _ => std::array::from_fn(|_| String::new()),
    }
}

/// Status line for the modal: computing, finished, cancelled or the named
/// failure. No hashing or policy here — just text for what the worker sent.
fn checksum_status(result: Option<&ChecksumResult>) -> String {
    match result {
        None => "Computing digests…".to_string(),
        Some(result) => match &result.outcome {
            None => format!("Computing digests… {}%", result.progress),
            Some(ChecksumOutcome::Finished) => {
                let name = result.path.file_name().map_or_else(
                    || result.path.display().to_string(),
                    |n| n.to_string_lossy().into(),
                );
                format!("Finished — all four digests for {name}.")
            }
            Some(ChecksumOutcome::Cancelled) => {
                "Cancelled — no digests were completed.".to_string()
            }
            Some(ChecksumOutcome::Failed(message)) => format!("Failed: {message}"),
        },
    }
}

fn checksum_progress(result: Option<&ChecksumResult>) -> f32 {
    result.map_or(0.0, |result| f32::from(result.progress) / 100.0)
}

fn checksum_cancel_enabled(visible: bool, result: Option<&ChecksumResult>) -> bool {
    visible && result.is_none_or(|result| result.outcome.is_none())
}

/// A live system bus is addressable when its well-known socket exists or the
/// address was overridden. Construction never connects: the real probe is
/// only used by the worker, so tests stay offline. The live D-Bus path is
/// unverified in this environment (no system bus).
fn prefer_system_bus() -> bool {
    std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS").is_some()
        || std::path::Path::new("/run/dbus/system_bus_socket").exists()
}

/// Messages the worker publishes to the UI thread. All `Run` mutations still
/// happen on the event loop; this channel only carries data.
enum RunMessage {
    Event(Result<Event, IpcError>),
    Failed(String),
    /// Slice 9c: the save dialog delivered a destination, the helper
    /// accepted `StartSave`, and the save is now the run in flight.
    SaveStarted {
        output: String,
    },
    /// Slice 9c: the save never started (the dialog was cancelled, the
    /// destination was refused, or the helper was unavailable). The
    /// optional note is the status-line explanation; the busy flag is
    /// cleared either way.
    SaveAbandoned {
        note: Option<String>,
    },
    Stop,
}

fn finish_run_as_failed(session: &mut Session, code: &str, message: String) {
    session.run.apply(
        &Event::Done(Completion {
            session: String::new(),
            version: EVENT_STREAM_VERSION,
            outcome: Outcome::Failed {
                code: code.to_string(),
                message: message.clone(),
            },
        }),
        Duration::ZERO,
    );
}

/// Transport work runs here because `start` may block on polkit for the whole
/// authorization budget. No Slint API is touched from this thread.
fn run_worker(plan: Plan, bridge: CancelBridge, sender: mpsc::Sender<RunMessage>) {
    // A Cancel pressed while pkexec authenticates must reach the transport
    // before `Started` (and its CancelHandle) exists. Share the bridge's flag
    // with both the preferred and the fallback pkexec transport.
    let early_cancel = bridge.early_cancel();
    let mut transport = open_helper_with_cancel(prefer_system_bus, Arc::clone(&early_cancel));
    match start_with_fallback(&mut transport, &plan, || {
        Box::new(PkexecTransport::with_authorization_cancel(Arc::clone(
            &early_cancel,
        )))
    }) {
        Ok(started) => {
            bridge.install({
                let cancel = started.cancel.clone();
                move || {
                    let _ = cancel.cancel();
                }
            });
            for event in started.events {
                if sender.send(RunMessage::Event(event)).is_err() {
                    break;
                }
            }
        }
        Err(error) => {
            let _ = sender.send(RunMessage::Failed(error.to_string()));
        }
    }
}

/// The save worker (slice 9c): pick the destination on the blocking
/// dialog thread, open it with the export rules, and start the
/// helper's `StartSave` over the system bus. Every failure before the
/// session exists publishes [`RunMessage::SaveAbandoned`] — the run
/// machine stays `Idle`, the form stays unlocked and the busy flag is
/// cleared by the dispatcher — so only an accepted save locks the UI.
///
/// The overwrite decision is the dialog's own replacement
/// confirmation (`save::overwrite_policy`); the destination is opened
/// by this unprivileged side with `furus_core::export::open_output`
/// and handed over as an fd, exactly like the CLI's `furus save`.
fn save_worker(
    device: String,
    length: u64,
    default_name: String,
    bridge: CancelBridge,
    sender: mpsc::Sender<RunMessage>,
) {
    let abandoned = |note: Option<String>| RunMessage::SaveAbandoned { note };
    let path = match furus_gui::picker::pick_save_path(&default_name, false) {
        PickerOutcome::Selected(path) => path,
        PickerOutcome::Cancelled => {
            // The user's decision; the form never changes.
            let _ = sender.send(abandoned(None));
            return;
        }
        PickerOutcome::Unavailable(message) => {
            let _ = sender.send(abandoned(Some(message)));
            return;
        }
    };
    let format = furus_gui::save::format_from_extension(&path);
    let overwrite = match furus_gui::save::overwrite_policy(true, &path) {
        Ok(overwrite) => overwrite,
        Err(message) => {
            let _ = sender.send(abandoned(Some(message)));
            return;
        }
    };
    let file = match furus_core::export::open_output(&path, overwrite) {
        Ok(file) => file,
        Err(error) => {
            let _ = sender.send(abandoned(Some(format!(
                "Could not open the save destination {}: {error}",
                path.display()
            ))));
            return;
        }
    };

    let request = SaveRequest {
        device,
        format,
        length,
    };
    // A save runs over the system bus only: the one-shot pkexec mode has
    // no save channel, so `open_helper`'s choice reports a missing bus as
    // an explicit `Unavailable` instead of falling back.
    let mut transport = open_helper(prefer_system_bus);
    match transport.start_save(&request, file.into()) {
        Ok(started) => {
            bridge.install({
                let cancel = started.cancel.clone();
                move || {
                    let _ = cancel.cancel();
                }
            });
            // Ordered through the same channel as the events below: the
            // dispatcher switches the run into its save shape before the
            // first event is applied.
            if sender
                .send(RunMessage::SaveStarted {
                    output: path.display().to_string(),
                })
                .is_err()
            {
                return;
            }
            for event in started.events {
                if sender.send(RunMessage::Event(event)).is_err() {
                    break;
                }
            }
        }
        Err(error) => {
            let _ = sender.send(abandoned(Some(format!(
                "Could not start the device save: {error}"
            ))));
        }
    }
}

enum AnalysisMessage {
    Result(Box<AnalysisResult>),
    Stop,
}

fn model<I, S>(labels: I) -> ModelRc<SharedString>
where
    I: IntoIterator<Item = S>,
    S: Into<SharedString>,
{
    ModelRc::from(Rc::new(VecModel::from(
        labels
            .into_iter()
            .map(Into::into)
            .collect::<Vec<SharedString>>(),
    )))
}

// ---------------------------------------------------------------------------
// Session: the GUI-side wiring state. All business state lives in
// `GuiState`; the session only remembers the discovered device list and
// display-only extras (progress fraction, transient notes).
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SessionHandle(Arc<Mutex<Session>>);

impl SessionHandle {
    fn new(session: Session) -> Self {
        Self(Arc::new(Mutex::new(session)))
    }

    fn borrow(&self) -> MutexGuard<'_, Session> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn borrow_mut(&self) -> MutexGuard<'_, Session> {
        self.borrow()
    }
}

struct Session {
    state: GuiState,
    analyzer: AnalysisCoordinator,
    device_list: furus_gui::devices::DeviceListState,
    /// Slice 7b: the last raw candidate snapshot (the CLI's show-all
    /// filter already applied, so fixed disks are present and builtins
    /// are not), so a checkbox toggle can re-filter it through
    /// [`discover_candidates`] without waiting for the next publication.
    raw_devices: Vec<Device>,
    /// Session-owned sequence for the device-list staleness guard. The
    /// worker's own counter only orders its publications, while the
    /// toggle path interleaves re-filters of the same raw snapshot, so
    /// one session counter keeps the guard monotonic across both
    /// sources; every accepted update is renumbered on arrival.
    device_sequence: u64,
    note: Option<String>,
    run: Run,
    cancel_bridge: CancelBridge,
    run_started: Option<Instant>,
    /// Slice 9c: set while a save dialog/save start is being prepared,
    /// so a second SAVE click (and a racing START) cannot open a second
    /// dialog or steal the run. Cleared by the dispatcher when the save
    /// is abandoned or has started.
    save_busy: Arc<AtomicBool>,
    checksum: ChecksumCoordinator,
    checksum_visible: bool,
    checksum_result: Option<ChecksumResult>,
    /// START requested while the current selection's SHA-256 was pending.
    start_pending_digest: bool,
    /// Locale catalog and active tag: text/flags only, never a business rule.
    bridge: Arc<LocaleCatalog>,
    lang: String,
    /// Persisted GUI-only preferences (locale tag, hash toggles, advanced).
    prefs: GuiPrefs,
}

impl Session {
    /// Test constructor: embedded catalog and in-memory prefs, so a headless
    /// `Session` never reads or writes a config file. Production startup
    /// uses [`Session::with_prefs`] with the loaded bridge and prefs.
    #[cfg(test)]
    fn new(discovery: furus_gui::devices::Discovery) -> Self {
        Self::with_prefs(
            discovery,
            Arc::new(LocaleCatalog::embedded(None)),
            GuiPrefs::defaults(furus_core::paths::default_config_path()),
        )
    }

    /// Production/startup constructor: supply the loaded bridge and prefs.
    ///
    /// `discovery` carries the **raw** candidate snapshot: the enumerated
    /// devices with the CLI's show-all filter already applied (fixed
    /// disks revealed, builtins/virtuals dropped — see
    /// [`discover_candidates`]). The displayed list is re-filtered from
    /// it through the current `show_all` (off for a fresh session), so a
    /// later toggle re-filters the same snapshot immediately instead of
    /// waiting for the next watcher publication. `discovery.warning` is
    /// a discovery-failure message and survives the re-filter; the
    /// show-all destruction warning is produced by the re-filter itself.
    fn with_prefs(
        discovery: furus_gui::devices::Discovery,
        bridge: Arc<LocaleCatalog>,
        prefs: GuiPrefs,
    ) -> Self {
        let lang = prefs
            .locale()
            .map(str::to_string)
            .unwrap_or_else(|| bridge.lang().to_string());
        // A fresh session starts with show-all off, so the displayed
        // list hides fixed disks even though the raw snapshot carries
        // them; `shown.warning` is then `None` and only a discovery
        // failure surfaces.
        let shown = discover_candidates(discovery.devices.clone(), false);
        let mut device_list = furus_gui::devices::DeviceListState::new(
            shown.devices,
            shown.warning.or(discovery.warning),
        );
        let first = device_list.devices().first().cloned();
        if let Some(device) = &first {
            device_list.initialize_selection(Some(device.identity()));
        }
        let note = device_list.error().map(str::to_string);
        let mut session = Self {
            state: GuiState::default(),
            analyzer: AnalysisCoordinator::default(),
            device_list,
            raw_devices: discovery.devices,
            device_sequence: 0,
            note,
            run: Run::new(),
            cancel_bridge: CancelBridge::default(),
            run_started: None,
            save_busy: Arc::new(AtomicBool::new(false)),
            checksum: ChecksumCoordinator::default(),
            checksum_visible: false,
            checksum_result: None,
            start_pending_digest: false,
            bridge,
            lang,
            prefs,
        };
        session.new_run();
        if let Some(first) = first {
            let summary = mount_summary(&first);
            session.state.select_device(&first, summary);
        }
        // S40 part b: the runtime-validation checkbox starts from the
        // config's `[advanced]` table. The checkbox stays a per-run
        // choice: nothing here is written back by the GUI.
        session.state.runtime_validation =
            session.prefs.config().advanced.enable_runtime_validation;
        // Slice 7a: the read-back-verification checkbox starts from the
        // same `[advanced]` table (`verify`). No persistence key exists
        // in the config, so the persistence checkbox always starts off.
        session.state.verify = session.prefs.config().advanced.verify;
        session
    }

    /// Give the next run a fresh one-shot cancel bridge. A new run is only
    /// created after a terminal outcome, so no old worker can still install
    /// a handle into it.
    fn new_run(&mut self) {
        let bridge = CancelBridge::default();
        self.run = Run::with_cancel(CancelRequest::new({
            let bridge = bridge.clone();
            move || bridge.request()
        }));
        self.cancel_bridge = bridge;
        self.run_started = None;
    }

    fn select_device(&mut self, label: &str) -> Option<u64> {
        let device = self
            .device_list
            .devices()
            .iter()
            .find(|device| device_label(device) == label)
            .cloned()?;
        let epoch = self.device_list.user_selected(Some(device.identity()));
        let summary = mount_summary(&device);
        self.state.select_device(&device, summary);
        // S40.8 part b: the USB link downgrade warning rides the
        // existing transient note (status line) at the moment it matters
        // — when the user picks the device they are about to write to. A
        // healthy link leaves the note cleared, as before.
        self.note = usb_speed_warning(device.usb_version.as_deref(), device.usb_speed_mbps);
        Some(epoch)
    }

    fn apply_devices(&mut self, update: furus_gui::devices::DeviceUpdate) -> bool {
        let raw = update.devices.clone();
        if self.push_devices(update.devices, update.error, update.epoch) {
            // The raw snapshot is remembered only when the epoch/sequence
            // guard accepts it, so a rejected stale snapshot never
            // overwrites raw_devices and resurrects on show_all toggle.
            self.raw_devices = raw;
            true
        } else {
            false
        }
    }

    /// Apply one raw snapshot through the current show-all filter and
    /// the epoch/sequence guard, then sync the planning selection and
    /// the transient note. Every accepted update is renumbered with the
    /// session-owned counter (see the `device_sequence` field).
    fn push_devices(&mut self, raw: Vec<Device>, error: Option<String>, epoch: u64) -> bool {
        let shown = discover_candidates(raw, self.state.show_all);
        self.device_sequence += 1;
        let accepted = self.device_list.apply(furus_gui::devices::DeviceUpdate {
            epoch,
            sequence: self.device_sequence,
            devices: shown.devices,
            warning: shown.warning,
            error,
        });
        if !accepted {
            self.device_sequence -= 1;
            return false;
        }
        self.sync_selected_device();
        self.note = self.device_list.error().map(str::to_string);
        true
    }

    /// Sync the planning selection with the (possibly re-filtered) list:
    /// a selection that no longer exists is cleared, and `clear_device`
    /// explains the reset in the status text.
    fn sync_selected_device(&mut self) {
        let selected = self.device_list.selected_identity().map(str::to_string);
        match selected.and_then(|identity| {
            self.device_list
                .devices()
                .iter()
                .find(|device| device.identity() == identity)
        }) {
            Some(device) => self.state.select_device(device, mount_summary(device)),
            None if self.state.device.is_some() => self.state.clear_device(),
            None => {}
        }
    }

    /// Toggle "show all devices" (slice 7b) and re-filter the last raw
    /// snapshot immediately, so fixed/internal disks appear (carrying
    /// the destruction warning) or disappear without waiting for the
    /// next watcher publication. A selection the stricter filter removes
    /// is cleared and the reset is explained in the status note — the
    /// device never stays selected silently.
    fn set_show_all(&mut self, show_all: bool) {
        if self.state.show_all == show_all {
            return;
        }
        self.state.show_all = show_all;
        let had_selection = self.state.device.is_some();
        // Re-filter the raw snapshot as the newest update of the current
        // epoch; the device list's own selection rules do the clearing.
        // The watcher error, if any, is preserved.
        self.push_devices(
            self.raw_devices.clone(),
            self.device_list.error().map(str::to_string),
            self.device_list.epoch(),
        );
        if had_selection && self.state.device.is_none() {
            self.note = Some(
                "'Show all devices' is off: the selected device is no longer listed and was deselected."
                    .to_string(),
            );
        }
    }

    fn select_image(&mut self, path: PathBuf, sender: &AnalyzerSender) {
        self.start_pending_digest = false;
        self.note = None;
        let request_id = self.analyzer.begin(&mut self.state, &path);
        if let Err(error) = sender.submit(request_id, path.clone()) {
            let _ = self.analyzer.apply(
                &mut self.state,
                AnalysisResult {
                    request_id,
                    path,
                    result: Err(error),
                },
            );
        }
    }

    fn apply_analysis(&mut self, result: AnalysisResult) -> bool {
        let is_digest_ready = matches!(
            result.result,
            Ok(furus_gui::analyzer::AnalysisPhase::DigestReady { .. })
        );
        let applied = self.analyzer.apply(&mut self.state, result);
        if applied && is_digest_ready && self.start_pending_digest {
            self.start_pending_digest = false;
            self.start();
        } else if applied {
            self.note = self
                .state
                .clone()
                .build_plan()
                .err()
                .map(|error| format!("Refused to plan: {error}"));
        }
        applied
    }

    /// Open the modal at 0% with no digests and hand the selected image to
    /// the checksum worker. All request-id and stale decisions live in the
    /// coordinator; this method only starts the request and stores the view.
    fn begin_checksum(&mut self, sender: &ChecksumSender) {
        let Some(image) = self.state.image.as_ref() else {
            return;
        };
        let path = PathBuf::from(&image.image.path);
        let (request_id, token) = self.checksum.begin(&path);
        self.checksum_visible = true;
        self.checksum_result = None;
        if let Err(error) = sender.submit(request_id, path.clone(), token) {
            let failed = ChecksumResult::failed(request_id, path, error);
            self.apply_checksum_result(failed);
        }
    }

    /// Apply a worker publication through the coordinator's stale guard.
    /// False means the result belonged to a superseded request and no UI
    /// state was touched.
    fn apply_checksum_result(&mut self, result: ChecksumResult) -> bool {
        if !self.checksum.apply(result.clone()) {
            return false;
        }
        self.checksum_result = Some(result);
        true
    }

    fn request_checksum_cancel(&mut self) {
        self.checksum.cancel();
    }

    fn close_checksum(&mut self) {
        // Closing while a run is in flight still cancels it; after a terminal
        // result the token is already cleared, so this is a harmless no-op.
        self.checksum.cancel();
        self.checksum_visible = false;
    }

    /// START only plans and opens the confirmation gate. No transport is
    /// touched here, so this remains a no-write operation.
    fn start(&mut self) {
        if matches!(self.run.state(), RunState::Finished(_)) {
            self.new_run();
        }
        if self.state.image_digest_pending() {
            self.start_pending_digest = true;
            self.note = Some("START queued — computing image SHA-256…".to_string());
            return;
        }
        match self.run.start(&mut self.state) {
            Ok(()) => {
                let plan = self.run.plan().expect("START prepared a plan");
                self.note = Some(format!(
                    "Planned: {}. No device writes were performed.",
                    describe_plan(plan)
                ));
            }
            Err(error) => {
                self.note = Some(format!(
                    "Planning refused: {error}. No device writes were performed."
                ));
            }
        }
    }

    fn confirm(&mut self) -> Option<Plan> {
        let result = self.run.confirm().cloned();
        match result {
            Ok(plan) => {
                self.note = None;
                self.run_started = Some(Instant::now());
                Some(plan)
            }
            Err(error) => {
                self.note = Some(error.to_string());
                None
            }
        }
    }

    fn apply_run_message(&mut self, message: RunMessage) {
        match message {
            RunMessage::Event(Ok(event)) => {
                let elapsed = self
                    .run_started
                    .map_or(Duration::ZERO, |start| start.elapsed());
                self.run.apply(&event, elapsed);
            }
            RunMessage::Event(Err(error)) => {
                self.note = Some(format!("Helper error: {error}"));
                finish_run_as_failed(self, "ipc", error.to_string());
            }
            RunMessage::Failed(text) => {
                self.note = Some(format!("Could not start helper: {text}"));
                finish_run_as_failed(self, "ipc", text);
            }
            RunMessage::SaveStarted { output } => {
                self.begin_save(&output);
                // The run now locks the form (and disables SAVE); the
                // dialog-phase flag has done its job.
                self.save_busy.store(false, Ordering::Release);
            }
            RunMessage::SaveAbandoned { note } => {
                if let Some(note) = note {
                    self.note = Some(note);
                }
                self.save_busy.store(false, Ordering::Release);
            }
            RunMessage::Stop => {}
        }
    }

    fn discard(&mut self) {
        self.new_run();
        self.start_pending_digest = false;
        self.note = None;
    }

    /// Gather the facts the save worker needs before the dialog opens:
    /// the device path, its inspected capacity (`DeviceSelection`'s
    /// discovery facts — the helper re-checks them against the opened
    /// node, so nothing is duplicated) and the suggested file name.
    /// Refuses without a selection.
    fn save_request(&self) -> Result<(String, u64, String), String> {
        let Some(device) = self.state.device.as_ref() else {
            return Err("Select a device to save.".to_string());
        };
        Ok((
            device.path.clone(),
            device.size_bytes,
            furus_gui::save::default_save_filename(
                &device.path,
                &furus_gui::save::current_date_compact(),
            ),
        ))
    }

    /// Switch the run machine into its save shape (slice 9c) and name
    /// the destination in the status line. The click handler has
    /// already retired a finished run and cloned the fresh cancel
    /// bridge, so the machine is `Idle` here; a refusal is surfaced
    /// and nothing else changes.
    fn begin_save(&mut self, output: &str) {
        if let Err(error) = self.run.begin_save() {
            self.note = Some(error.to_string());
            return;
        }
        self.run_started = Some(Instant::now());
        self.note = Some(format!("Saving to {output}…"));
    }

    /// Persist GUI-only prefs and surface a save failure in the status line.
    /// A failure never rolls back the in-memory pref (the UI stays in sync
    /// with what the user just clicked) but it is reported honestly.
    fn save_prefs(&mut self) {
        if let Err(error) = self.prefs.save() {
            self.note = Some(format!("Could not save preferences: {error}"));
        }
    }
}

// ---------------------------------------------------------------------------
// Rendering: `GuiState` -> UI properties. One-way display; the only
// strings the window shows come from here.
// ---------------------------------------------------------------------------

/// Pure caption formatter: resolve one static caption id through the bridge.
///
/// The caption ids and their English literals live in the Rust i18n bridge;
/// `main.rs` only marshals the resolved text into a Slint property.
fn caption(bridge: &LocaleCatalog, lang: &str, msgid: &str) -> String {
    bridge.translate(lang, msgid)
}

fn status_with_device_warning(status: &str, note: Option<&str>, warning: Option<&str>) -> String {
    [Some(status), note, warning]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn render(session: &Session, ui: &MainWindow) {
    let state = &session.state;
    let run_view = run_view(&session.run);

    // Slice 7: locale, translated captions and GUI-only preferences. The
    // bridge decides all text; `render` only marshals it into properties.
    let lang = session.lang.as_str();
    let bridge = &session.bridge;
    ui.set_locale_model(model(
        bridge
            .locale_entries()
            .into_iter()
            .map(|(_, display)| display),
    ));
    ui.set_locale_current(SharedString::from(bridge.display_name(lang)));
    ui.set_rtl(bridge.rtl(lang));
    ui.set_caption_language(SharedString::from(caption(bridge, lang, "MSG_138")));
    ui.set_caption_device(SharedString::from(caption(bridge, lang, "IDS_DEVICE_TXT")));
    ui.set_caption_save(SharedString::from(caption(bridge, lang, "SAVE")));
    ui.set_caption_show_all(SharedString::from(caption(
        bridge,
        lang,
        "Show all devices",
    )));
    ui.set_caption_boot(SharedString::from(caption(
        bridge,
        lang,
        "IDS_BOOT_SELECTION_TXT",
    )));
    ui.set_caption_checksum(SharedString::from(caption(bridge, lang, "CHECKSUM")));
    ui.set_caption_msdos_folder(SharedString::from(caption(bridge, lang, "MS-DOS folder")));
    ui.set_caption_browse(SharedString::from(caption(bridge, lang, "Browse…")));
    ui.set_caption_wim_edition(SharedString::from(caption(bridge, lang, "Windows edition")));
    ui.set_caption_partition(SharedString::from(caption(
        bridge,
        lang,
        "IDS_PARTITION_TYPE_TXT",
    )));
    ui.set_caption_target(SharedString::from(caption(
        bridge,
        lang,
        "IDS_TARGET_SYSTEM_TXT",
    )));
    ui.set_caption_fs(SharedString::from(caption(
        bridge,
        lang,
        "IDS_FILE_SYSTEM_TXT",
    )));
    ui.set_caption_cluster(SharedString::from(caption(
        bridge,
        lang,
        "IDS_CLUSTER_SIZE_TXT",
    )));
    ui.set_caption_format_options(SharedString::from(caption(
        bridge,
        lang,
        "IDS_FORMAT_OPTIONS_TXT",
    )));
    ui.set_caption_select(SharedString::from(caption(bridge, lang, "IDC_SELECT")));
    ui.set_caption_image_option(SharedString::from(caption(
        bridge,
        lang,
        "IDS_IMAGE_OPTION_TXT",
    )));
    ui.set_caption_volume_label(SharedString::from(caption(bridge, lang, "IDS_LABEL_TXT")));
    ui.set_caption_extended_label(SharedString::from(caption(
        bridge,
        lang,
        "IDC_EXTENDED_LABEL",
    )));
    ui.set_caption_advanced_options(SharedString::from(caption(
        bridge,
        lang,
        "Advanced options",
    )));
    ui.set_caption_quick_format(SharedString::from(caption(
        bridge,
        lang,
        "IDC_QUICK_FORMAT",
    )));
    ui.set_caption_runtime_validation(SharedString::from(caption(
        bridge,
        lang,
        "IDC_UEFI_MEDIA_VALIDATION",
    )));
    ui.set_caption_verify(SharedString::from(caption(
        bridge,
        lang,
        "Read-back verification",
    )));
    ui.set_caption_persistence(SharedString::from(caption(
        bridge,
        lang,
        "Linux persistence",
    )));
    ui.set_caption_bad_blocks(SharedString::from(caption(bridge, lang, "IDC_BAD_BLOCKS")));
    ui.set_caption_passes(SharedString::from(caption(bridge, lang, "passes")));
    ui.set_caption_show_log(SharedString::from(caption(bridge, lang, "Show log")));
    ui.set_caption_hide_log(SharedString::from(caption(bridge, lang, "Hide log")));
    ui.set_caption_copy_log(SharedString::from(caption(bridge, lang, "Copy log")));
    ui.set_caption_no_log(SharedString::from(caption(
        bridge,
        lang,
        "No log entries yet.",
    )));
    ui.set_caption_start(SharedString::from(caption(bridge, lang, "IDC_START")));
    // `MSG_007` is Cancel in IDD_DIALOG; `IDCANCEL` is Close there. `IDOK`
    // (OK/بستن) lives only in the About box and is deliberately not used.
    ui.set_caption_cancel(SharedString::from(caption(bridge, lang, "MSG_007")));
    ui.set_caption_close(SharedString::from(caption(bridge, lang, "IDCANCEL")));
    ui.set_caption_confirm_title(SharedString::from(caption(
        bridge,
        lang,
        "CONFIRM DESTRUCTIVE WRITE",
    )));
    ui.set_caption_go_back(SharedString::from(caption(bridge, lang, "GO BACK")));
    ui.set_caption_confirm_write(SharedString::from(caption(
        bridge,
        lang,
        "CONFIRM AND WRITE",
    )));
    ui.set_caption_wue_title(SharedString::from(caption(bridge, lang, "MSG_327")));
    ui.set_caption_wue_prompt(SharedString::from(caption(bridge, lang, "MSG_328")));
    ui.set_caption_wue_bypass_tpm(SharedString::from(caption(bridge, lang, "MSG_329")));
    ui.set_caption_wue_bypass_nro(SharedString::from(caption(bridge, lang, "MSG_330")));
    ui.set_caption_wue_create_local(SharedString::from(caption(bridge, lang, "MSG_333")));
    ui.set_caption_wue_match_locale(SharedString::from(caption(bridge, lang, "MSG_334")));
    ui.set_caption_wue_match_time_zone(SharedString::from(caption(
        bridge,
        lang,
        "Match host timezone",
    )));
    ui.set_caption_wue_qol(SharedString::from(caption(bridge, lang, "MSG_324")));
    ui.set_caption_wue_sku_si(SharedString::from(caption(bridge, lang, "MSG_323")));
    ui.set_caption_wue_disable_privacy(SharedString::from(caption(bridge, lang, "MSG_331")));
    ui.set_caption_wue_disable_bitlocker(SharedString::from(caption(bridge, lang, "MSG_335")));
    ui.set_caption_wue_ca_2023(SharedString::from(caption(bridge, lang, "MSG_350")));
    ui.set_caption_ok(SharedString::from(caption(bridge, lang, "OK")));
    ui.set_caption_serial_title(SharedString::from(caption(
        bridge,
        lang,
        "CONFIRM INTERNAL DISK",
    )));
    ui.set_caption_serial_label(SharedString::from(caption(bridge, lang, "serial")));
    ui.set_caption_serial_prompt(SharedString::from(caption(
        bridge,
        lang,
        "Type the device's serial exactly (case-sensitive) to confirm:",
    )));

    let prefs = &session.prefs;
    ui.set_advanced_visible(prefs.advanced_visible());
    ui.set_hash_md5_checked(prefs.hash_md5());
    ui.set_hash_sha1_checked(prefs.hash_sha1());
    ui.set_hash_sha256_checked(prefs.hash_sha256());
    ui.set_hash_sha512_checked(prefs.hash_sha512());

    ui.set_device_model(model(
        session.device_list.devices().iter().map(device_label),
    ));
    ui.set_device_current(SharedString::from(
        state
            .device
            .as_ref()
            .and_then(|selection| {
                session
                    .device_list
                    .devices()
                    .iter()
                    .find(|device| device.dev_path == selection.path)
            })
            .map_or_else(String::new, device_label),
    ));
    ui.set_device_info(SharedString::from(match &state.device {
        Some(selection) => {
            let mut info = format!(
                "{} — {} — {} — {} — {}",
                selection.path,
                human_size(selection.size_bytes),
                selection.model.as_deref().unwrap_or("unknown model"),
                selection.serial.as_deref().unwrap_or("no serial"),
                selection.mount_summary,
            );
            // S40.8 part b: the USB link diagnostics ride the info line
            // only when discovery read them (no new colours, text only).
            if let Some(link) =
                usb_link_text(selection.usb_version.as_deref(), selection.usb_speed_mbps)
            {
                info.push_str(" — ");
                info.push_str(&link);
            }
            info
        }
        None => "No removable device selected.".to_string(),
    }));
    // Slice 7b: the show-all checkbox mirrors the state field; the
    // callback re-filters the raw snapshot (a per-run choice, never
    // persisted).
    ui.set_show_all_checked(state.show_all);

    ui.set_boot_model(model(BOOT_LABELS.iter().copied()));
    ui.set_boot_current(SharedString::from(boot_label(&state.bootloader)));

    // Slice 7c: the MS-DOS system-files row. Visible only while the
    // MS-DOS boot mode is selected; the path is validated (and its
    // error text produced) by GuiState, this file only renders it.
    ui.set_msdos_visible(state.bootloader == BootloaderOpt::MsDos);
    ui.set_msdos_dir(SharedString::from(
        state.msdos_dir.clone().unwrap_or_default(),
    ));

    ui.set_select_enabled(true);
    ui.set_checksum_enabled(state.image.is_some());

    ui.set_image_option_model(model(IMAGE_OPTION_LABELS.iter().copied()));
    ui.set_image_option_visible(state.image_option_enabled());
    ui.set_image_option_current(SharedString::from(image_option_label(&state.image_option)));

    // S40: the Windows To Go edition picker. Rust owns the labels (the
    // analysed report's WIM editions), the visibility fact and the
    // selection; the `.slint` file only renders them.
    ui.set_wim_edition_model(model(state.wim_image_labels()));
    ui.set_wim_edition_visible(state.wim_selection_visible());
    ui.set_wim_edition_current(SharedString::from(state.wim_edition_current()));

    ui.set_scheme_model(model(SCHEME_LABELS.iter().copied()));
    ui.set_scheme_current(SharedString::from(scheme_label(&state.scheme)));
    ui.set_target_model(model(TARGET_LABELS.iter().copied()));
    ui.set_target_current(SharedString::from(target_label(&state.target)));

    ui.set_fs_model(model(FS_LABELS.iter().copied()));
    ui.set_fs_enabled(state.filesystem_enabled());
    ui.set_fs_current(SharedString::from(fs_label(&state.filesystem)));

    ui.set_cluster_model(model(CLUSTER_LABELS.iter().copied()));
    ui.set_cluster_current(SharedString::from(cluster_label(state.cluster_bytes)));

    ui.set_volume_label(SharedString::from(
        state.volume_label.clone().unwrap_or_default(),
    ));
    ui.set_extended_label_checked(state.extended_label);
    ui.set_quick_format_checked(state.quick_format);
    // S40 part b: the runtime-validation checkbox mirrors the state
    // field; the callback copies it back (no persistence).
    ui.set_runtime_validation_checked(state.runtime_validation);
    // Slice 7a: verify mirrors the state field the same way. The
    // persistence checkbox mirrors the state field gated by the image's
    // reported support: an unsupported image renders the control
    // unchecked and disabled, and the plan value stays `false`.
    ui.set_verify_checked(state.verify);
    ui.set_persistence_available(state.persistence_available());
    ui.set_persistence_checked(state.persistence_available() && state.persistence);

    let bad_blocks = state.bad_blocks_passes > 0;
    ui.set_bad_blocks_checked(bad_blocks);
    ui.set_passes_model(model(PASSES_LABELS.iter().copied()));
    ui.set_passes_enabled(bad_blocks);
    ui.set_passes_current(SharedString::from(passes_label(
        state.bad_blocks_passes.max(1),
    )));

    // The lock flag from `Run` gates every configuration control with one
    // binding; the per-control flags above still express weaker rules
    // (e.g. the checksum button needs an analysed image).
    ui.set_form_enabled(!run_view.locked);
    ui.set_cancel_enabled(run_view.cancel_enabled);
    ui.set_start_enabled(state.start_enabled() && run_view.start_enabled);
    ui.set_close_enabled(run_view.close_enabled);

    // Slice 9c: the drive-save button mirrors the pure enablement
    // matrix (a device, no run in flight, no save dialog open), and a
    // disabled button carries its reason in the status line.
    let run_active = session.run.configuration_locked();
    let save_busy = session.save_busy.load(Ordering::Acquire);
    let save_enabled =
        furus_gui::save::save_button_enabled(state.device.is_some(), run_active, save_busy);

    let confirming = matches!(session.run.state(), RunState::Confirming);
    ui.set_confirm_visible(confirming);
    if confirming {
        ui.set_confirm_facts(SharedString::from(session.run.device().map_or_else(
            String::new,
            |facts| {
                confirmation_facts(
                    facts,
                    state.windows_options_summary().as_deref(),
                    state.format_options_summary().as_deref(),
                )
            },
        )));
    }

    ui.set_progress_value(run_view.progress);
    ui.set_step_text(SharedString::from(run_view.detail.clone()));
    ui.set_log_text(SharedString::from(log_lines(session.run.logs()).join("\n")));

    let checksum_result = session.checksum_result.as_ref();
    ui.set_checksum_visible(session.checksum_visible);
    ui.set_checksum_progress(checksum_progress(checksum_result));
    ui.set_checksum_digests(model(checksum_digests(checksum_result)));
    ui.set_checksum_status(SharedString::from(checksum_status(checksum_result)));
    ui.set_checksum_cancel_enabled(checksum_cancel_enabled(
        session.checksum_visible,
        checksum_result,
    ));

    let mut status = state.status_text().to_string();
    if let Some(terminal) = &run_view.terminal {
        status.push('\n');
        status.push_str(terminal);
    }
    if !save_enabled
        && let Some(reason) =
            furus_gui::save::save_disabled_reason(state.device.is_some(), run_active, save_busy)
    {
        status.push('\n');
        status.push_str("Save drive to image: ");
        status.push_str(reason);
        status.push('.');
    }
    ui.set_save_enabled(save_enabled);
    ui.set_status_text(SharedString::from(status_with_device_warning(
        &status,
        session.note.as_deref(),
        session.device_list.warning(),
    )));
}

// ---------------------------------------------------------------------------
// Window construction and callback wiring.
// ---------------------------------------------------------------------------

fn run_gui(startup_path: Option<PathBuf>) -> Result<(), slint::PlatformError> {
    let ui = MainWindow::new()?;
    // Slice 7b: both the initial snapshot and the watcher carry the raw
    // candidate list (the CLI's show-all filter with `show_all: true`),
    // so toggling the checkbox can re-filter the *same* snapshot
    // immediately. `Session::with_prefs` re-filters it with the current
    // `show_all` (off at startup) and every later publication is
    // re-filtered the same way in `Session::apply_devices`.
    let discovery = match sysfs::enumerate(&SysfsRoot::new("/sys")) {
        Ok(found) => furus_gui::devices::Discovery {
            devices: discover_candidates(found, true).devices,
            warning: None,
        },
        Err(error) => furus_gui::devices::Discovery {
            devices: Vec::new(),
            warning: Some(format!("Device discovery failed: {error}")),
        },
    };
    // Startup: load one TOML config through the core-owned bridge, then
    // build the asset-or-embedded catalog for the saved locale. A load
    // failure is reported but never overwrites the user's config file.
    let config_path = furus_core::paths::default_config_path();
    let (prefs, warning) = match GuiPrefs::load(&config_path) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!("furus-gui: could not load GUI preferences: {error}");
            (GuiPrefs::defaults(&config_path), None)
        }
    };
    let bridge = Arc::new(LocaleCatalog::load(prefs.locale()));
    let mut started = Session::with_prefs(discovery, bridge, prefs);
    if let Some(warning) = warning {
        started.note = Some(warning);
    }
    let session = SessionHandle::new(started);
    let epoch = Arc::new(AtomicU64::new(0));
    let (analysis_tx, analysis_rx) = mpsc::channel::<AnalysisMessage>();
    let analysis_shutdown_tx = analysis_tx.clone();
    let analysis_dispatch_session = session.clone();
    let analysis_dispatch_weak = ui.as_weak();
    let analysis_dispatcher = thread::spawn(move || {
        while let Ok(message) = analysis_rx.recv() {
            let AnalysisMessage::Result(result) = message else {
                break;
            };
            let result = *result;
            let session = analysis_dispatch_session.clone();
            let weak = analysis_dispatch_weak.clone();
            if slint::invoke_from_event_loop(move || {
                let mut session = session.borrow_mut();
                if session.apply_analysis(result)
                    && let Some(ui) = weak.upgrade()
                {
                    render(&session, &ui);
                }
            })
            .is_err()
            {
                break;
            }
        }
    });
    let analyzer = AnalyzerWorker::spawn_production(move |result| {
        analysis_tx
            .send(AnalysisMessage::Result(Box::new(result)))
            .is_ok()
    });
    let analyzer_sender = analyzer.sender();

    // Checksum worker: one long-lived thread publishing progress and the
    // terminal result into an mpsc channel. The dispatcher is the only place
    // that touches Session/Slint, matching the analysis and device paths.
    let (checksum_tx, checksum_rx) = mpsc::channel::<ChecksumResult>();
    let checksum_dispatch_session = session.clone();
    let checksum_dispatch_weak = ui.as_weak();
    let checksum_dispatcher = thread::spawn(move || {
        while let Ok(result) = checksum_rx.recv() {
            let session = checksum_dispatch_session.clone();
            let weak = checksum_dispatch_weak.clone();
            if slint::invoke_from_event_loop(move || {
                let mut session = session.borrow_mut();
                if session.apply_checksum_result(result)
                    && let Some(ui) = weak.upgrade()
                {
                    render(&session, &ui);
                }
            })
            .is_err()
            {
                break;
            }
        }
    });
    let checksum_worker = ChecksumWorker::spawn(move |result| checksum_tx.send(result).is_ok());
    let checksum_sender = checksum_worker.sender();

    let (updates_tx, updates_rx) = mpsc::channel();
    let dispatcher_session = session.clone();
    let dispatcher_weak = ui.as_weak();
    let dispatcher = thread::spawn(move || {
        while let Ok(update) = updates_rx.recv() {
            let session = dispatcher_session.clone();
            let weak = dispatcher_weak.clone();
            if slint::invoke_from_event_loop(move || {
                let mut session = session.borrow_mut();
                if session.apply_devices(update)
                    && let Some(ui) = weak.upgrade()
                {
                    render(&session, &ui);
                }
            })
            .is_err()
            {
                break;
            }
        }
    });
    // Slice 7b: the watcher enumerates with the show-all filter so every
    // publication carries fixed disks too; the session re-filters each
    // snapshot with the current `show_all` (see `push_devices`).
    let worker = match furus_gui::devices::start_live_watcher(true, Arc::clone(&epoch), {
        move |update| updates_tx.send(update).is_ok()
    }) {
        Ok((_initial, worker)) => Some(worker),
        Err(error) => {
            session.borrow_mut().note =
                Some(format!("Device hotplug watcher unavailable: {error}"));
            None
        }
    };

    // The helper worker only publishes data here; the event-loop dispatcher
    // is the sole place that mutates `Run` and the Slint properties.
    let (run_tx, run_rx) = mpsc::channel::<RunMessage>();
    let run_dispatch_session = session.clone();
    let run_dispatch_weak = ui.as_weak();
    let run_dispatcher = thread::spawn(move || {
        while let Ok(message) = run_rx.recv() {
            if matches!(message, RunMessage::Stop) {
                break;
            }
            let session = run_dispatch_session.clone();
            let weak = run_dispatch_weak.clone();
            if slint::invoke_from_event_loop(move || {
                let mut session = session.borrow_mut();
                session.apply_run_message(message);
                if let Some(ui) = weak.upgrade() {
                    render(&session, &ui);
                }
            })
            .is_err()
            {
                break;
            }
        }
    });
    let run_worker_handle: Arc<Mutex<Option<thread::JoinHandle<()>>>> = Arc::new(Mutex::new(None));

    // Every callback: mutate `GuiState` through the session, then
    // re-render the whole form from `GuiState` (one-way display).
    {
        let session = session.clone();
        let epoch = Arc::clone(&epoch);
        let weak = ui.as_weak();
        ui.on_device_selected(move |label| {
            if let Some(ui) = weak.upgrade() {
                let mut session = session.borrow_mut();
                if let Some(next_epoch) = session.select_device(&label) {
                    epoch.store(next_epoch, Ordering::Release);
                }
                render(&session, &ui);
            }
        });
    }
    {
        // Slice 7b: "show all devices" re-filters the last raw snapshot
        // through the same filter the CLI's --show-all uses, so fixed
        // disks appear (with the destruction warning) or disappear
        // immediately; a selection the stricter filter removes is
        // cleared by `Session::set_show_all` and explained in the note.
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_show_all_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.set_show_all(ui.get_show_all_checked());
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_boot_selected(move |label| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                // Slice 7c: the standalone boot modes route through
                // GuiState, which clears the MS-DOS folder when leaving
                // that mode and stale errors on every switch.
                guard.state.select_boot_mode(boot_value(&label));
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        // The MS-DOS folder picker (slice 7c) mirrors the SELECT picker's
        // threading: a synchronous portal dialog runs on a dedicated
        // worker thread, the busy flag prevents a second dialog, and the
        // outcome is applied back on the event loop. The folder is
        // validated headlessly in GuiState (`set_msdos_dir`); an
        // incomplete folder is surfaced there, never planned.
        let picker_busy = Arc::new(AtomicBool::new(false));
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_msdos_browse_clicked(move || {
            if picker_busy.swap(true, Ordering::AcqRel) {
                return;
            }
            let session = session.clone();
            let weak = weak.clone();
            let busy = Arc::clone(&picker_busy);
            if thread::Builder::new()
                .name("furus-folder-picker".to_string())
                .spawn(move || {
                    let outcome = furus_gui::picker::pick_directory_path();
                    let busy_for_loop = Arc::clone(&busy);
                    if slint::invoke_from_event_loop(move || {
                        {
                            let mut session = session.borrow_mut();
                            match outcome {
                                PickerOutcome::Selected(path) => {
                                    session.state.set_msdos_dir(&path);
                                }
                                PickerOutcome::Cancelled => {}
                                PickerOutcome::Unavailable(msg) => {
                                    session.note = Some(msg);
                                }
                            }
                        }
                        if let Some(ui) = weak.upgrade() {
                            render(&session.borrow(), &ui);
                        }
                        busy_for_loop.store(false, Ordering::Release);
                    })
                    .is_err()
                    {
                        busy.store(false, Ordering::Release);
                    }
                })
                .is_err()
            {
                picker_busy.store(false, Ordering::Release);
            }
        });
    }
    {
        // The picker dialog is synchronous and can block for as long as the
        // user takes, so it runs on a dedicated worker thread. The busy flag
        // (toggled on this UI thread) prevents a second dialog while one is
        // already open; every Session/Slint mutation is bounced back onto the
        // event loop, matching the other dispatchers in this file.
        let picker_busy = Arc::new(AtomicBool::new(false));
        let session = session.clone();
        let sender = analyzer_sender.clone();
        let weak = ui.as_weak();
        ui.on_select_clicked(move || {
            if picker_busy.swap(true, Ordering::AcqRel) {
                return;
            }
            let session = session.clone();
            let sender = sender.clone();
            let weak = weak.clone();
            let busy = Arc::clone(&picker_busy);
            if thread::Builder::new()
                .name("furus-file-picker".to_string())
                .spawn(move || {
                    let outcome = furus_gui::picker::pick_image_path();
                    let busy_for_loop = Arc::clone(&busy);
                    if slint::invoke_from_event_loop(move || {
                        {
                            let mut session = session.borrow_mut();
                            match outcome {
                                PickerOutcome::Selected(path) => {
                                    session.select_image(path, &sender);
                                }
                                PickerOutcome::Cancelled => {}
                                PickerOutcome::Unavailable(msg) => {
                                    session.note = Some(msg);
                                }
                            }
                        }
                        if let Some(ui) = weak.upgrade() {
                            render(&session.borrow(), &ui);
                        }
                        busy_for_loop.store(false, Ordering::Release);
                    })
                    .is_err()
                    {
                        busy.store(false, Ordering::Release);
                    }
                })
                .is_err()
            {
                picker_busy.store(false, Ordering::Release);
            }
        });
    }
    {
        // Slice 9c: the "SAVE" drive-to-image action. Like SELECT, the
        // dialog is synchronous and runs on a dedicated worker thread;
        // the session-owned busy flag prevents a second dialog (and a
        // racing START) while one is open. The outcome rides the run
        // channel, so the run dispatcher — the only place `Run` is
        // mutated — applies SaveStarted/SaveAbandoned and the event
        // stream in order. A finished run is retired *before* the
        // fresh cancel bridge is cloned, so the worker installs its
        // `Cancel` handle into exactly the bridge the new run owns.
        let session = session.clone();
        let weak = ui.as_weak();
        let run_tx = run_tx.clone();
        ui.on_save_clicked(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let (request, bridge) = {
                let mut guard = session.borrow_mut();
                if guard.save_busy.swap(true, Ordering::AcqRel) {
                    return;
                }
                if matches!(guard.run.state(), RunState::Finished(_)) {
                    guard.new_run();
                }
                let request = guard.save_request();
                let bridge = guard.cancel_bridge.clone();
                (request, bridge)
            };
            let sender = run_tx.clone();
            match request {
                Ok((device, length, default_name)) => {
                    render(&session.borrow(), &ui);
                    // `render` rewrites the status from state on every
                    // pass; set the dialog hint after it so the user
                    // sees where the window is while the dialog is up.
                    ui.set_status_text(SharedString::from("Choose where to save the drive image…"));
                    if let Err(error) = thread::Builder::new()
                        .name("furus-save".to_string())
                        .spawn(move || save_worker(device, length, default_name, bridge, sender))
                    {
                        let mut guard = session.borrow_mut();
                        guard.save_busy.store(false, Ordering::Release);
                        guard.note = Some(format!("Could not start the save worker: {error}"));
                        drop(guard);
                        render(&session.borrow(), &ui);
                    }
                }
                Err(message) => {
                    let mut guard = session.borrow_mut();
                    guard.save_busy.store(false, Ordering::Release);
                    guard.note = Some(message);
                    drop(guard);
                    render(&session.borrow(), &ui);
                }
            }
        });
    }
    {
        let session = session.clone();
        let sender = checksum_sender.clone();
        let weak = ui.as_weak();
        ui.on_checksum_clicked(move || {
            if let Some(ui) = weak.upgrade() {
                session.borrow_mut().begin_checksum(&sender);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_checksum_cancel_clicked(move || {
            if let Some(ui) = weak.upgrade() {
                session.borrow_mut().request_checksum_cancel();
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_checksum_close_clicked(move || {
            if let Some(ui) = weak.upgrade() {
                session.borrow_mut().close_checksum();
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_image_option_selected(move |label| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.set_image_option(image_option_value(&label));
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_wim_edition_selected(move |label| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.select_wim_image(&label);
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_scheme_selected(move |label| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.scheme = scheme_value(&label);
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_target_selected(move |label| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.target = target_value(&label);
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_fs_selected(move |label| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.select_filesystem(fs_value(&label));
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_cluster_selected(move |label| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.cluster_bytes = cluster_value(&label);
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_label_edited(move |label| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.set_volume_label(label.to_string());
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_extended_label_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.extended_label = ui.get_extended_label_checked();
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_quick_format_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.quick_format = ui.get_quick_format_checked();
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_runtime_validation_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.runtime_validation = ui.get_runtime_validation_checked();
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_verify_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.verify = ui.get_verify_checked();
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_persistence_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                // The checkbox is disabled for an image without a
                // persistence mode; the gate is repeated here so a stale
                // selection can never survive a toggle either.
                let available = guard.state.persistence_available();
                guard.state.persistence = ui.get_persistence_checked() && available;
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_bad_blocks_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.state.bad_blocks_passes = if ui.get_bad_blocks_checked() { 1 } else { 0 };
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_passes_selected(move |label| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                if guard.state.bad_blocks_passes > 0 {
                    guard.state.bad_blocks_passes = passes_value(&label);
                }
                guard.note = None;
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_start_clicked(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            // Slice 9c: a save dialog is open (or its `StartSave` is
            // being authorized); START would steal the run the save is
            // about to occupy, so it waits with an explanation instead.
            if session.borrow().save_busy.load(Ordering::Acquire) {
                let mut guard = session.borrow_mut();
                guard.note = Some(
                    "A drive save is being prepared; finish or cancel it before starting a write."
                        .to_string(),
                );
                drop(guard);
                render(&session.borrow(), &ui);
                return;
            }
            // Slice 7b: a non-removable (fixed) device is confirmed by
            // typing its serial before anything is planned; on OK the
            // flow continues exactly as this handler would have.
            if session.borrow().state.serial_confirmation_required() {
                open_serial_modal(&session, &ui);
                return;
            }
            let is_windows = session
                .borrow()
                .state
                .image
                .as_ref()
                .is_some_and(|image| image.is_windows);
            if !is_windows {
                // Non-Windows images keep the original straight-to-confirm
                // flow: START only plans and opens the destructive gate.
                session.borrow_mut().start();
                render(&session.borrow(), &ui);
                return;
            }

            // S37 slice 5: a Windows image shows the WUE form first and
            // plans nothing until OK has validated the choices.
            open_wue_modal(&session, &ui);
        });
    }
    {
        // Dismissing the WUE form changes no planning state; `render` never
        // touches `wue-visible`, so the explicit hide here is authoritative.
        let weak = ui.as_weak();
        ui.on_wue_cancel_clicked(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_wue_visible(false);
                ui.set_wue_error(SharedString::from(""));
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_wue_ok_clicked(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let form = WueForm::from_ui(&ui);
            // The host tag and host zone were captured at image-selection
            // time and live outside `windows_customization`, so they
            // survive unchecked checkboxes and re-opening of the form.
            let (host_locale_tag, host_time_zone) = {
                let guard = session.borrow();
                (
                    guard.state.host_locale_tag.clone(),
                    guard.state.host_time_zone.clone(),
                )
            };
            let customization = match form
                .into_customization(host_locale_tag.as_deref(), host_time_zone.as_deref())
            {
                Ok(customization) => customization,
                Err(message) => {
                    // A bad value leaves the modal open and plans nothing.
                    ui.set_wue_error(SharedString::from(message));
                    return;
                }
            };
            {
                let mut guard = session.borrow_mut();
                guard.state.windows_customization = customization;
            }
            ui.set_wue_error(SharedString::from(""));
            ui.set_wue_visible(false);
            // Existing flow: START plans and opens CONFIRM DESTRUCTIVE WRITE.
            session.borrow_mut().start();
            render(&session.borrow(), &ui);
        });
    }
    {
        // Slice 7b: dismissing the serial-confirmation modal changes no
        // planning state; `render` never touches `serial-visible`, so the
        // explicit hide here is authoritative (same pattern as the WUE
        // cancel).
        let weak = ui.as_weak();
        ui.on_serial_cancel_clicked(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_serial_visible(false);
                ui.set_serial_error(SharedString::from(""));
            }
        });
    }
    {
        // The typed serial is accepted only when `state::confirm_serial`
        // — the exact, case-sensitive comparison the CLI's
        // `--confirm-serial` and `furus_core::safety` use — accepts it.
        // A wrong serial leaves the modal open with an inline error and
        // plans nothing. On success the typed value is stored (build_plan
        // derives `confirmed_serial` from it) and the START flow continues
        // exactly as the START button would have.
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_serial_ok_clicked(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let typed = ui.get_serial_typed().to_string();
            let gate = {
                let guard = session.borrow();
                let Some(device) = guard.state.device.clone() else {
                    ui.set_serial_visible(false);
                    return;
                };
                GuiState::confirm_serial(guard.state.show_all, &typed, &device)
            };
            match gate {
                Ok(typed) => {
                    {
                        let mut guard = session.borrow_mut();
                        guard.state.serial_confirmation = typed;
                    }
                    ui.set_serial_error(SharedString::from(""));
                    ui.set_serial_visible(false);
                    continue_start(&session, &ui);
                }
                Err(message) => {
                    ui.set_serial_error(SharedString::from(message));
                }
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        let run_tx = run_tx.clone();
        let handles = Arc::clone(&run_worker_handle);
        ui.on_confirm_clicked(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let (plan, bridge) = {
                let mut guard = session.borrow_mut();
                let plan = guard.confirm();
                (plan, guard.cancel_bridge.clone())
            };
            let Some(plan) = plan else {
                render(&session.borrow(), &ui);
                return;
            };
            // Hide the dialog and lock the form before any process starts.
            render(&session.borrow(), &ui);
            // `render` rewrites these from run state on every pass; set
            // the message after it so the user sees feedback while the
            // helper authenticates (pkexec) and streams the image digest.
            ui.set_step_text(SharedString::from("Authenticating and starting helper…"));
            ui.set_status_text(SharedString::from("Authenticating and starting helper…"));
            let sender = run_tx.clone();
            let handle = thread::Builder::new()
                .name("furus-run-worker".to_string())
                .spawn(move || run_worker(plan, bridge, sender));
            if let Ok(handle) = handle {
                if let Ok(mut slot) = handles.lock() {
                    *slot = Some(handle);
                }
            } else {
                let _ = run_tx.send(RunMessage::Failed(
                    "could not start the helper worker thread".to_string(),
                ));
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_cancel_clicked(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                let _ = guard.run.cancel();
                guard.cancel_bridge.request();
                drop(guard);
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_discard_clicked(move || {
            if let Some(ui) = weak.upgrade() {
                session.borrow_mut().discard();
                render(&session.borrow(), &ui);
            }
        });
    }
    {
        // Copy the formatted log to the clipboard. The helper chain may block
        // (it writes to a child process and waits for its exit), so the work
        // runs on a short-lived thread and only the result comes back to the
        // event loop, matching the picker/analysis/checksum patterns above.
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_copy_log_clicked(move || {
            // Read the same formatted text `render` pushes into `log-text`.
            let text = log_lines(session.borrow().run.logs()).join("\n");
            if text.is_empty() {
                return;
            }
            let dispatch_session = session.clone();
            let dispatch_weak = weak.clone();
            if thread::Builder::new()
                .name("furus-clipboard".to_string())
                .spawn(move || {
                    let outcome = furus_gui::clipboard::copy_text(&text);
                    // If the event loop is gone (window already closed) there
                    // is no status line left to update; drop the publish.
                    let _ = slint::invoke_from_event_loop(move || {
                        let mut session = dispatch_session.borrow_mut();
                        session.note = Some(match outcome {
                            ClipboardOutcome::Copied => "Copied log to clipboard.".to_string(),
                            ClipboardOutcome::Unavailable => {
                                "Could not copy log: install wl-copy, xclip, or xsel.".to_string()
                            }
                            ClipboardOutcome::Failed(error) => {
                                format!("Could not copy log: {error}")
                            }
                        });
                        if let Some(ui) = dispatch_weak.upgrade() {
                            render(&session, &ui);
                        }
                    });
                })
                .is_err()
            {
                session.borrow_mut().note =
                    Some("Could not copy log: clipboard thread unavailable".to_string());
                if let Some(ui) = weak.upgrade() {
                    render(&session.borrow(), &ui);
                }
            }
        });
    }

    // Slice 7 callbacks: locale change, the four hash-display toggles and
    // advanced-options visibility. Each mutates only GUI prefs and saves
    // through the core config; none touches planning or run state.
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_locale_selected(move |display| {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                if let Some(tag) = guard.bridge.tag_for_display(&display) {
                    guard.lang = tag.clone();
                    guard.prefs.set_locale(Some(tag));
                    guard.save_prefs();
                }
                render(&guard, &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_hash_md5_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.prefs.set_hash_md5(ui.get_hash_md5_checked());
                guard.save_prefs();
                render(&guard, &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_hash_sha1_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.prefs.set_hash_sha1(ui.get_hash_sha1_checked());
                guard.save_prefs();
                render(&guard, &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_hash_sha256_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.prefs.set_hash_sha256(ui.get_hash_sha256_checked());
                guard.save_prefs();
                render(&guard, &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_hash_sha512_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.prefs.set_hash_sha512(ui.get_hash_sha512_checked());
                guard.save_prefs();
                render(&guard, &ui);
            }
        });
    }
    {
        let session = session.clone();
        let weak = ui.as_weak();
        ui.on_advanced_visible_toggled(move || {
            if let Some(ui) = weak.upgrade() {
                let mut guard = session.borrow_mut();
                guard.prefs.set_advanced_visible(ui.get_advanced_visible());
                guard.save_prefs();
                render(&guard, &ui);
            }
        });
    }
    {
        let session = session.clone();
        ui.on_close_clicked(move || {
            // Read the flag under a short borrow, then release it before any
            // quit path so no guard is held across the event loop shutdown.
            let close_enabled = run_view(&session.borrow().run).close_enabled;
            if close_enabled {
                let _ = slint::quit_event_loop();
            }
        });
    }
    {
        // The window manager's X button bypasses the CLOSE callback. Refuse a
        // close while a write is in flight and surface the reason in the status
        // bar, mirroring the disabled footer button.
        let session = session.clone();
        let weak = ui.as_weak();
        ui.window().on_close_requested(move || {
            let Some(ui) = weak.upgrade() else {
                return slint::CloseRequestResponse::HideWindow;
            };
            let close_enabled = run_view(&session.borrow().run).close_enabled;
            if close_enabled {
                slint::CloseRequestResponse::HideWindow
            } else {
                session.borrow_mut().note = Some(
                    "Write in progress — click CANCEL first or wait for it to finish before closing."
                        .to_string(),
                );
                render(&session.borrow(), &ui);
                slint::CloseRequestResponse::KeepWindowShown
            }
        });
    }

    if let Some(path) = startup_path {
        session.borrow_mut().select_image(path, &analyzer_sender);
    }

    render(&session.borrow(), &ui);
    let result = ui.run();
    // Cancel any checksum still in flight so its worker returns at the next
    // read chunk, then shut it down and join its dispatcher like the others.
    session.borrow().checksum.cancel();
    checksum_worker.shutdown();
    analyzer.shutdown();
    let _ = analysis_shutdown_tx.send(AnalysisMessage::Stop);
    drop(worker.map(|worker| worker.shutdown()));
    // Ask any in-flight helper to stop so its event stream ends and the
    // worker can be joined. A pkexec authorization budget bounds the wait.
    session.borrow().cancel_bridge.request();
    let _ = run_tx.send(RunMessage::Stop);
    if let Ok(mut slot) = run_worker_handle.lock()
        && let Some(handle) = slot.take()
    {
        let _ = handle.join();
    }
    let _ = run_dispatcher.join();
    let _ = dispatcher.join();
    let _ = analysis_dispatcher.join();
    let _ = checksum_dispatcher.join();
    result
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
