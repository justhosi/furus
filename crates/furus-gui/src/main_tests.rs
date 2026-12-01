use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use furus_core::planner::BootloaderOpt;
use furus_gui::checksum::{ChecksumOutcome, ChecksumResult, Digests};
use furus_gui::config_bridge::GuiPrefs;
use furus_gui::devices::{DeviceUpdate, Discovery};
use furus_gui::i18n_bridge::LocaleCatalog;
use furus_gui::run::{DeviceFacts, LogEntry, Run, RunState, StepLabel};
use furus_gui::state::{GuiError, GuiState};
use furus_linux::{Device, Partition, Transport};
use furus_proto::{Completion, EVENT_STREAM_VERSION, Event, LogLevel, Outcome, Progress};

use super::{
    CancelBridge, RunMessage, Session, WueForm, caption, checksum_digests, checksum_progress,
    checksum_status, confirmation_facts, device_label, log_lines, mount_source_matches,
    mount_summary_from_table, run_view, startup_refusal, status_with_device_warning,
    unescape_mount_field, wue_match_time_zone_checked,
};

static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);

/// A 4 KiB raw image with no container magic — enough for the planner
/// fixture, written and removed entirely in the temp directory.
struct ImageFile(PathBuf);

impl ImageFile {
    fn raw() -> Self {
        let serial = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "furus-gui-slice5-{}-{serial}.img",
            std::process::id()
        ));
        fs::write(&path, [0xA5; 4096]).expect("write raw fixture");
        Self(path)
    }
}

impl Drop for ImageFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn planned_gui() -> (GuiState, ImageFile) {
    let image = ImageFile::raw();
    let mut device = fixture_device("sdz");
    device.size_bytes = 32_010_928_128;
    let mut gui = GuiState::default();
    gui.select_device(&device, "not mounted");
    gui.select_image(&image.0, false).expect("inspect fixture");
    (gui, image)
}

/// S40 part b: a config file with
/// `[advanced] enable_runtime_validation = true`, loaded through the
/// normal `GuiPrefs::load` path (temp file, removed afterwards).
struct RuntimeValidationPrefs(std::path::PathBuf);

impl RuntimeValidationPrefs {
    fn enabled() -> Self {
        let serial = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "furus-gui-slice5b-config-{}-{serial}.toml",
            std::process::id()
        ));
        fs::write(&path, "[advanced]\nenable_runtime_validation = true\n")
            .expect("seed config file");
        Self(path)
    }

    fn load(&self) -> GuiPrefs {
        GuiPrefs::load(&self.0).expect("load config").0
    }
}

impl Drop for RuntimeValidationPrefs {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Slice 7a: a config file with `[advanced] verify = true`, loaded
/// through the normal `GuiPrefs::load` path (temp file, removed
/// afterwards).
struct VerifyPrefs(std::path::PathBuf);

impl VerifyPrefs {
    fn enabled() -> Self {
        let serial = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "furus-gui-slice7a-config-{}-{serial}.toml",
            std::process::id()
        ));
        fs::write(&path, "[advanced]\nverify = true\n").expect("seed config file");
        Self(path)
    }

    fn load(&self) -> GuiPrefs {
        GuiPrefs::load(&self.0).expect("load config").0
    }
}

impl Drop for VerifyPrefs {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn progress_event(step: usize, op: &str, done: u64, total: Option<u64>) -> Event {
    Event::Progress(Progress::new("s-1", step, op, done, total))
}

fn done_event(outcome: Outcome) -> Event {
    Event::Done(Completion {
        session: "s-1".to_string(),
        version: EVENT_STREAM_VERSION,
        outcome,
    })
}

fn fixture_device(name: &str) -> Device {
    Device {
        sysfs: format!("fixture/class/block/{name}"),
        name: name.to_string(),
        dev_path: format!("/dev/{name}"),
        size_bytes: 8 * 1024 * 1024,
        sector_size: 512,
        physical_sector_size: 512,
        removable: true,
        read_only: false,
        usb: true,
        vendor: Some("Test".to_string()),
        model: Some(format!("{name} test device")),
        serial: Some(format!("serial-{name}")),
        transport: Transport::Usb,
        partition_table: None,
        vid_pid: Some("1234:5678".to_string()),
        port_path: Some(format!("usb-{name}")),
        usb_version: None,
        usb_speed_mbps: None,
        partitions: vec![Partition {
            name: format!("{name}1"),
            number: Some(1),
            size_bytes: 4096,
            fstype: Some("vfat".to_string()),
        }],
    }
}

/// The same stick with the removable bit cleared: a fixed/internal disk
/// that only a show-all re-filter lists (slice 7b).
fn fixed_fixture_device(name: &str) -> Device {
    let mut device = fixture_device(name);
    device.removable = false;
    device.usb = false;
    device.transport = Transport::Sata;
    device
}

/// The removal path end to end: `DeviceListState` clears its identity and
/// the session must clear the *planning* state too, so START cannot plan
/// against a stick that is no longer plugged in.
#[test]
fn unplugging_the_selected_device_clears_the_planning_state() {
    let stick = fixture_device("sdb");
    let mut session = Session::new(Discovery {
        devices: vec![stick],
        warning: None,
    });
    assert!(
        session.state.device.is_some(),
        "the first discovered device is auto-selected"
    );

    let applied = session.apply_devices(DeviceUpdate {
        epoch: 0,
        sequence: 1,
        devices: Vec::new(),
        warning: None,
        error: None,
    });

    assert!(applied, "the removal snapshot is the newest one");
    assert!(session.device_list.selected_identity().is_none());
    assert!(session.state.device.is_none());
    assert_eq!(
        session.state.status_text(),
        "Selected device was disconnected."
    );
    assert!(matches!(
        session.state.build_plan(),
        Err(GuiError::NoDevice)
    ));
}

/// The other direction: a snapshot that still carries the selected device
/// must not clear it.
#[test]
fn a_snapshot_that_still_carries_the_selected_device_keeps_it_selected() {
    let first = fixture_device("sdb");
    let second = fixture_device("sdc");
    let mut session = Session::new(Discovery {
        devices: vec![first.clone()],
        warning: None,
    });

    assert!(session.apply_devices(DeviceUpdate {
        epoch: 0,
        sequence: 1,
        devices: vec![first.clone(), second],
        warning: None,
        error: None,
    }));

    let selected = session
        .state
        .device
        .as_ref()
        .expect("device stays selected");
    assert_eq!(selected.path, first.dev_path);
    assert_eq!(
        session.device_list.selected_identity(),
        Some(first.identity().as_str())
    );
}

#[test]
fn start_reports_planner_refusal_without_attempting_any_write() {
    let mut session = Session::new(Discovery {
        devices: Vec::new(),
        warning: None,
    });

    session.start();

    assert!(
        session
            .note
            .as_deref()
            .is_some_and(|note| note.contains("Planning refused"))
    );
    assert!(
        session
            .note
            .as_deref()
            .is_some_and(|note| note.contains("Select a removable device"))
    );
    assert!(session.state.device.is_none());
}

#[test]
fn start_surfaces_a_manual_label_the_planner_refuses_before_confirmation() {
    let mut device = fixture_device("sdz");
    device.size_bytes = 32_010_928_128;
    let mut session = Session::new(Discovery {
        devices: vec![device],
        warning: None,
    });
    let image = ImageFile::raw();
    session
        .state
        .select_image(&image.0, false)
        .expect("inspect fixture");
    session.state.set_volume_label("FEDORA-KDE-LIVE-2026"); // 20 bytes on fat32

    session.start();

    let note = session
        .note
        .as_deref()
        .expect("START leaves an inline note");
    assert!(note.contains("Planning refused"), "{note}");
    assert!(note.contains("fat32"), "{note}");
    assert!(
        matches!(session.run.state(), RunState::Idle),
        "an unstorable label never opens the confirmation gate"
    );
}

#[test]
fn start_plans_a_standalone_freedos_stick_without_an_image() {
    // Slice 7c through the Session wiring: the Boot selection combo
    // routes through `select_boot_mode`, and START plans the FreeDOS
    // stick with no image selected at all — the plan carries the empty
    // image placeholder, the FreeDOS bootloader mode and no write
    // step, and lands in the ordinary confirmation gate.
    let mut device = fixture_device("sdz");
    device.size_bytes = 32_010_928_128;
    let mut session = Session::new(Discovery {
        devices: vec![device],
        warning: None,
    });

    session.state.select_boot_mode(BootloaderOpt::Freedos);
    session.start();

    let note = session
        .note
        .as_deref()
        .expect("START leaves an inline note");
    assert!(note.contains("Planned:"), "{note}");
    assert!(
        matches!(session.run.state(), RunState::Confirming),
        "the ordinary confirmation gate opens: {:?}",
        session.run.state()
    );
    let plan = session.run.plan().expect("START prepared a plan");
    assert!(plan.image.path.is_empty(), "the placeholder is sealed");
    assert!(
        plan.steps
            .iter()
            .all(|step| !matches!(step, furus_proto::Step::Write { .. })),
        "no write step in {:?}",
        plan.steps
    );
    assert!(
        plan.steps
            .iter()
            .any(|step| matches!(step, furus_proto::Step::Bootloader { mode } if *mode == furus_proto::BootloaderMode::Freedos)),
        "the FreeDOS bootloader mode is sealed: {:?}",
        plan.steps
    );
}

/// The production seam end to end, minus the picker and the dispatcher
/// thread: a selection takes its request id *before* the worker can see
/// it, the worker analyses off-thread and publishes the real
/// `AnalysisResult`, and a result for a superseded selection is discarded
/// by the same `apply` the event loop uses.
#[test]
fn selected_image_is_analysed_off_thread_and_a_superseded_result_is_discarded() {
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::time::Duration;

    use furus_core::image::{ImageInfo, ImageKind};
    use furus_core::report::ImageReport;
    use furus_gui::analyzer::{Analysis, AnalyzerWorker};

    let (publish_tx, publish_rx) = mpsc::channel();
    let worker = AnalyzerWorker::spawn(
        |path| {
            Ok(Analysis {
                info: ImageInfo {
                    path: path.display().to_string(),
                    size_bytes: 21,
                    sha256: "0".repeat(64),
                    kind: ImageKind::Raw,
                },
                report: ImageReport {
                    kind: "raw".to_string(),
                    ..ImageReport::default()
                },
            })
        },
        move |result| publish_tx.send(result).is_ok(),
    );
    let sender = worker.sender();
    let mut session = Session::new(Discovery {
        devices: Vec::new(),
        warning: None,
    });
    let image_a = PathBuf::from("/tmp/furus-gui-c4-analyzer-a.iso");
    let image_b = PathBuf::from("/tmp/furus-gui-c4-analyzer-b.iso");

    session.select_image(image_a, &sender);
    assert!(session.state.status_text().contains("Analyzing"));
    let first = publish_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker publishes first metadata");
    assert_eq!(
        session.analyzer.latest_pending_id(),
        Some(first.request_id),
        "the request id is assigned at selection, before the worker publishes"
    );
    let first_digest = publish_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker publishes first digest");

    session.select_image(image_b, &sender);
    assert!(
        !session.apply_analysis(first),
        "metadata for a superseded selection is discarded"
    );
    assert!(
        !session.apply_analysis(first_digest),
        "digest for a superseded selection is discarded"
    );
    assert!(session.state.image.is_none());
    assert!(session.state.status_text().contains("Analyzing"));

    let second = publish_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker publishes second metadata");
    assert!(session.apply_analysis(second));
    let second_digest = publish_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker publishes second digest");
    assert!(session.apply_analysis(second_digest));
    assert!(
        session
            .state
            .image
            .as_ref()
            .is_some_and(|image| { image.image.path.ends_with("-b.iso") })
    );
    worker.shutdown();
}

#[test]
fn show_all_warning_remains_in_rendered_status_without_a_transient_note() {
    let status = status_with_device_warning(
        "Select a device and boot image.",
        None,
        Some(furus_gui::devices::INTERNAL_DISK_WARNING),
    );
    assert!(status.contains("Select a device"));
    assert!(status.contains("WARNING: Show all exposes internal disks"));
    assert!(status.contains("destroy its data"));
}

/// Slice 7b: the "show all devices" toggle re-filters the last raw
/// snapshot through the same filter the CLI's `--show-all` uses. A
/// fixed disk appears only when it is on (carrying the destruction
/// warning), and toggling it off must never keep a now-hidden device
/// selected: the selection is cleared and the note explains the reset.
#[test]
fn show_all_toggle_reveals_and_hides_fixed_disks_and_never_keeps_a_hidden_selection() {
    let stick = fixture_device("sdb");
    let fixed = fixed_fixture_device("sda");
    let mut session = Session::new(Discovery {
        devices: vec![fixed.clone(), stick.clone()],
        warning: None,
    });
    // The raw snapshot is re-filtered with show-all off at startup: the
    // fixed disk is hidden even though the snapshot carries it.
    assert_eq!(
        session
            .device_list
            .devices()
            .iter()
            .map(|device| device.name.as_str())
            .collect::<Vec<_>>(),
        vec!["sdb"],
        "the fixed disk is hidden with show-all off"
    );
    assert_eq!(session.device_list.warning(), None);
    assert!(!session.state.show_all);

    session.set_show_all(true);
    assert_eq!(
        session
            .device_list
            .devices()
            .iter()
            .map(|device| device.name.as_str())
            .collect::<Vec<_>>(),
        vec!["sda", "sdb"],
        "the fixed disk is revealed in snapshot order"
    );
    assert_eq!(
        session.device_list.warning(),
        Some(furus_gui::devices::INTERNAL_DISK_WARNING),
        "the destruction warning rides the re-filter"
    );

    let label = device_label(&fixed);
    assert!(
        session.select_device(&label).is_some(),
        "the revealed fixed disk is selectable"
    );
    let selected = session.state.device.as_ref().expect("selected");
    assert_eq!(selected.path, "/dev/sda");
    assert!(!selected.removable, "the selection is a fixed disk");

    // Toggling off removes the selected fixed disk from the filtered
    // list; the selection must be cleared, not silently kept.
    session.set_show_all(false);
    assert_eq!(
        session
            .device_list
            .devices()
            .iter()
            .map(|device| device.name.as_str())
            .collect::<Vec<_>>(),
        vec!["sdb"],
    );
    assert_eq!(session.device_list.selected_identity(), None);
    assert!(session.state.device.is_none());
    assert!(matches!(
        session.state.build_plan(),
        Err(GuiError::NoDevice)
    ));
    let note = session.note.as_deref().expect("the reset is explained");
    assert!(note.contains("Show all devices"), "{note}");
    assert!(note.contains("deselected"), "{note}");
}

/// Slice 7b: a selection that survives the re-filter is untouched —
/// no deselect note, no clearing, and the typed serial (set here for a
/// removable device) is preserved across the toggle.
#[test]
fn show_all_toggle_off_keeps_a_surviving_removable_selection() {
    let stick = fixture_device("sdb");
    let mut session = Session::new(Discovery {
        devices: vec![stick],
        warning: None,
    });
    assert!(
        session.state.device.is_some(),
        "the first discovered device is auto-selected"
    );
    session.state.serial_confirmation = "serial-sdb".to_string();

    session.set_show_all(true);
    assert_eq!(
        session
            .state
            .device
            .as_ref()
            .map(|device| device.path.as_str()),
        Some("/dev/sdb"),
        "the removable device survives the wider filter"
    );
    session.set_show_all(false);
    assert_eq!(
        session
            .state
            .device
            .as_ref()
            .map(|device| device.path.as_str()),
        Some("/dev/sdb"),
        "the removable device survives the stricter filter"
    );
    assert_eq!(session.state.serial_confirmation, "serial-sdb");
    assert!(
        session.note.is_none(),
        "no deselect note when nothing was deselected"
    );
}

/// A stale watcher snapshot whose epoch was superseded by a user selection
/// must be rejected without overwriting `raw_devices`, so toggling
/// `show_all` afterwards never resurrects the stale snapshot.
#[test]
fn a_stale_rejected_epoch_does_not_overwrite_raw_devices_across_show_all_toggle() {
    let current = fixture_device("sdb");
    let stale_removed = fixture_device("sdc");
    let stale_fixed = fixed_fixture_device("sda");
    let mut session = Session::new(Discovery {
        devices: vec![current.clone()],
        warning: None,
    });
    let label = device_label(&current);
    let new_epoch = session
        .select_device(&label)
        .expect("selecting current device advances the epoch");
    assert!(new_epoch > 0);

    // An in-flight snapshot from the old epoch (0) arrives late and is rejected.
    let accepted = session.apply_devices(DeviceUpdate {
        epoch: 0,
        sequence: 1,
        devices: vec![stale_fixed, stale_removed],
        warning: None,
        error: None,
    });
    assert!(!accepted, "stale epoch snapshot must be rejected");

    // Toggling show_all re-filters `raw_devices`: the rejected snapshot must
    // never appear.
    session.set_show_all(true);
    let names_after_on: Vec<&str> = session
        .device_list
        .devices()
        .iter()
        .map(|d| d.name.as_str())
        .collect();
    assert_eq!(names_after_on, vec!["sdb"]);

    session.set_show_all(false);
    let names_after_off: Vec<&str> = session
        .device_list
        .devices()
        .iter()
        .map(|d| d.name.as_str())
        .collect();
    assert_eq!(names_after_off, vec!["sdb"]);
    assert_eq!(
        session
            .state
            .device
            .as_ref()
            .map(|device| device.path.as_str()),
        Some("/dev/sdb")
    );
}

/// Slice 7b end to end at session level: START refuses a fixed device
/// with a clear serial message and never opens the confirmation gate;
/// after the typed serial is accepted (the modal's OK equivalent),
/// START plans and the plan carries `show_all` plus the typed serial.
#[test]
fn start_refuses_a_fixed_device_until_the_serial_is_confirmed() {
    let fixed = fixed_fixture_device("sda");
    let mut session = Session::new(Discovery {
        devices: vec![fixed],
        warning: None,
    });
    session.set_show_all(true);
    let label = device_label(&fixed_fixture_device("sda"));
    session
        .select_device(&label)
        .expect("the fixed disk is selectable after the toggle");
    let image = ImageFile::raw();
    session
        .state
        .select_image(&image.0, false)
        .expect("inspect fixture");

    session.start();
    let note = session
        .note
        .as_deref()
        .expect("START leaves an inline note");
    assert!(note.contains("Planning refused"), "{note}");
    assert!(
        note.contains("serial"),
        "the refusal names the field: {note}"
    );
    assert!(
        matches!(session.run.state(), RunState::Idle),
        "an unconfirmed fixed device never opens the confirmation gate"
    );

    // The modal's OK equivalent: the accepted typed serial reaches the
    // state and the next START plans.
    session.state.serial_confirmation = "serial-sda".to_string();
    session.start();
    assert!(
        matches!(session.run.state(), RunState::Confirming),
        "the confirmed fixed device opens the destructive gate"
    );
    let plan = session.run.plan().expect("START prepared a plan");
    assert_eq!(plan.options.confirmed_serial.as_deref(), Some("serial-sda"));
    assert!(plan.options.show_all);
}

#[test]
fn translated_captions_use_ids_and_keep_english_when_untranslated() {
    let embedded = LocaleCatalog::embedded(Some("en-US"));
    assert_eq!(caption(&embedded, "en-US", "IDS_DEVICE_TXT"), "Device");
    assert_eq!(
        caption(&embedded, "en-US", "IDS_FORMAT_OPTIONS_TXT"),
        "Format Options"
    );

    // A catalog that carries no caption entry keeps the English literal
    // instead of leaking a raw msgid into the UI; unknown ids stay as-is.
    let partial = b"l \"en-US\" \"English\"\nt IDS_DEVICE_TXT \"Device\"\n";
    let partial = LocaleCatalog::from_bytes(partial, Some("en-US"));
    assert_eq!(
        caption(&partial, "en-US", "IDS_BOOT_SELECTION_TXT"),
        "Boot selection"
    );
    assert_eq!(caption(&partial, "en-US", "NO_SUCH_ID"), "NO_SUCH_ID");

    // A real translation is used verbatim when the block has one.
    let translated = "l \"en-US\" \"English\"\n\
t IDS_DEVICE_TXT \"Device\"\n\
l \"de-DE\" \"German\"\n\
t IDS_DEVICE_TXT \"Gerät\"\n";
    let de = LocaleCatalog::from_bytes(translated.as_bytes(), Some("de-DE"));
    assert_eq!(caption(&de, "de-DE", "IDS_DEVICE_TXT"), "Gerät");
}

#[test]
fn root_is_refused_with_the_unprivileged_gui_privileged_helper_split() {
    let message = startup_refusal(0).expect("euid 0 must be refused");
    assert!(
        message.contains("unprivileged"),
        "the refusal names the unprivileged GUI half: {message}"
    );
    assert!(
        message.contains("furus-helper") && message.contains("helper"),
        "the refusal names the privileged helper half: {message}"
    );
    assert!(
        message.contains("no override flag"),
        "the refusal must state there is no override: {message}"
    );
}

#[test]
fn unprivileged_euids_start_normally() {
    for euid in [1_u32, 60_000, 65_534] {
        assert!(
            startup_refusal(euid).is_none(),
            "euid {euid} must not be refused"
        );
    }
}

#[test]
fn start_requires_confirmation_before_a_transport_can_start() {
    let (mut gui, _image) = planned_gui();
    let mut run = Run::new();

    run.start(&mut gui).expect("START builds a plan");
    assert_eq!(run.state(), &RunState::Confirming);
    assert_eq!(run.plan().expect("provisional plan").confirm, "");
    assert_eq!(
        run.confirmed_plan().err(),
        Some(furus_gui::run::RunError::ConfirmationRequired),
        "no transport may start after START alone"
    );

    let token = run
        .confirm()
        .expect("confirm attaches the token")
        .confirm
        .clone();
    assert!(token.starts_with("sha256:"));
    assert_eq!(run.confirmed_plan().expect("gate open").confirm, token);
    assert!(matches!(run.state(), RunState::Running { .. }));
}

#[test]
fn run_state_drives_progress_and_locked_controls() {
    let (mut gui, _image) = planned_gui();
    let mut run = Run::new();
    assert!(run_view(&run).start_enabled);
    assert!(!run_view(&run).locked);
    assert!(run_view(&run).close_enabled, "Idle allows close");

    run.start(&mut gui).expect("START");
    let locked = run_view(&run);
    assert!(locked.locked, "Confirming locks the form");
    assert!(!locked.start_enabled);
    assert!(!locked.cancel_enabled);
    assert!(!locked.close_enabled, "Confirming blocks close");

    run.confirm().expect("confirm");
    // Two samples give a rate and an ETA for the same write step.
    run.apply(
        &progress_event(4, "write", 3 * 1024 * 1024, Some(6 * 1024 * 1024)),
        Duration::from_secs(1),
    );
    run.apply(
        &progress_event(4, "write", 3 * 1024 * 1024, Some(6 * 1024 * 1024)),
        Duration::from_secs(3),
    );
    let running = run_view(&run);
    assert!(running.locked, "Running locks the form");
    assert!(running.cancel_enabled);
    assert!(!running.start_enabled);
    assert!(!running.close_enabled, "Running blocks close");
    assert!((running.progress - 0.5).abs() < f32::EPSILON);
    assert!(running.detail.contains("write"), "{}", running.detail);
    assert!(running.detail.contains("50%"), "{}", running.detail);
    assert!(running.detail.contains("1.50 MiB/s"), "{}", running.detail);
    assert!(running.detail.contains("ETA 0:02"), "{}", running.detail);

    run.apply(&done_event(Outcome::Ok), Duration::from_secs(4));
    let finished = run_view(&run);
    assert!(!finished.locked, "Finished unlocks the form");
    assert!(finished.start_enabled);
    assert!(!finished.cancel_enabled);
    assert!(finished.close_enabled, "Finished allows close");
    assert_eq!(
        finished.terminal.as_deref(),
        Some("Completed successfully.")
    );
}

#[test]
fn close_enabled_is_true_for_every_finished_outcome() {
    let outcomes = [
        Outcome::Ok,
        Outcome::Cancelled,
        Outcome::Failed {
            code: "io".to_string(),
            message: "disk error".to_string(),
        },
        Outcome::Refused {
            code: "mounted".to_string(),
            message: "device is mounted".to_string(),
        },
    ];
    for outcome in outcomes {
        let (mut gui, _image) = planned_gui();
        let mut run = Run::new();
        run.start(&mut gui).expect("START");
        assert!(!run_view(&run).close_enabled, "Confirming blocks close");
        run.confirm().expect("confirm");
        assert!(!run_view(&run).close_enabled, "Running blocks close");

        run.apply(&done_event(outcome), Duration::from_secs(1));
        assert!(
            matches!(run.state(), RunState::Finished(_)),
            "the done event must be terminal"
        );
        assert!(
            run_view(&run).close_enabled,
            "every Finished outcome allows close"
        );
    }
}

#[test]
fn cancel_bridge_is_one_shot_and_survives_early_cancel() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    let bridge = CancelBridge::default();

    bridge.request();
    assert_eq!(calls.load(Ordering::Relaxed), 0, "no handle installed yet");

    bridge.install(move || {
        counter.fetch_add(1, Ordering::Relaxed);
    });
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "early cancel is delivered"
    );

    bridge.request();
    bridge.request();
    assert_eq!(calls.load(Ordering::Relaxed), 1, "still exactly once");
}

#[test]
fn cancel_bridge_latches_early_cancel_before_a_handle_exists() {
    let bridge = CancelBridge::default();
    let flag = bridge.early_cancel();
    assert!(!flag.load(Ordering::Relaxed), "no request yet");
    bridge.request();
    assert!(
        flag.load(Ordering::Relaxed),
        "a Cancel during authorization reaches the transport flag"
    );
    // Each run gets a fresh bridge, so a new run never inherits a stale flag.
    assert!(
        !CancelBridge::default()
            .early_cancel()
            .load(Ordering::Relaxed)
    );
}

#[test]
fn mount_source_matches_every_partition_naming_scheme() {
    for (source, dev_path, expected) in [
        ("/dev/sdb", "/dev/sdb", true),           // whole disk
        ("/dev/sdb1", "/dev/sdb", true),          // classic plain-digit suffix
        ("/dev/nvme0n1p1", "/dev/nvme0n1", true), // p-separated NVMe namespace
        ("/dev/mmcblk0p2", "/dev/mmcblk0", true), // SD/mmc
        ("/dev/loop0p1", "/dev/loop0", true),     // loop device partition
        ("/dev/nvme0n2", "/dev/nvme0n1", false),  // a different namespace
        ("/dev/nvme0n12", "/dev/nvme0n1", false), // not a partition either
        ("/dev/sdc1", "/dev/sdb", false),         // a different disk
        ("tmpfs", "/dev/sdb", false),             // virtual source
    ] {
        assert_eq!(
            mount_source_matches(source, dev_path),
            expected,
            "source {source} vs disk {dev_path}"
        );
    }
}

#[test]
fn mount_summary_from_table_decodes_octal_and_matches_partitions() {
    let table = "tmpfs /run tmpfs rw 0 0\n\
                 /dev/nvme0n1p1 /media/My\\040Boot\\040Stick vfat rw 0 0\n";
    assert_eq!(
        mount_summary_from_table(table, "/dev/nvme0n1"),
        "mounted at /media/My Boot Stick"
    );
    // Plain-digit disks and an unescaped target keep working.
    let plain = "/dev/sdb1 /media/usb vfat rw 0 0\n";
    assert_eq!(
        mount_summary_from_table(plain, "/dev/sdb"),
        "mounted at /media/usb"
    );
    assert_eq!(mount_summary_from_table(plain, "/dev/sdc"), "not mounted");
}

#[test]
fn unescape_mount_field_keeps_unknown_escapes_and_control_bytes_safe() {
    assert_eq!(unescape_mount_field("/a\\040b"), "/a b");
    assert_eq!(unescape_mount_field("/a\\134b"), "/a\\b");
    // Tabs/newlines stay escaped so no control byte reaches the status line.
    assert_eq!(unescape_mount_field("/a\\011b"), "/a\\011b");
    assert_eq!(unescape_mount_field("/a\\012b"), "/a\\012b");
    // A truncated or unknown escape is left verbatim, never guessed.
    assert_eq!(unescape_mount_field("/a\\04"), "/a\\04");
    assert_eq!(unescape_mount_field("/a\\999b"), "/a\\999b");
    assert_eq!(unescape_mount_field("plain"), "plain");
}

#[test]
fn confirmation_facts_include_every_destructive_warning() {
    let facts = DeviceFacts {
        model: Some("Test Stick".to_string()),
        path: "/dev/sdz".to_string(),
        serial: Some("ABC123".to_string()),
        size_bytes: 32_010_928_128,
        mount_summary: "mounted at /media/usb".to_string(),
    };
    let text = confirmation_facts(&facts, None, None);
    for needle in [
        "Test Stick",
        "/dev/sdz",
        "ABC123",
        "32.0 GB",
        "32010928128",
        "mounted at /media/usb (will be unmounted automatically)",
        "DESTROY",
    ] {
        assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
    }
}

#[test]
fn confirmation_facts_show_windows_options_only_when_present() {
    let facts = DeviceFacts {
        model: None,
        path: "/dev/sdz".to_string(),
        serial: None,
        size_bytes: 32_010_928_128,
        mount_summary: "not mounted".to_string(),
    };

    assert!(
        !confirmation_facts(&facts, None, None).contains("Windows options:"),
        "a non-Windows plan keeps the original confirmation text"
    );
    let text = confirmation_facts(&facts, Some("bypass-tpm, disable-bitlocker"), None);
    assert!(
        text.contains("Windows options: bypass-tpm, disable-bitlocker\n"),
        "the chosen tweaks must be visible before the destructive write: {text}"
    );
    assert!(
        text.contains("DESTROY"),
        "the original warning stays present"
    );
}

/// Slice 7a: the format toggles ride into the confirmation as one extra
/// line, only when at least one is enabled.
#[test]
fn confirmation_facts_show_format_options_only_when_present() {
    let facts = DeviceFacts {
        model: None,
        path: "/dev/sdz".to_string(),
        serial: None,
        size_bytes: 32_010_928_128,
        mount_summary: "not mounted".to_string(),
    };

    assert!(
        !confirmation_facts(&facts, None, None).contains("Format options:"),
        "a stock plan keeps the original confirmation text"
    );
    let text = confirmation_facts(&facts, None, Some("verify, persistence"));
    assert!(
        text.contains("Format options: verify, persistence\n"),
        "the enabled toggles must be visible before the destructive write: {text}"
    );
    assert!(
        text.contains("DESTROY"),
        "the original warning stays present"
    );
}

#[test]
fn confirmation_facts_note_only_actual_mounts() {
    for mount_summary in ["not mounted", "mount state unknown"] {
        let facts = DeviceFacts {
            model: None,
            path: "/dev/sdz".to_string(),
            serial: None,
            size_bytes: 32_010_928_128,
            mount_summary: mount_summary.to_string(),
        };
        let text = confirmation_facts(&facts, None, None);
        assert!(
            text.contains(&format!("Existing mounts: {mount_summary}\n")),
            "the state is printed unchanged: {text}"
        );
        assert!(
            !text.contains("will be unmounted automatically"),
            "no unmount promise for {mount_summary}: {text}"
        );
    }
}

/// The S37 "match locale" checkbox is only a view of the stored tag. An OK
/// with it unchecked must clear the plan value but not the host tag in
/// `GuiState`, so a later OK with it checked restores the same tag instead
/// of inventing one from the checkbox alone.
#[test]
fn wue_locale_toggle_off_then_on_restores_the_captured_host_tag() {
    let mut state = GuiState::default();
    state.host_locale_tag = Some("fa-IR".to_string());
    state.windows_customization.regional_locale = Some("fa-IR".to_string());

    // OK with the checkbox off: the plan value is cleared.
    let off = WueForm::default()
        .into_customization(state.host_locale_tag.as_deref(), None)
        .expect("unchecked locale needs no tag");
    assert_eq!(off.regional_locale, None);
    assert_eq!(
        state.host_locale_tag.as_deref(),
        Some("fa-IR"),
        "the captured host tag is independent of the plan value"
    );
    state.windows_customization = off;
    // Re-opening the form reads the checkbox from the plan value.
    assert!(state.windows_customization.regional_locale.is_none());

    // OK with the checkbox back on: the captured tag returns verbatim.
    let on = WueForm {
        match_locale: true,
        ..WueForm::default()
    }
    .into_customization(state.host_locale_tag.as_deref(), None)
    .expect("re-checked locale uses the captured tag");
    assert_eq!(on.regional_locale.as_deref(), Some("fa-IR"));
    assert_eq!(state.host_locale_tag.as_deref(), Some("fa-IR"));
}

#[test]
fn wue_form_validates_username_and_locale_before_any_plan_value_is_built() {
    let invalid_user = WueForm {
        create_local: true,
        username: "Administrator".to_string(),
        ..WueForm::default()
    };
    let error = invalid_user
        .into_customization(Some("en-US"), None)
        .expect_err("reserved names are refused by the shared validator");
    assert!(
        error.contains("local account username"),
        "got the wrong inline error: {error}"
    );

    let valid_user = WueForm {
        create_local: true,
        username: "  alice  ".to_string(),
        match_locale: true,
        ..WueForm::default()
    };
    let built = valid_user
        .into_customization(Some("en-US"), None)
        .expect("trimmed username and host tag are accepted");
    assert_eq!(built.local_account_username.as_deref(), Some("alice"));
    assert_eq!(built.regional_locale.as_deref(), Some("en-US"));

    // A checked box with no captured tag is an inline error, not a guess.
    let no_tag = WueForm {
        match_locale: true,
        ..WueForm::default()
    };
    assert!(
        no_tag
            .into_customization(None, None)
            .expect_err("no host locale available")
            .contains("No regional locale")
    );
}

/// The S40 "match timezone" checkbox follows the locale precedent exactly:
/// matching fills the plan value from the name captured at image-analysis
/// time (never from what the field contains), and an unavailable host zone
/// is an inline error, not a guess. With the checkbox off, whatever the
/// user typed is validated and used — unchecking never erases it.
#[test]
fn wue_timezone_match_uses_the_captured_zone_and_typing_reaches_the_plan() {
    // Matching on with a captured host zone fills it verbatim.
    let on = WueForm {
        match_time_zone: true,
        time_zone: "typed-but-ignored".to_string(),
        ..WueForm::default()
    }
    .into_customization(None, Some("Iran Standard Time"))
    .expect("a captured host zone satisfies match timezone");
    assert_eq!(on.time_zone.as_deref(), Some("Iran Standard Time"));

    // Matching on without a captured zone is an inline error.
    let no_zone = WueForm {
        match_time_zone: true,
        ..WueForm::default()
    };
    assert!(
        no_zone
            .into_customization(None, None)
            .expect_err("no host time zone available")
            .contains("No Windows time zone"),
        "the inline error names the missing zone"
    );

    // Matching off: the typed value wins (trimmed), even when a host
    // zone was captured — the checkbox is not consulted.
    let typed = WueForm {
        time_zone: "  Pacific Standard Time  ".to_string(),
        ..WueForm::default()
    }
    .into_customization(Some("fa-IR"), Some("Iran Standard Time"))
    .expect("a valid typed zone is accepted");
    assert_eq!(typed.time_zone.as_deref(), Some("Pacific Standard Time"));
    assert_eq!(
        typed.regional_locale.as_deref(),
        None,
        "matching off leaves the locale unset even when a host tag is supplied"
    );

    // An empty typed field with matching off plans no <TimeZone> at all.
    let empty = WueForm::default()
        .into_customization(None, Some("Iran Standard Time"))
        .expect("an empty typed field is no zone");
    assert_eq!(empty.time_zone, None);

    // An invalid typed value surfaces the validator's message in the
    // modal's inline error field and blocks START; nothing panics.
    let overlong = "x".repeat(129);
    for bad in ["a\nb", "Iran < Standard Time", overlong.as_str()] {
        let invalid = WueForm {
            time_zone: bad.to_string(),
            ..WueForm::default()
        };
        let error = invalid
            .into_customization(None, None)
            .expect_err("invalid typed time zones are refused");
        assert!(
            error.contains("Invalid Windows time zone"),
            "unexpected inline error for {bad:?}: {error}"
        );
    }
}

/// The "match timezone" checkbox re-opens checked only when the stored
/// zone is exactly the captured host zone. A user-typed zone must come
/// back unchecked (field enabled) so OK preserves it instead of
/// silently replacing it with the host zone — or erroring when no
/// host zone was ever captured.
#[test]
fn wue_match_time_zone_checkbox_reopens_checked_only_for_the_host_zone() {
    let host = Some("Iran Standard Time".to_string());

    // A stored zone equal to the host zone re-opens checked: matching
    // was on when the plan value was stored.
    assert!(wue_match_time_zone_checked(
        &Some("Iran Standard Time".to_string()),
        &host
    ));

    // A user-typed zone differs from the host zone: the checkbox
    // re-opens off, and OK keeps the typed value verbatim.
    let typed = Some("Pacific Standard Time".to_string());
    assert!(
        !wue_match_time_zone_checked(&typed, &host),
        "a typed zone must re-open the form unchecked"
    );
    let kept = WueForm {
        time_zone: typed.clone().unwrap_or_default(),
        ..WueForm::default()
    }
    .into_customization(None, host.as_deref())
    .expect("the typed zone survives re-opening and OK");
    assert_eq!(kept.time_zone.as_deref(), Some("Pacific Standard Time"));

    // No stored zone at all: unchecked.
    assert!(!wue_match_time_zone_checked(&None, &host));

    // A stored zone with nothing captured from the host can only be a
    // typed value (the two are never equal), so it stays unchecked and
    // OK can never error on a host zone that does not exist.
    assert!(!wue_match_time_zone_checked(
        &Some("Iran Standard Time".to_string()),
        &None
    ));
}

/// The S40 checkboxes reach the plan value untouched; the Rufus 4.16
/// fresh-install defaults keep them off, so a stock Windows plan serialises
/// neither tweak.
#[test]
fn wue_qol_and_sku_si_policy_flags_reach_the_plan_value() {
    let built = WueForm {
        qol_tweaks: true,
        sku_si_policy: true,
        ..WueForm::default()
    }
    .into_customization(None, None)
    .expect("checkbox-only forms need no host facts");
    assert!(built.qol_tweaks);
    assert!(built.apply_sku_si_policy);
    assert_eq!(built.time_zone, None);

    let defaults = WueForm::default()
        .into_customization(None, None)
        .expect("defaults need no host facts");
    assert!(!defaults.qol_tweaks);
    assert!(!defaults.apply_sku_si_policy);
}

/// S40 part b: the `[advanced] enable_runtime_validation = true` config
/// seed reaches the GUI's headless state through the normal startup
/// constructor, so the checkbox opens checked without any GUI-only
/// persistence.
#[test]
fn config_seeds_runtime_validation_into_the_session_state() {
    let config = RuntimeValidationPrefs::enabled();
    let session = Session::with_prefs(
        Discovery {
            devices: Vec::new(),
            warning: None,
        },
        Arc::new(LocaleCatalog::embedded(None)),
        config.load(),
    );
    assert!(
        session.state.runtime_validation,
        "the config seed reaches the state"
    );

    // The default config leaves the toggle off.
    let session = Session::with_prefs(
        Discovery {
            devices: Vec::new(),
            warning: None,
        },
        Arc::new(LocaleCatalog::embedded(None)),
        GuiPrefs::defaults(furus_core::paths::default_config_path()),
    );
    assert!(!session.state.runtime_validation);
}

/// S40 part b: toggling the checkbox on reaches the sealed plan
/// (`options.runtime_validation`, serialized in the JSON), off keeps the
/// pre-S40 bytes (the key absent entirely).
#[test]
fn runtime_validation_toggle_reaches_the_plan_and_off_keeps_the_key_absent() {
    let (mut gui, _image) = planned_gui();

    // Toggled on: the choice rides into the sealed plan.
    gui.runtime_validation = true;
    let plan = gui.build_plan().expect("plan builds");
    assert!(plan.options.runtime_validation);
    let text = serde_json::to_string(&plan).expect("plan serialises");
    assert!(
        text.contains(r#""runtime_validation":true"#),
        "the toggled-on plan serialises the flag: {text}"
    );

    // Off (the default): the key is absent entirely.
    let (mut gui, _image) = planned_gui();
    assert!(!gui.runtime_validation);
    let plan = gui.build_plan().expect("plan builds");
    assert!(!plan.options.runtime_validation);
    let text = serde_json::to_string(&plan).expect("plan serialises");
    assert!(
        !text.contains("runtime_validation"),
        "the off plan keeps the pre-S40 bytes: {text}"
    );
}

/// Slice 7a: the `[advanced] verify = true` config seed reaches the GUI's
/// headless state through the normal startup constructor, like the
/// runtime-validation seed; no persistence key exists in the config, so
/// that checkbox always starts off.
#[test]
fn config_seeds_verify_into_the_session_state_and_persistence_starts_off() {
    let config = VerifyPrefs::enabled();
    let session = Session::with_prefs(
        Discovery {
            devices: Vec::new(),
            warning: None,
        },
        Arc::new(LocaleCatalog::embedded(None)),
        config.load(),
    );
    assert!(session.state.verify, "the config seed reaches the state");
    assert!(
        !session.state.persistence,
        "no config key backs persistence: it always starts off"
    );

    // The default config leaves verify off as well.
    let session = Session::with_prefs(
        Discovery {
            devices: Vec::new(),
            warning: None,
        },
        Arc::new(LocaleCatalog::embedded(None)),
        GuiPrefs::defaults(furus_core::paths::default_config_path()),
    );
    assert!(!session.state.verify);
    assert!(!session.state.persistence);
}

/// Slice 7a: toggling read-back verification reaches the sealed plan
/// (`options.verify` is a required proto field, so the key serialises in
/// both states); persistence reaches the plan only when the analysed
/// report declares a persistence mode — a raw image's report does not,
/// so the plan value stays `false` whatever the state field said.
#[test]
fn verify_reaches_the_plan_and_persistence_is_gated_by_the_report() {
    let (mut gui, _image) = planned_gui();
    assert!(!gui.verify);
    assert!(!gui.persistence);
    let plan = gui.build_plan().expect("the default plan");
    assert!(!plan.options.verify);
    assert!(!plan.options.persistence);
    let text = serde_json::to_string(&plan).expect("the plan serialises");
    assert!(
        text.contains(r#""verify":false"#) && text.contains(r#""persistence":false"#),
        "both keys are required fields and serialise their defaults: {text}"
    );

    gui.verify = true;
    gui.persistence = true;
    let plan = gui.build_plan().expect("the toggled plan");
    assert!(plan.options.verify);
    assert!(
        !plan.options.persistence,
        "the raw image's report fills no persistence mode: the plan value is forced false"
    );
}

#[test]
fn log_lines_keep_level_and_order() {
    let entries = vec![
        LogEntry {
            level: LogLevel::Error,
            message: "write failed".to_string(),
        },
        LogEntry {
            level: LogLevel::Info,
            message: "started".to_string(),
        },
        LogEntry {
            level: LogLevel::Warn,
            message: "retrying".to_string(),
        },
    ];
    assert_eq!(
        log_lines(&entries),
        vec!["[error] write failed", "[info] started", "[warn] retrying"]
    );
}

/// The formatter shows digests only for a finished result, in algorithm
/// order, and names the outcome for cancelled/failed runs instead.
#[test]
fn checksum_formatters_present_only_finished_digests_and_name_the_outcome() {
    let path = PathBuf::from("/tmp/image.iso");
    let finished = ChecksumResult {
        request_id: 1,
        path: path.clone(),
        progress: 100,
        digests: Digests {
            md5: Some("d".repeat(32)),
            sha1: Some("1".repeat(40)),
            sha256: Some("2".repeat(64)),
            sha512: Some("5".repeat(128)),
        },
        outcome: Some(ChecksumOutcome::Finished),
    };
    assert_eq!(checksum_digests(Some(&finished))[0], "d".repeat(32));
    assert_eq!(checksum_digests(Some(&finished))[3], "5".repeat(128));
    assert!((checksum_progress(Some(&finished)) - 1.0).abs() < f32::EPSILON);
    assert!(checksum_status(Some(&finished)).contains("image.iso"));

    let cancelled = ChecksumResult::failed(1, path.clone(), "stopped".to_string());
    assert_eq!(
        checksum_digests(Some(&cancelled)),
        [String::new(), String::new(), String::new(), String::new()]
    );
    assert!(checksum_status(Some(&cancelled)).contains("stopped"));

    let running = ChecksumResult {
        request_id: 1,
        path: path.clone(),
        progress: 25,
        digests: Digests::default(),
        outcome: None,
    };
    assert_eq!(checksum_digests(Some(&running))[0], String::new());
    assert!((checksum_progress(Some(&running)) - 0.25).abs() < f32::EPSILON);
    assert!(checksum_status(Some(&running)).contains("25%"));
    assert!(checksum_status(None).contains("Computing"));
}

// ---------------------------------------------------------------------------
// USB link diagnostics (S40.8 part b): row label, info text and the
// downgrade note through the existing status-line mechanism.
// ---------------------------------------------------------------------------

/// The device row label carries the link info in Rufus 4.16 wording
/// exactly when discovery read the facts — otherwise unchanged.
#[test]
fn device_label_appends_the_usb_link_only_when_present() {
    let plain = fixture_device("sdb");
    let label = device_label(&plain);
    assert!(
        label.starts_with("/dev/sdb ("),
        "the established label shape is untouched: {label}"
    );
    assert!(
        !label.contains("USB"),
        "no link info without facts: {label}"
    );

    let mut linked = fixture_device("sdb");
    linked.usb_version = Some("3.20".to_string());
    linked.usb_speed_mbps = Some(10000);
    let label = device_label(&linked);
    assert!(
        label.ends_with(" USB 3.2 (10 Gbps)"),
        "the link info rides the row label: {label}"
    );
    // A hostile version must never surface its bytes: the sanitiser in
    // the shared helper drops the generation instead.
    let mut hostile = fixture_device("sdb");
    hostile.usb_version = Some("3.\u{1b}20".to_string());
    hostile.usb_speed_mbps = Some(480);
    let label = device_label(&hostile);
    assert!(
        !label.contains('\u{1b}'),
        "device-derived bytes are neutralised: {label:?}"
    );
    assert!(
        label.ends_with(" 480 Mbps"),
        "the speed part still renders: {label}"
    );
}

/// Selecting a device whose USB link is downgraded surfaces the
/// non-fatal warning in the existing note/status line; a healthy link
/// leaves the note cleared, as before.
#[test]
fn selecting_a_downgraded_usb_device_surfaces_the_link_warning() {
    let mut downgraded = fixture_device("sdb");
    downgraded.usb_version = Some("3.20".to_string());
    downgraded.usb_speed_mbps = Some(480);
    let mut session = Session::new(Discovery {
        devices: vec![downgraded],
        warning: None,
    });
    let label = device_label(&session.device_list.devices()[0]);
    assert!(session.select_device(&label).is_some(), "selected");
    let note = session
        .note
        .as_deref()
        .expect("the note carries the warning");
    assert_eq!(
        note,
        "USB 3.2 device running at USB 2.0 speed (480 Mbps); check the cable/port"
    );

    // The same generation on a full-speed link stays silent.
    let mut healthy = fixture_device("sdb");
    healthy.usb_version = Some("3.20".to_string());
    healthy.usb_speed_mbps = Some(5000);
    let mut session = Session::new(Discovery {
        devices: vec![healthy],
        warning: None,
    });
    let label = device_label(&session.device_list.devices()[0]);
    assert!(session.select_device(&label).is_some(), "selected");
    assert_eq!(session.note, None, "a healthy link prints no note");
}

// ---------------------------------------------------------------------------
// S40 4.16 slice 9/9 part c: the GUI drive-save action. No dialog and no
// real bus runs here: the session tests below feed the run channel's
// messages directly, exactly as the `furus-save` worker would publish
// them, and the transport/dialog machinery is pinned by the
// `save.rs`/`picker.rs`/`ipc` unit tests instead.
// ---------------------------------------------------------------------------

fn save_session() -> Session {
    let stick = fixture_device("sdz");
    Session::new(Discovery {
        devices: vec![stick],
        warning: None,
    })
}

/// The facts the SAVE click hands to the worker: the selected device's
/// path, its inspected capacity and the suggested `.vhd` name.
#[test]
fn the_save_request_carries_the_selected_devices_facts() {
    let session = save_session();
    let (device, length, default_name) = session
        .save_request()
        .expect("a selected device makes a save request");
    assert_eq!(device, "/dev/sdz");
    assert_eq!(length, 8 * 1024 * 1024);
    assert!(default_name.starts_with("sdz-"), "{default_name}");
    assert!(default_name.ends_with(".vhd"), "{default_name}");
}

/// No selection, no save: the request refuses with a sentence the
/// status line can show.
#[test]
fn a_session_without_a_device_refuses_the_save_request() {
    let session = Session::new(Discovery {
        devices: Vec::new(),
        warning: None,
    });
    let error = session.save_request().expect_err("refuses");
    assert!(error.contains("device"), "{error}");
}

/// The accepted-save path end to end through the run channel:
/// `SaveStarted` switches the run into its save shape, the helper's
/// `save`-tagged progress maps onto the Save step, and the `Done`
/// finishes the run with the helper's outcome.
#[test]
fn an_accepted_save_runs_like_a_write_with_the_save_step() {
    let mut session = save_session();
    session.apply_run_message(RunMessage::SaveStarted {
        output: "/home/user/sdz-20261201.vhd".to_string(),
    });
    assert!(matches!(session.run.state(), RunState::Running { .. }));
    assert!(
        session.run.configuration_locked(),
        "a save in flight locks the form"
    );
    assert!(
        session
            .note
            .as_deref()
            .is_some_and(|note| note.contains("sdz-20261201.vhd")),
        "the status names the destination: {:?}",
        session.note
    );

    // The helper's save progress: step 0, op "save", 50 of 100 bytes.
    session.apply_run_message(RunMessage::Event(Ok(Event::Progress(Progress::new(
        "s-1",
        0,
        "save",
        50,
        Some(100),
    )))));
    match session.run.state() {
        RunState::Running {
            step,
            percent,
            rate: _,
            eta: _,
        } => {
            assert_eq!(*step, Some(StepLabel::Save), "the save op maps to Save");
            assert_eq!(*percent, Some(50));
        }
        other => panic!("expected Running, got {other:?}"),
    }

    session.apply_run_message(RunMessage::Event(Ok(Event::Done(Completion {
        session: "s-1".to_string(),
        version: EVENT_STREAM_VERSION,
        outcome: Outcome::Ok,
    }))));
    assert_eq!(session.run.state(), &RunState::Finished(Outcome::Ok));
    assert!(
        !session.run.configuration_locked(),
        "a finished save unlocks the form"
    );
}

/// Cancel mid-save through the footer button's exact path
/// (`run.cancel()` + `bridge.request()`): the bridge action runs once,
/// the machine finishes `Cancelled` and no later event moves it.
#[test]
fn cancelling_a_save_asks_the_bridge_once_and_finishes_cancelled() {
    let mut session = save_session();
    session.apply_run_message(RunMessage::SaveStarted {
        output: "/home/user/sdz-20261201.vhd".to_string(),
    });

    let asks = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asks);
    session.cancel_bridge.install(move || {
        counter.fetch_add(1, Ordering::Relaxed);
    });

    session.apply_run_message(RunMessage::Event(Ok(Event::Progress(Progress::new(
        "s-1",
        0,
        "save",
        1,
        Some(100),
    )))));
    assert!(matches!(session.run.state(), RunState::Running { .. }));

    // The footer Cancel handler's two steps, verbatim.
    let _ = session.run.cancel();
    session.cancel_bridge.request();

    assert_eq!(asks.load(Ordering::Relaxed), 1, "the bridge was asked once");
    assert_eq!(session.run.state(), &RunState::Finished(Outcome::Cancelled));

    // Nothing after the terminal state moves it.
    session.apply_run_message(RunMessage::Event(Ok(Event::Progress(Progress::new(
        "s-1",
        0,
        "save",
        2,
        Some(100),
    )))));
    assert_eq!(session.run.state(), &RunState::Finished(Outcome::Cancelled));
}

/// A save that never started (dialog cancelled or the helper
/// refused): the run stays `Idle`, the form stays unlocked, and the
/// busy flag is cleared so SAVE can be used again.
#[test]
fn an_abandoned_save_leaves_the_run_idle_and_releases_the_busy_flag() {
    let mut session = save_session();
    session.save_busy.store(true, Ordering::Release);
    session.apply_run_message(RunMessage::SaveAbandoned {
        note: Some("the save dialog was closed".to_string()),
    });
    assert_eq!(session.run.state(), &RunState::Idle);
    assert!(!session.run.configuration_locked());
    assert!(
        !session.save_busy.load(Ordering::Acquire),
        "the dialog-phase flag is released"
    );
    assert_eq!(session.note.as_deref(), Some("the save dialog was closed"));

    // A silent abandonment (the user cancelled) changes no note.
    let mut session = save_session();
    session.note = Some("kept".to_string());
    session.save_busy.store(true, Ordering::Release);
    session.apply_run_message(RunMessage::SaveAbandoned { note: None });
    assert_eq!(session.note.as_deref(), Some("kept"));
    assert!(!session.save_busy.load(Ordering::Acquire));
}

/// The enablement facts `render` feeds the pure matrix: a selected
/// device and an idle run enable SAVE; a run in flight or an open
/// dialog disable it; no device disables it outright.
#[test]
fn the_save_button_facts_follow_the_session_state() {
    let mut session = save_session();
    let has_device = session.state.device.is_some();
    let run_active = session.run.configuration_locked();
    let busy = session.save_busy.load(Ordering::Acquire);
    assert!(
        furus_gui::save::save_button_enabled(has_device, run_active, busy),
        "a fresh session with a selected device enables SAVE"
    );

    // A save being prepared disables the button through the busy flag.
    session.save_busy.store(true, Ordering::Release);
    assert_eq!(
        furus_gui::save::save_disabled_reason(true, run_active, true),
        Some("a save dialog is already open")
    );
    session.save_busy.store(false, Ordering::Release);

    // A run in flight (here: a save; a write locks the same flag)
    // disables it with the run reason.
    session.apply_run_message(RunMessage::SaveStarted {
        output: "/home/user/sdz-20261201.vhd".to_string(),
    });
    assert!(session.run.configuration_locked());
    assert_eq!(
        furus_gui::save::save_disabled_reason(true, true, false),
        Some("a run is in flight; wait for it to finish or cancel it")
    );
}
