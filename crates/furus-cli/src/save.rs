//! `furus save`: the read-only device export through the root helper
//! (S40 4.16 slice 9b, Rufus 4.16's "Save drive to image").
//!
//! This unprivileged command is the caller half of the helper's
//! `StartSave`: it opens the **destination** itself with
//! [`furus_core::export::open_output`] (symlink refusal, create-new at
//! mode 0600, dev/ino-validated overwrite — never a silent replace
//! without `--overwrite`), resolves the source's advisory length from
//! the same discovery facts `plan` uses, and passes the destination as
//! an already-open file descriptor over D-Bus. The helper opens the
//! source read-only and streams; this side never reads the device
//! itself (it usually cannot: a `/dev` node needs root).
//!
//! # The bus client (the GUI transport's shape, kept)
//!
//! The event loop mirrors `furus-gui/src/ipc/dbus.rs` rather than
//! inventing a new one: both signal streams (the helper's and the bus
//! driver's `NameOwnerChanged`) are subscribed **before** the
//! `StartSave` call, so a fast helper cannot emit its first event into
//! the gap; the reply's sender is recorded as the session's owner, and
//! a release/replacement of exactly that owner fails the run closed
//! instead of waiting forever for a `Done` that can never come. Ctrl-C
//! installs the same SIGINT flag the write path uses and issues exactly
//! one `Cancel(session_id)`; a cancel of an already-finished session is
//! success, like the GUI's.
//!
//! # What is testable here, honestly
//!
//! This environment has **no system bus and no polkit**, so a real
//! helper round trip cannot be exercised by these tests; the in-repo
//! proof of the fd plumbing is the helper side's direct-call harness
//! (`furus-helper/src/save.rs` and its `Registry::start_save` tests,
//! which pass a real opened fd). What *is* pinned here, without a bus:
//! the format defaulting, the source-length rules, the exit mapping,
//! and the pure D-Bus signal decoding (`zbus::Message` builders, like
//! the GUI tests use).

use std::io::Write as _;
use std::os::unix::fs::FileTypeExt as _;
use std::path::Path;
use std::task::Poll;
use std::time::Instant;

use furus_core::export::open_output;
use furus_linux::Cancel;
use furus_linux::SysfsRoot;
use furus_proto::BUS_NAME;
use furus_proto::Completion;
use furus_proto::EVENT_STREAM_VERSION;
use furus_proto::Event;
use furus_proto::INTERFACE_NAME;
use furus_proto::LogLevel;
use furus_proto::LogLine;
use furus_proto::OBJECT_PATH;
use furus_proto::Outcome;
use furus_proto::POLKIT_SAVE_ACTION;
use furus_proto::Progress;
use furus_proto::SaveFormat;
use zbus::export::futures_core::Stream;
use zbus::fdo::DBusProxy;
use zbus::fdo::NameOwnerChanged;

use crate::Exit;
use crate::Fail;
use crate::HostPaths;

/// The `total` argument's "no known size" sentinel on the wire (the
/// helper's `UNKNOWN_TOTAL`, restated locally like the GUI does).
const UNKNOWN_TOTAL: i64 = -1;

/// The two signal sources polled by an active save (the GUI's
/// `SessionSignal`, kept).
enum SessionSignal {
    Helper(Option<zbus::Message>),
    Owner(NameOwnerChanged),
}

/// `furus save` entry point: the CLI-side half of the save.
///
/// Refusals run bus-free and in this order, so every failure a test or
/// a script can hit without a helper is a clear, early exit:
/// 1. the source length (device class, exit 2 — the helper re-checks
///    the actual size, but the request needs the planned length);
/// 2. the destination open (the `open_output` rules; an existing file
///    without `--overwrite` is exit 1 with the "pass overwrite"
///    sentence, a symlink is refused outright);
///
/// then — and only then — the bus.
pub(crate) fn cmd_save(
    json: bool,
    device: &Path,
    output: &Path,
    format: Option<SaveFormat>,
    overwrite: bool,
    paths: &HostPaths,
) -> Result<Exit, Fail> {
    let format = format.unwrap_or_else(|| format_from_output(output));
    let length = source_length(device, &paths.sysfs())?;

    // The unprivileged caller owns the destination: open it here and
    // hand the fd over. The file descriptor is consumed by the call.
    let file = open_output(output, overwrite).map_err(Fail::from_core)?;
    let fd: std::os::fd::OwnedFd = file.into();

    // Ctrl-C: the same SIGINT flag `write` installs; the event loop
    // below turns it into exactly one D-Bus `Cancel`.
    let cancel = Cancel::new();
    cancel.install().map_err(Fail::from_core)?;

    run_save_session(
        &device.display().to_string(),
        format,
        length,
        fd,
        &cancel,
        json,
    )
}

/// The container a save produces when `--format` was not given: a
/// `.vhd` output name (ASCII case-insensitive) means Fixed VHD,
/// anything else is raw. Pure so the default is testable.
fn format_from_output(output: &Path) -> SaveFormat {
    match output.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("vhd") => SaveFormat::Vhd,
        _ => SaveFormat::Raw,
    }
}

/// The advisory source length: a block device's capacity comes from the
/// same sysfs discovery `plan` uses (`probe_device`), a regular file's
/// from its own metadata, and anything else is a device-class refusal
/// (the helper would refuse it too, but the request cannot even name a
/// length for it).
fn source_length(device: &Path, sysfs: &SysfsRoot) -> Result<u64, Fail> {
    let meta = std::fs::metadata(device).map_err(|err| Fail {
        exit: Exit::Device,
        kind: "device",
        message: format!("cannot inspect {}: {err}", device.display()),
    })?;
    if meta.file_type().is_block_device() {
        let facts = furus_linux::probe_device(device, sysfs).facts;
        let Some(facts) = facts else {
            return Err(Fail {
                exit: Exit::Device,
                kind: "device",
                message: format!(
                    "cannot determine the size of {}: it was not discovered under {}",
                    device.display(),
                    sysfs.root.join("class").join("block").display()
                ),
            });
        };
        Ok(facts.size_bytes)
    } else if meta.is_file() {
        Ok(meta.len())
    } else {
        Err(Fail {
            exit: Exit::Device,
            kind: "device",
            message: format!(
                "{} is neither a block device nor a regular file",
                device.display()
            ),
        })
    }
}

/// The exit class of a terminal outcome (the same table
/// [`Outcome::exit_code`] pins: 0 ok, 3 refused, 4 failed, 6
/// cancelled).
fn exit_of_outcome(outcome: &Outcome) -> Exit {
    match outcome {
        Outcome::Ok => Exit::Ok,
        Outcome::Refused { .. } => Exit::Safety,
        Outcome::Failed { .. } => Exit::Io,
        Outcome::Cancelled => Exit::Cancelled,
    }
}

/// The human one-liner for a terminal outcome.
fn outcome_line(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Ok => "the save finished successfully".to_owned(),
        Outcome::Cancelled => "the save was cancelled".to_owned(),
        Outcome::Refused { message, .. } => format!("the save was refused: {message}"),
        Outcome::Failed { message, .. } => format!("the save failed: {message}"),
    }
}

/// Run one save session to its `Done`, streaming events per `json`.
fn run_save_session(
    device: &str,
    format: SaveFormat,
    length: u64,
    fd: std::os::fd::OwnedFd,
    cancel: &Cancel,
    json: bool,
) -> Result<Exit, Fail> {
    // The whole open/subscribe/call sequence in one `block_on`: both
    // signal streams are subscribed before StartSave (the GUI's rule).
    let opened = zbus::block_on(async {
        let connection = zbus::Connection::system()
            .await
            .map_err(|error| map_bus_fail(error, "cannot connect to the system bus"))?;
        let proxy = zbus::Proxy::new(&connection, BUS_NAME, OBJECT_PATH, INTERFACE_NAME)
            .await
            .map_err(|error| map_bus_fail(error, "cannot reach the helper"))?;
        let signals = proxy
            .receive_all_signals()
            .await
            .map_err(|error| map_bus_fail(error, "cannot subscribe to the helper's events"))?;
        let bus = DBusProxy::new(&connection)
            .await
            .map_err(|error| map_bus_fail(error, "cannot reach the bus driver"))?;
        let owner_signals = bus
            .receive_name_owner_changed()
            .await
            .map_err(|error| map_bus_fail(error, "cannot watch the helper's ownership"))?;
        let reply = connection
            .call_method(
                Some(BUS_NAME),
                OBJECT_PATH,
                Some(INTERFACE_NAME),
                "StartSave",
                &(device, format.as_str(), length, zbus::OwnedFd::from(fd)),
            )
            .await
            .map_err(|error| map_bus_fail(error, "StartSave refused"))?;
        let session: String = reply
            .body()
            .deserialize()
            .map_err(|error| map_bus_fail(error, "the StartSave reply is not a session id"))?;
        let owner = reply
            .header()
            .sender()
            .map(|sender| sender.to_string())
            .unwrap_or_default();
        if owner.is_empty() {
            return Err(Fail {
                exit: Exit::Io,
                kind: "io",
                message: "the StartSave reply had no sender; cannot watch helper ownership"
                    .to_owned(),
            });
        }
        Ok::<_, Fail>((session, proxy, signals, owner_signals, owner))
    });

    let (session, proxy, mut signals, mut owner_signals, owner) = opened?;
    let mut human = HumanSave::new();
    let mut cancel_sent = false;
    loop {
        // Ctrl-C → exactly one Cancel; a cancel of an already-finished
        // session is success (the GUI's rule).
        if !cancel_sent && cancel.as_fn()() {
            cancel_sent = true;
            let request =
                zbus::block_on(async { proxy.call_method("Cancel", &(session.clone(),)).await });
            if let Err(error) = request
                && !cancel_failure_ignorable(&error)
            {
                return Err(map_bus_fail(error, "cannot cancel the save"));
            }
        }

        // Poll both streams in one `block_on` (the GUI's loop shape).
        let next = zbus::block_on(std::future::poll_fn(|context| {
            if let Poll::Ready(message) =
                Stream::poll_next(std::pin::Pin::new(&mut signals), context)
            {
                return Poll::Ready(SessionSignal::Helper(message));
            }
            if let Poll::Ready(Some(signal)) =
                Stream::poll_next(std::pin::Pin::new(&mut owner_signals), context)
            {
                return Poll::Ready(SessionSignal::Owner(signal));
            }
            Poll::Pending
        }));
        let message = match next {
            SessionSignal::Helper(message) => message,
            SessionSignal::Owner(signal) => {
                let ended = owner_change_ends_session(&signal, &owner).map_err(|message| Fail {
                    exit: Exit::Io,
                    kind: "io",
                    message,
                })?;
                if ended {
                    return Err(Fail {
                        exit: Exit::Io,
                        kind: "io",
                        message: "the helper went away before the save finished; the partial destination file is left as is (the caller owns it)".to_owned(),
                    });
                }
                continue;
            }
        };
        let Some(message) = message else {
            return Err(Fail {
                exit: Exit::Io,
                kind: "io",
                message: "the D-Bus signal stream ended before Done".to_owned(),
            });
        };
        let event = signal_event(&message).map_err(|message| Fail {
            exit: Exit::Io,
            kind: "io",
            message,
        })?;
        let Some(event) = event else { continue };
        let terminal = matches!(&event, Event::Done(done) if done.session == session);
        if json {
            // One `Event` object per line, flushed — the JSONL contract
            // `write --json` streams.
            if let Ok(line) = serde_json::to_string(&event) {
                println!("{line}");
                let _ = std::io::stdout().flush();
            }
        } else {
            human.event(&event);
        }
        if terminal {
            let Some(Event::Done(done)) = Some(&event) else {
                unreachable!("terminal was just matched on a Done");
            };
            if !json {
                println!("{}", outcome_line(&done.outcome));
            }
            return Ok(exit_of_outcome(&done.outcome));
        }
    }
}

/// Human progress on stderr, the [`crate::output::HumanReporter`] shape:
/// one carriage-return line throttled to about 1 Hz, log lines between
/// carriage returns, a final newline on `Done`.
struct HumanSave {
    last_emit: Instant,
}

impl HumanSave {
    fn new() -> Self {
        Self {
            last_emit: Instant::now() - std::time::Duration::from_secs(3600),
        }
    }

    fn event(&mut self, event: &Event) {
        match event {
            Event::Progress(progress) => {
                let now = Instant::now();
                let final_sample = progress.total.is_some_and(|total| progress.done >= total);
                if !final_sample
                    && now.duration_since(self.last_emit) < std::time::Duration::from_secs(1)
                {
                    return;
                }
                self.last_emit = now;
                let line = match progress.total {
                    Some(total) if total > 0 => {
                        let pct = (progress.done.saturating_mul(100) / total).min(100);
                        format!("save: {pct}% {}/{total} bytes", progress.done)
                    }
                    _ => format!("save: {} bytes", progress.done),
                };
                eprint!("{line}\r");
                let _ = std::io::stderr().flush();
            }
            Event::Log(line) => {
                eprint!("\r{:^80}\r", "");
                let _ = std::io::stderr().flush();
                eprintln!("{}: {}", line.level, line.message);
            }
            Event::Done(_) => {
                eprintln!();
            }
        }
    }
}

/// Whether a failed `Cancel` is ignorable: cancelling an
/// already-finished session is success (the helper answers
/// `UnknownSession`, which `to_dbus_error` renders as the `Failed`
/// prefix — the GUI's `map_cancel_result` table, kept).
fn cancel_failure_ignorable(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::MethodError(name, _, _)
            if name.as_str() == furus_proto::ERROR_UNKNOWN_SESSION =>
        {
            true
        }
        zbus::Error::FDO(error) => match error.as_ref() {
            zbus::fdo::Error::Failed(message) => {
                message.starts_with(&format!("{}:", furus_proto::ERROR_UNKNOWN_SESSION))
            }
            _ => false,
        },
        _ => false,
    }
}

/// Whether a bus error means polkit (or the helper's own check)
/// denied the caller: a safety-class failure, not an I/O one.
fn helper_denied(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::MethodError(name, _, _)
            if name.as_str() == furus_proto::ERROR_NOT_AUTHORIZED =>
        {
            true
        }
        zbus::Error::FDO(error) => matches!(error.as_ref(), zbus::fdo::Error::AccessDenied(_)),
        _ => false,
    }
}

/// Map one bus failure onto the CLI's `Fail`: a denial is safety class
/// naming the read action, everything else I/O class.
fn map_bus_fail(error: zbus::Error, what: &str) -> Fail {
    if helper_denied(&error) {
        return Fail {
            exit: Exit::Safety,
            kind: "safety",
            message: format!(
                "the action {POLKIT_SAVE_ACTION} is not allowed for this user ({what}): {error}"
            ),
        };
    }
    Fail {
        exit: Exit::Io,
        kind: "io",
        message: format!("{what}: {error}"),
    }
}

/// Whether a parsed `NameOwnerChanged` means the helper that answered
/// `StartSave` is gone. Only a signal about the helper's name whose
/// *old* owner is the session's owner counts: a bus-activated service
/// announces itself with an empty old owner, which must not end a
/// session. A release or a replacement then fails closed. (The GUI's
/// pure decision, kept.)
fn owner_change_ends(
    name: &str,
    old_owner: Option<&str>,
    new_owner: Option<&str>,
    session_owner: &str,
) -> bool {
    name == BUS_NAME
        && old_owner == Some(session_owner)
        && new_owner.is_none_or(|owner| owner != session_owner)
}

/// Decode the typed zbus signal into the pure decision above; a
/// malformed signal fails the session closed rather than leaving the
/// loop waiting for a `Done` that cannot arrive.
fn owner_change_ends_session(
    signal: &NameOwnerChanged,
    session_owner: &str,
) -> Result<bool, String> {
    let args = signal
        .args()
        .map_err(|error| format!("invalid NameOwnerChanged signal: {error}"))?;
    Ok(owner_change_ends(
        args.name().as_str(),
        args.old_owner().as_ref().map(|owner| owner.as_str()),
        args.new_owner().as_ref().map(|owner| owner.as_str()),
        session_owner,
    ))
}

/// Decode one helper signal into a [`furus_proto::Event`] (the GUI's
/// `signal_event` table, kept): `None` for anything that is not one of
/// the three helper events.
fn signal_event(message: &zbus::Message) -> Result<Option<Event>, String> {
    let header = message.header();
    let member = header
        .member()
        .map(|name| name.as_str())
        .unwrap_or_default();
    match member {
        "Progress" => {
            let (session, step, op, done, total, _percent): (String, u32, String, u64, i64, i16) =
                message
                    .body()
                    .deserialize()
                    .map_err(|error| format!("invalid Progress signal: {error}"))?;
            let total = match total {
                UNKNOWN_TOTAL => None,
                value if value < 0 => {
                    return Err(
                        "protocol violation: negative total other than unknown sentinel".to_owned(),
                    );
                }
                value => Some(value as u64),
            };
            Ok(Some(Event::Progress(Progress::new(
                session,
                usize::try_from(step).unwrap_or(usize::MAX),
                op,
                done,
                total,
            ))))
        }
        "Log" => {
            let (session, level, message): (String, String, String) = message
                .body()
                .deserialize()
                .map_err(|error| format!("invalid Log signal: {error}"))?;
            let level = LogLevel::parse(&level)
                .ok_or_else(|| format!("protocol violation: unknown log level {level}"))?;
            Ok(Some(Event::Log(LogLine {
                session,
                level,
                message,
            })))
        }
        "Done" => {
            let (session, outcome_json): (String, String) = message
                .body()
                .deserialize()
                .map_err(|error| format!("invalid Done signal: {error}"))?;
            let outcome: Outcome = serde_json::from_str(&outcome_json)
                .map_err(|error| format!("protocol violation: invalid Done outcome: {error}"))?;
            // Helper1.Done carries no version argument; the current
            // stream version is stamped (the GUI's rule).
            Ok(Some(Event::Done(Completion {
                session,
                version: EVENT_STREAM_VERSION,
                outcome,
            })))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::path::Path;

    use furus_proto::BUS_NAME;
    use furus_proto::Event;
    use furus_proto::LogLevel;
    use furus_proto::Outcome;
    use furus_proto::SaveFormat;

    use super::INTERFACE_NAME;
    use super::OBJECT_PATH;
    use super::cancel_failure_ignorable;
    use super::exit_of_outcome;
    use super::format_from_output;
    use super::helper_denied;
    use super::outcome_line;
    use super::owner_change_ends;
    use super::signal_event;
    use super::source_length;
    use crate::Exit;
    use crate::HostPaths;

    // -- format default -----------------------------------------------------

    #[test]
    fn a_vhd_output_name_defaults_the_format_to_vhd() {
        assert_eq!(format_from_output(Path::new("out.vhd")), SaveFormat::Vhd);
        assert_eq!(format_from_output(Path::new("OUT.VHD")), SaveFormat::Vhd);
        assert_eq!(
            format_from_output(Path::new("/x/y/disk.Vhd")),
            SaveFormat::Vhd
        );
    }

    #[test]
    fn every_other_output_name_defaults_to_raw() {
        for name in [
            "out.img",
            "out",
            "out.vhd.gz",
            "out.iso",
            "out.raw",
            "a.b.vhdx",
        ] {
            assert_eq!(
                format_from_output(Path::new(name)),
                SaveFormat::Raw,
                "{name}"
            );
        }
        // No extension at all.
        assert_eq!(format_from_output(Path::new("disk")), SaveFormat::Raw);
    }

    // -- source length ------------------------------------------------------

    fn empty_host_paths() -> HostPaths {
        HostPaths {
            sysfs_root: None,
            mountinfo: None,
            swaps: None,
            device_file: None,
        }
    }

    #[test]
    fn a_regular_file_source_lengths_from_its_own_metadata() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("in.img");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .expect("the fixture creates");
        file.write_all(b"0123456789").expect("the fixture writes");
        drop(file);

        let length = match source_length(&path, &empty_host_paths().sysfs()) {
            Ok(length) => length,
            Err(error) => panic!("a file length: {}", error.message),
        };
        assert_eq!(length, 10);
    }

    #[test]
    fn a_missing_or_odd_source_is_a_device_class_refusal() {
        let paths = empty_host_paths();
        let error = source_length(Path::new("/nonexistent/furus-save/no-such"), &paths.sysfs())
            .expect_err("a missing source refuses");
        assert_eq!(error.exit, Exit::Device);
        assert_eq!(error.kind, "device");

        let dir = tempfile::tempdir().expect("scratch dir");
        let error =
            source_length(dir.path(), &paths.sysfs()).expect_err("a directory source refuses");
        assert_eq!(error.exit, Exit::Device);
        assert!(
            error
                .message
                .contains("neither a block device nor a regular file"),
            "{:?}",
            error.message
        );
    }

    // -- exit mapping and the human outcome line ----------------------------

    #[test]
    fn outcomes_map_onto_the_documented_exit_table() {
        assert_eq!(exit_of_outcome(&Outcome::Ok), Exit::Ok);
        assert_eq!(
            exit_of_outcome(&Outcome::Refused {
                code: "x".to_owned(),
                message: "y".to_owned(),
            }),
            Exit::Safety
        );
        assert_eq!(
            exit_of_outcome(&Outcome::Failed {
                code: "x".to_owned(),
                message: "y".to_owned(),
            }),
            Exit::Io
        );
        assert_eq!(exit_of_outcome(&Outcome::Cancelled), Exit::Cancelled);
    }

    #[test]
    fn the_human_outcome_line_carries_the_refusal_message() {
        assert_eq!(outcome_line(&Outcome::Ok), "the save finished successfully");
        assert_eq!(outcome_line(&Outcome::Cancelled), "the save was cancelled");
        // The helper sanitises its messages (device_text) before the
        // wire, so the CLI renders them verbatim, like the GUI does.
        let line = outcome_line(&Outcome::Failed {
            code: "io".to_owned(),
            message: "bad disk".to_owned(),
        });
        assert!(line.contains("bad disk"), "{line}");
    }

    // -- signal decoding (no bus needed) ------------------------------------

    #[test]
    fn helper_signals_decode_into_events_like_the_gui_maps_them() {
        let progress = zbus::Message::signal(OBJECT_PATH, INTERFACE_NAME, "Progress")
            .build(&("s-1", 0u32, "save", 50u64, 200i64, 999i16))
            .expect("signal builds");
        assert_eq!(
            signal_event(&progress).expect("decodes"),
            Some(Event::Progress(furus_proto::Progress::new(
                "s-1",
                0,
                "save",
                50,
                Some(200)
            ))),
            "the signal's own percent is ignored"
        );

        let log = zbus::Message::signal(OBJECT_PATH, INTERFACE_NAME, "Log")
            .build(&("s-1", "info", "save: opening /dev/sdz"))
            .expect("signal builds");
        assert!(matches!(
            signal_event(&log).expect("decodes"),
            Some(Event::Log(line)) if line.level == LogLevel::Info
        ));

        let done = zbus::Message::signal(OBJECT_PATH, INTERFACE_NAME, "Done")
            .build(&("s-1", r#"{"outcome":"cancelled"}"#))
            .expect("signal builds");
        assert!(matches!(
            signal_event(&done).expect("decodes"),
            Some(Event::Done(_))
        ));

        // Unknown members are skipped, not errors.
        let other = zbus::Message::signal(OBJECT_PATH, INTERFACE_NAME, "SomethingElse")
            .build(&())
            .expect("signal builds");
        assert_eq!(signal_event(&other).expect("decodes"), None);
    }

    #[test]
    fn malformed_signals_are_protocol_violations() {
        let done = zbus::Message::signal(OBJECT_PATH, INTERFACE_NAME, "Done")
            .build(&("s-1", "{not json"))
            .expect("signal builds");
        let error = signal_event(&done).expect_err("a malformed Done refuses");
        assert!(error.contains("protocol violation"), "{error}");

        let log = zbus::Message::signal(OBJECT_PATH, INTERFACE_NAME, "Log")
            .build(&("s-1", "verbose", "x"))
            .expect("signal builds");
        let error = signal_event(&log).expect_err("an unknown level refuses");
        assert!(error.contains("verbose"), "{error}");

        let progress = zbus::Message::signal(OBJECT_PATH, INTERFACE_NAME, "Progress")
            .build(&("s-1", 0u32, "save", 1u64, -2i64, 0i16))
            .expect("signal builds");
        let error = signal_event(&progress).expect_err("a negative total refuses");
        assert!(error.contains("negative total"), "{error}");
    }

    // -- ownership watch and error classification ---------------------------

    #[test]
    fn only_the_answered_owners_release_ends_the_save() {
        let owner = ":1.42";
        assert!(owner_change_ends(BUS_NAME, Some(owner), None, owner));
        assert!(owner_change_ends(
            BUS_NAME,
            Some(owner),
            Some(":1.99"),
            owner
        ));
        // Bus activation announces itself with an empty old owner.
        assert!(!owner_change_ends(BUS_NAME, None, Some(owner), owner));
        assert!(!owner_change_ends(
            "org.example.Other",
            Some(owner),
            None,
            owner
        ));
        assert!(!owner_change_ends(BUS_NAME, Some(":1.7"), None, owner));
        assert!(!owner_change_ends(
            BUS_NAME,
            Some(owner),
            Some(owner),
            owner
        ));
    }

    #[test]
    fn a_denial_is_safety_class_and_an_unknown_session_cancel_is_ignorable() {
        // The helper maps its NotAuthorized class onto the standard
        // AccessDenied, so that is the live form; the Failed-prefix
        // forms cover the `Failed("code: …")` renderings.
        let denied = zbus::Error::from(zbus::fdo::Error::AccessDenied("no".to_owned()));
        assert!(helper_denied(&denied));
        let other = zbus::Error::from(zbus::fdo::Error::Failed("boom".to_owned()));
        assert!(!helper_denied(&other));

        let unknown = zbus::Error::from(zbus::fdo::Error::Failed(format!(
            "{}: done",
            furus_proto::ERROR_UNKNOWN_SESSION
        )));
        assert!(cancel_failure_ignorable(&unknown));
        let other = zbus::Error::from(zbus::fdo::Error::Failed("boom".to_owned()));
        assert!(!cancel_failure_ignorable(&other));
    }
}
