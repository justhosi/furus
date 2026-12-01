//! The read-only device save (S40 4.16 slice 9b): stream a whole block
//! device into an image container, on the helper, from an fd.
//!
//! The request arrives over D-Bus (`StartSave`): the *unprivileged*
//! caller opens its own destination with
//! [`furus_core::export::open_output`] (symlink refusal, `create_new`
//! mode-0600 creation, or a dev/ino-validated overwrite) and passes that
//! already-open file descriptor; **this side never opens an output path
//! string** — it receives the fd, owns a `File` over it, and writes
//! there. The source is what the helper opens, and it opens it
//! read-only (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`),
//! refusing a symlink leaf, refusing regular files and non-block nodes
//! before the open on `symlink_metadata`, and accepting ONLY whole block
//! devices discovered under sysfs. (Regular-file fixture support exists
//! strictly under `#[cfg(test)]`.)
//!
//! # Why the read side runs no `safety::judge`
//!
//! `safety::judge` is the *write-target* verdict: wipe semantics, mounts
//! on the target, the system-disk rule — all reasons not to destroy
//! bytes. A save writes nothing to the source, so every one of those
//! questions is out of scope, and the read side only needs the identity
//! checks it gets here: (a) the leaf is inspected with
//! `symlink_metadata` and the open itself carries `O_NOFOLLOW`, so a
//! link is refused before and during the open (a link may not silently
//! redirect a root read); (b) in production only a whole block device
//! discovered under sysfs is accepted (regular files, directories,
//! FIFOs, sockets, character devices, partitions, and non-sysfs paths
//! are all refused — checked on the pre-open leaf, against sysfs
//! discovery, and re-checked on the opened handle via `fstat`); (c) the
//! actual length is resolved from sysfs and must equal the advisory
//! length the caller planned with, so a size that changed between the
//! caller's inspection and the run is caught before a byte moves. Mounts
//! do not gate a read, and no destination path is ever re-resolved here,
//! so nothing else can silently change under this run.
//!
//! # The event and cancellation plumbing (reused, not reinvented)
//!
//! The save runs inside the same claim/session shape a plan run uses
//! (`dbus::Registry::start_save` → `session::Session` → the worker): it
//! reports through a [`ProgressSink`](crate::progress::ProgressSink)
//! (per-chunk [`Progress`] events tagged with the step op `"save"`,
//! plus log lines), honours the shared
//! [`exec::Cancel`](crate::exec::Cancel) flag (the D-Bus `Cancel`
//! method sets it), and ends with exactly one `Done`. On cancellation
//! or failure the partial destination file is **left as is** — the
//! helper never deletes a caller-owned fd's file — and every refusal
//! message says so.
//!
//! The streaming itself is [`furus_core::export`] (slice 9a): the exact
//! 1 MiB-chunk copy, the VHD footer builder, the per-chunk progress and
//! the per-chunk cancellation, all unchanged.

use std::fs::File;
use std::os::unix::fs::FileTypeExt as _;
use std::path::Path;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use furus_core::error::CoreError;
use furus_core::export::export_to_raw;
use furus_core::export::export_to_vhd;
use furus_core::text::device_text;
use furus_linux::SysfsRoot;
use furus_proto::Event;
use furus_proto::LogLevel;
use furus_proto::LogLine;
use furus_proto::Outcome;
use furus_proto::Progress;
use furus_proto::SaveFormat;

use crate::exec;
use crate::pipeline::outcome_from_core_error;
use crate::progress::ProgressSink;

/// The step op every save `Progress` event carries. A save is not a
/// plan, so it has exactly one step (index 0) — this tag is how a front
/// end tells save progress from write progress.
pub const SAVE_STEP: &str = "save";

/// Seconds from the Unix epoch (1970-01-01) to the VHD spec's epoch
/// (2000-01-01); the footer timestamp is seconds *since 2000*.
const VHD_EPOCH_OFFSET: u64 = 946_684_800;

/// A parsed, validated `StartSave` request. Built by [`SaveRequest::parse`]
/// from the raw D-Bus arguments; everything a refusal needs is refused
/// here, before a session exists and before any fd is touched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveRequest {
    /// Source device (or regular image file) path, trimmed.
    pub device: String,
    /// Container to produce.
    pub format: SaveFormat,
    /// The source length the caller planned with (advisory: the helper
    /// re-checks the actual size and refuses a mismatch).
    pub length: u64,
}

impl SaveRequest {
    /// Parse and validate the raw `StartSave` arguments. Refusals (all
    /// pre-session, all ASCII via [`device_text`]):
    ///
    /// * a missing/blank device — there is nothing to read;
    /// * a format outside `raw`/`vhd` — the container is unknown;
    /// * a zero length — the caller's inspection gave it nothing, so the
    ///   mismatch check below would be meaningless.
    pub fn parse(device: &str, format: &str, length: u64) -> Result<Self, String> {
        let device = device.trim();
        if device.is_empty() {
            return Err("no source device was given to save".to_owned());
        }
        let Some(format) = SaveFormat::parse(format.trim()) else {
            return Err(format!(
                "unknown save format '{}' (expected raw or vhd)",
                device_text(format.trim())
            ));
        };
        if length == 0 {
            return Err(format!(
                "the planned source length is zero: the caller's inspection of {} gave it no size, so there is nothing to save",
                device_text(device)
            ));
        }
        Ok(Self {
            device: device.to_owned(),
            format,
            length,
        })
    }
}

/// Which source node kinds [`open_source_with_policy`] permits.
///
/// Production builds compile only [`SourceKindPolicy::BlockDeviceOnly`]:
/// regular files are refused unconditionally so `org.furuslinux.read-device`
/// can never dump arbitrary root-readable files such as `/etc/shadow`.
/// Regular-file fixture support exists strictly under `#[cfg(test)]` so unit
/// tests can exercise streaming, progress, and cancellation without root block
/// devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceKindPolicy {
    BlockDeviceOnly,
    #[cfg(test)]
    AllowRegularFileForTest,
}

/// Open the save source `O_RDONLY` under the read-side identity rules,
/// and resolve the source's actual length.
///
/// Production accepts ONLY whole block devices discovered under sysfs; regular
/// files and non-block nodes are refused. See the module docs for why this is
/// the complete read-side identity check and why `safety::judge` is
/// deliberately not consulted.
fn open_source(device: &str, sysfs: &SysfsRoot) -> Result<(File, u64), CoreError> {
    open_source_with_policy(device, sysfs, SourceKindPolicy::BlockDeviceOnly)
}

fn open_source_with_policy(
    device: &str,
    sysfs: &SysfsRoot,
    policy: SourceKindPolicy,
) -> Result<(File, u64), CoreError> {
    let path = Path::new(device);
    let allow_regular = match policy {
        SourceKindPolicy::BlockDeviceOnly => false,
        #[cfg(test)]
        SourceKindPolicy::AllowRegularFileForTest => true,
    };

    // The leaf is inspected first so a symlink is refused with a
    // sentence about symlinks, and a disallowed node (a regular file in
    // production, or a directory, fifo, socket or character device) is
    // refused right here — cheaply, and, for a FIFO, before the open
    // could ever park: an `O_RDONLY` open of a FIFO with no writer
    // blocks until one appears, which would hold the device claim past
    // any `Cancel`.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CoreError::invalid(format!(
                "refusing save source {}: it is a symlink",
                path.display()
            )));
        }
        Ok(meta) if !(meta.file_type().is_block_device() || (allow_regular && meta.is_file())) => {
            let reason = if allow_regular {
                "it is neither a block device nor a regular file"
            } else {
                "it is not a block device"
            };
            return Err(CoreError::invalid(format!(
                "refusing save source {}: {reason}",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(source) => return Err(CoreError::io(path, source)),
    }

    // Production accepts ONLY whole block devices discovered under sysfs
    // (partitions, non-`/dev/` block nodes, and files outside sysfs
    // enumeration refuse before any open).
    let sysfs_length = if !allow_regular {
        let probe = furus_linux::probe_device(path, sysfs);
        let Some(facts) = probe.facts else {
            return Err(CoreError::invalid(format!(
                "refusing save source {}: it is not a whole block device discovered under {}",
                path.display(),
                sysfs.root.join("class").join("block").display()
            )));
        };
        Some(facts.size_bytes)
    } else {
        None
    };

    // Read-only, always: the save never writes a byte to its source,
    // and NOFOLLOW/CLOEXEC keep the open itself honest. NONBLOCK keeps
    // a leaf swapped in after the check above from reintroducing the
    // block: an `O_RDONLY|O_NONBLOCK` open of a FIFO returns at once
    // (a zero-writer handle) instead of waiting for a writer, and the
    // kind re-check on the opened handle below still refuses it.
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .map_err(|source| CoreError::io(path, source.into()))?;
    let file = File::from(fd);

    // Node-kind re-check on the *opened handle* (fstat, not a path
    // re-read): belt and braces over the pre-open gate so a leaf
    // swapped in after that check is caught here, its open having been
    // unblocked by the NONBLOCK flag above.
    let meta = file
        .metadata()
        .map_err(|source| CoreError::io(path, source))?;
    if !(meta.file_type().is_block_device() || (allow_regular && meta.is_file())) {
        let reason = if allow_regular {
            "it is neither a block device nor a regular file"
        } else {
            "it is not a block device"
        };
        return Err(CoreError::invalid(format!(
            "refusing save source {}: {reason}",
            path.display()
        )));
    }

    // The actual length: a sysfs-discovered whole block device's capacity
    // (a block node's fstat size is 0); regular-file fixtures exist only
    // under `#[cfg(test)]`.
    let length = if let Some(size_bytes) = sysfs_length {
        size_bytes
    } else if meta.is_file() {
        meta.len()
    } else {
        let probe = furus_linux::probe_device(path, sysfs);
        let Some(facts) = probe.facts else {
            return Err(CoreError::invalid(format!(
                "cannot determine the size of save source {}: it was not discovered under {}",
                path.display(),
                sysfs.root.join("class").join("block").display()
            )));
        };
        facts.size_bytes
    };
    Ok((file, length))
}

/// The current VHD footer timestamp: seconds since 2000-01-01 UTC,
/// clamped into the footer's `u32`. A clock before the VHD epoch (or a
/// seconds count past `u32::MAX`, in year 2136) clamps instead of
/// erroring: the timestamp is metadata, never a gate.
fn vhd_timestamp_now() -> u32 {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs().saturating_sub(VHD_EPOCH_OFFSET))
        .unwrap_or(0);
    u32::try_from(unix).unwrap_or(u32::MAX)
}

/// Run one save: open the source read-only, re-check its length against
/// the advisory one, stream into the caller's destination fd, and
/// report progress/logs/cancellation through `sink` under `session`.
///
/// The destination is an already-open `File` the helper received over
/// D-Bus (fd passing); the helper never learns the destination path,
/// never truncates, and never deletes: on error or cancellation the
/// partial file is left exactly as the bytes left it, and the message
/// (or, for a bare cancellation, a `warn` log) says so.
pub fn run_save(
    request: &SaveRequest,
    destination: File,
    sysfs: &SysfsRoot,
    sink: &mut dyn ProgressSink,
    cancel: &exec::Cancel,
    session: &str,
) -> Outcome {
    run_save_with_policy(
        request,
        destination,
        sysfs,
        sink,
        cancel,
        session,
        SourceKindPolicy::BlockDeviceOnly,
    )
}

/// Test-only entry point allowing regular-file fixtures when unit tests
/// exercise streaming, progress, and cancellation without root block devices.
#[cfg(test)]
pub(crate) fn run_save_for_test(
    request: &SaveRequest,
    destination: File,
    sysfs: &SysfsRoot,
    sink: &mut dyn ProgressSink,
    cancel: &exec::Cancel,
    session: &str,
) -> Outcome {
    run_save_with_policy(
        request,
        destination,
        sysfs,
        sink,
        cancel,
        session,
        SourceKindPolicy::AllowRegularFileForTest,
    )
}

fn run_save_with_policy(
    request: &SaveRequest,
    destination: File,
    sysfs: &SysfsRoot,
    sink: &mut dyn ProgressSink,
    cancel: &exec::Cancel,
    session: &str,
    policy: SourceKindPolicy,
) -> Outcome {
    let session = device_text(session);
    sink.event(&Event::Log(LogLine {
        session: session.clone(),
        level: LogLevel::Info,
        message: device_text(&format!(
            "save: opening {} (planned {} bytes) as {}",
            request.device, request.length, request.format
        )),
    }));

    // Failures before the stream are plain refusals/failures with no
    // partial destination to explain: nothing was written yet.
    let opened = match policy {
        SourceKindPolicy::BlockDeviceOnly => open_source(&request.device, sysfs),
        #[cfg(test)]
        SourceKindPolicy::AllowRegularFileForTest => {
            open_source_with_policy(&request.device, sysfs, policy)
        }
    };
    let (mut source, actual) = match opened {
        Ok(opened) => opened,
        Err(error) => return outcome_from_core_error(error),
    };
    if actual != request.length {
        // The caller planned from a stale inspection: refuse naming both
        // counts, before a byte moves.
        let error = CoreError::invalid(format!(
            "save source {} is {actual} bytes but the caller planned {request_length} bytes: the inspection changed under the request; nothing was written",
            device_text(&request.device),
            request_length = request.length,
        ));
        return outcome_from_core_error(error);
    }

    // The per-chunk progress: one `Progress` event per 1 MiB chunk, all
    // tagged with the single "save" step and the fixed total. The
    // closures live only inside this block, so `sink` is free again for
    // the closing log below.
    let mut destination = destination;
    let result = {
        let mut progress = |done: u64, total: u64| {
            sink.event(&Event::Progress(Progress::new(
                &session,
                0,
                SAVE_STEP,
                done,
                Some(total),
            )));
        };
        let cancelled = || cancel.is_set();
        match request.format {
            SaveFormat::Raw => export_to_raw(
                &mut source,
                actual,
                &mut destination,
                &mut progress,
                &cancelled,
            ),
            SaveFormat::Vhd => {
                // A fresh GUID per export, exactly like a freshly
                // generated VHD: two saves of the same source are
                // distinct disks.
                let guid = uuid::Uuid::new_v4().into_bytes();
                export_to_vhd(
                    &mut source,
                    actual,
                    &mut destination,
                    guid,
                    vhd_timestamp_now(),
                    &mut progress,
                    &cancelled,
                )
            }
        }
    };

    match result {
        Ok(written) => {
            sink.event(&Event::Log(LogLine {
                session,
                level: LogLevel::Info,
                message: device_text(&format!("save: wrote {written} bytes")),
            }));
            Outcome::Ok
        }
        Err(error) => {
            // The partial destination is the caller's file: the helper
            // cannot even name its path (it received an fd), so the
            // sentence is about ownership, and it is never deleted.
            match error {
                CoreError::Cancelled => {
                    sink.event(&Event::Log(LogLine {
                        session,
                        level: LogLevel::Warn,
                        message:
                            "cancelled: the partial destination file is left as is (the caller owns it)"
                                .to_owned(),
                    }));
                    Outcome::Cancelled
                }
                other => {
                    let mut outcome = outcome_from_core_error(other);
                    match &mut outcome {
                        Outcome::Failed { message, .. } | Outcome::Refused { message, .. } => {
                            message.push_str(
                                "; the partial destination file is left as is (the caller owns it)",
                            );
                        }
                        Outcome::Ok | Outcome::Cancelled => {}
                    }
                    outcome
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    use furus_core::export::open_output;
    use furus_core::image::ImageKind;
    use furus_core::image::open_image;
    use furus_linux::SysfsRoot;

    use super::*;
    use crate::exec::Cancel;
    use crate::progress::VecSink;

    const MIB: usize = 1024 * 1024;

    /// A `size`-byte fixture source with a deterministic byte pattern
    /// (the same generator `export.rs`'s tests use, so expectations
    /// agree across the two halves).
    fn source_bytes(size: usize) -> Vec<u8> {
        (0..size).map(|index| (index % 253) as u8).collect()
    }

    /// Write `bytes` to a fixture file and return its path.
    fn seed_source(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = dir.join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .expect("the source fixture creates");
        file.write_all(bytes).expect("the source fixture writes");
        path
    }

    /// Run a save of `source` (a regular file) into a fresh destination
    /// created with the unprivileged-caller rules, and return the
    /// outcome, the collected events and the scratch directory (whose
    /// `out.img` is the destination; it lives as long as the returned
    /// handle).
    fn run_to_file(
        source: &Path,
        format: SaveFormat,
        length: u64,
        cancel: &Cancel,
    ) -> (Outcome, VecSink, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("scratch dir");
        let dest = dir.path().join("out.img");
        let (outcome, sink, _dest) =
            run_to_file_in(dir.path(), source, &dest, format, length, cancel);
        (outcome, sink, dir)
    }

    /// The same, with the destination path spelled by the test (so a
    /// `.vhd` name is possible).
    fn run_to_file_in(
        dir: &Path,
        source: &Path,
        dest: &Path,
        format: SaveFormat,
        length: u64,
        cancel: &Cancel,
    ) -> (Outcome, VecSink, std::path::PathBuf) {
        let file = open_output(dest, false).expect("the destination opens");
        let request = SaveRequest::parse(&source.display().to_string(), format.as_str(), length)
            .expect("the request parses");
        let mut sink = VecSink::new();
        let sysfs = SysfsRoot::new(dir.join("no-sysfs"));
        let outcome = run_save_for_test(&request, file, &sysfs, &mut sink, cancel, "s-save");
        (outcome, sink, dest.to_path_buf())
    }

    // -- SaveRequest::parse ------------------------------------------------

    #[test]
    fn a_missing_device_refuses() {
        let error = SaveRequest::parse("   ", "raw", 4).expect_err("blank device refuses");
        assert!(error.contains("no source device"), "{error}");
    }

    #[test]
    fn an_unknown_format_refuses_naming_the_value() {
        let error = SaveRequest::parse("/dev/sdz", "qcow2", 4).expect_err("unknown format refuses");
        assert!(error.contains("unknown save format 'qcow2'"), "{error}");
        assert!(error.contains("raw or vhd"), "{error}");
    }

    #[test]
    fn a_zero_length_refuses() {
        let error = SaveRequest::parse("/dev/sdz", "raw", 0).expect_err("zero length refuses");
        assert!(error.contains("planned source length is zero"), "{error}");
        assert!(error.contains("/dev/sdz"), "{error}");
    }

    #[test]
    fn a_valid_request_parses_and_trims() {
        let request = SaveRequest::parse(" /dev/sdz ", " VHD ", 4096).expect("it parses");
        assert_eq!(
            request,
            SaveRequest {
                device: "/dev/sdz".to_owned(),
                format: SaveFormat::Vhd,
                length: 4096,
            }
        );
    }

    // -- raw and VHD end to end (through run_save, fixture files) ---------

    #[test]
    fn a_raw_save_of_a_fixture_file_is_byte_identical() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let data = source_bytes(MIB + 17);
        let source = seed_source(dir.path(), "in.img", &data);

        let (outcome, sink, dir) =
            run_to_file(&source, SaveFormat::Raw, data.len() as u64, &Cancel::new());

        assert_eq!(outcome, Outcome::Ok, "{outcome:?}");
        let written = std::fs::read(dir.path().join("out.img")).expect("the destination reads");
        assert_eq!(written, data, "the export is byte-identical");

        // The event stream: the opening log, one progress per chunk
        // (1 MiB budget, so a 1 MiB + 17 byte source is two chunks),
        // then the closing log — all tagged with the "save" step.
        let events = sink.events();
        let progress: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                Event::Progress(progress) => Some(progress.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            progress,
            vec![
                Progress::new("s-save", 0, SAVE_STEP, MIB as u64, Some((MIB + 17) as u64)),
                Progress::new(
                    "s-save",
                    0,
                    SAVE_STEP,
                    (MIB + 17) as u64,
                    Some((MIB + 17) as u64)
                ),
            ]
        );
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Log(line) if line.message.contains("save: opening")
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Log(line) if line.message.contains("save: wrote")
        )));
    }

    #[test]
    fn a_vhd_save_is_bytes_plus_a_footer_that_open_image_accepts() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let data = source_bytes(2 * MIB);
        let source = seed_source(dir.path(), "in.img", &data);
        let dest = dir.path().join("out.vhd");

        let (outcome, _sink, dest) = run_to_file_in(
            dir.path(),
            &source,
            &dest,
            SaveFormat::Vhd,
            data.len() as u64,
            &Cancel::new(),
        );
        assert_eq!(outcome, Outcome::Ok, "{outcome:?}");

        let written = std::fs::read(&dest).expect("the destination reads");
        assert_eq!(written.len(), data.len() + 512, "payload + footer only");
        assert_eq!(&written[..data.len()], &data[..], "payload untouched");
        assert_eq!(
            &written[data.len()..][0..8],
            b"conectix",
            "the footer cookie closes the file"
        );

        // The written image opens as a VHD with the exact source size.
        let image = open_image(&dest).expect("the image validates");
        assert!(matches!(image.kind(), ImageKind::Vhd), "{:?}", image.kind());
        assert_eq!(image.size_bytes(), data.len() as u64);
    }

    // -- cancellation -------------------------------------------------------

    /// A sink that sets the shared cancel flag on the first progress
    /// event: the deterministic mid-stream cancel the export's
    /// per-chunk checks act on.
    struct CancellingSink<'a> {
        cancel: &'a Cancel,
        seen_progress: usize,
        events: Vec<Event>,
    }

    impl ProgressSink for CancellingSink<'_> {
        fn event(&mut self, event: &Event) {
            if matches!(event, Event::Progress(_)) {
                self.seen_progress += 1;
                if self.seen_progress == 1 {
                    self.cancel.set();
                }
            }
            self.events.push(event.clone());
        }
    }

    #[test]
    fn a_mid_stream_cancellation_ends_cancelled_and_leaves_the_partial_file() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let data = source_bytes(3 * MIB);
        let source = seed_source(dir.path(), "in.img", &data);
        let dest = dir.path().join("out.img");

        let cancel = Cancel::new();
        {
            let file = open_output(&dest, false).expect("the destination opens");
            let request = SaveRequest::parse(
                &source.display().to_string(),
                SaveFormat::Raw.as_str(),
                data.len() as u64,
            )
            .expect("the request parses");
            let mut sink = CancellingSink {
                cancel: &cancel,
                seen_progress: 0,
                events: Vec::new(),
            };
            let sysfs = SysfsRoot::new(dir.path().join("no-sysfs"));
            let outcome = run_save_for_test(&request, file, &sysfs, &mut sink, &cancel, "s-save");

            assert_eq!(outcome, Outcome::Cancelled, "{outcome:?}");
            // Exactly one warn log names the partial file's fate.
            assert_eq!(
                sink.events
                    .iter()
                    .filter(|event| matches!(
                        event,
                        Event::Log(line)
                            if line.level == LogLevel::Warn
                                && line.message.contains("partial destination file")
                    ))
                    .count(),
                1,
                "the partial-file sentence is said once: {:#?}",
                sink.events
            );
        }

        // One 1 MiB chunk reached the file before the flag was seen;
        // the file is left exactly as the bytes left it.
        let partial = std::fs::read(&dest).expect("the partial file reads");
        assert_eq!(partial.len(), MIB, "one chunk, nothing more");
        assert_eq!(&partial[..], &data[..MIB], "the partial bytes are real");
    }

    // -- source identity and length re-check -------------------------------

    #[test]
    fn a_symlinked_source_refuses() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let data = source_bytes(64);
        let real = seed_source(dir.path(), "real.img", &data);
        let link = dir.path().join("link.img");
        std::os::unix::fs::symlink(&real, &link).expect("the link creates");

        let (outcome, sink, _dir) =
            run_to_file(&link, SaveFormat::Raw, data.len() as u64, &Cancel::new());
        let Outcome::Refused { message, .. } = outcome else {
            panic!("a symlinked source refuses: {outcome:?}");
        };
        assert!(message.contains("symlink"), "{message}");
        // The link's target is untouched.
        assert_eq!(std::fs::read(&real).expect("the target reads"), data);
        // No save progress ever ran.
        assert!(
            sink.events()
                .iter()
                .all(|event| !matches!(event, Event::Progress(_)))
        );
    }

    #[test]
    fn a_source_that_is_neither_block_device_nor_regular_file_refuses() {
        let dir = tempfile::tempdir().expect("scratch dir");
        // A directory is a non-regular, non-block leaf: the pre-open
        // kind gate refuses it before any open is attempted.
        let (outcome, _sink, _dir) = run_to_file(dir.path(), SaveFormat::Raw, 64, &Cancel::new());
        let Outcome::Refused { message, .. } = outcome else {
            panic!("a directory source refuses: {outcome:?}");
        };
        assert!(
            message.contains("neither a block device nor a regular file"),
            "{message}"
        );
    }

    #[test]
    fn a_fifo_source_refuses_instead_of_parking_the_open() {
        let dir = tempfile::tempdir().expect("scratch dir");
        // A FIFO with no writer: the old code blocked forever in the
        // `O_RDONLY` open, holding the device claim past any `Cancel`.
        // The pre-open kind gate refuses it first — the test finishing
        // at all is the regression proof (no timing assertion; without
        // the fix the suite would stall here). `mkfifo(1)` is a host
        // tool like the `gzip` the pipeline tests already shell out to
        // (see `write.rs`'s `locate_mismatch_never_opens_a_non_regular_path`).
        let fifo = dir.path().join("src.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("the host mkfifo runs");
        assert!(status.success(), "mkfifo creates the node");

        let (outcome, _sink, _dir) = run_to_file(&fifo, SaveFormat::Raw, 64, &Cancel::new());
        let Outcome::Refused { message, .. } = outcome else {
            panic!("a fifo source refuses: {outcome:?}");
        };
        assert!(
            message.contains("neither a block device nor a regular file"),
            "the refusal names the kind rule: {message}"
        );
    }

    #[test]
    fn an_advisory_length_mismatch_refuses_naming_both_counts() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let data = source_bytes(MIB);
        let source = seed_source(dir.path(), "in.img", &data);
        let dest = dir.path().join("out.img");

        let (outcome, _sink, _dest) = run_to_file_in(
            dir.path(),
            &source,
            &dest,
            SaveFormat::Raw,
            data.len() as u64 + 512,
            &Cancel::new(),
        );
        let Outcome::Refused { message, .. } = outcome else {
            panic!("a mismatched length refuses: {outcome:?}");
        };
        assert!(message.contains(&data.len().to_string()), "{message}");
        assert!(
            message.contains(&(data.len() as u64 + 512).to_string()),
            "both counts are named: {message}"
        );
        assert!(message.contains("planned"), "{message}");
        // Nothing was written: the destination is still the empty file
        // `open_output` created.
        assert_eq!(
            std::fs::read(&dest).expect("the destination reads").len(),
            0,
            "no byte moved on a refused request"
        );
    }

    #[test]
    fn production_open_source_and_run_save_refuse_a_regular_file() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let data = source_bytes(4096);
        let secret = seed_source(dir.path(), "shadow-standin", &data);
        let dest = dir.path().join("out.img");
        let sysfs = SysfsRoot::new(dir.path().join("no-sysfs"));

        let err = open_source(&secret.display().to_string(), &sysfs)
            .expect_err("production open_source must refuse regular files");
        assert!(
            err.to_string().contains("not a block device"),
            "unexpected refusal: {err}"
        );

        let file = open_output(&dest, false).expect("the destination opens");
        let request = SaveRequest::parse(
            &secret.display().to_string(),
            SaveFormat::Raw.as_str(),
            data.len() as u64,
        )
        .expect("the request parses");
        let mut sink = VecSink::new();
        let outcome = run_save(&request, file, &sysfs, &mut sink, &Cancel::new(), "s-save");
        let Outcome::Refused { message, .. } = outcome else {
            panic!("production run_save must refuse regular files: {outcome:?}");
        };
        assert!(message.contains("not a block device"), "{message}");
        assert_eq!(
            std::fs::read(&dest).expect("the destination reads").len(),
            0,
            "no byte moved on a refused regular file"
        );
    }
}
