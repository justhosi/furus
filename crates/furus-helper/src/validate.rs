//! Plan loading and validation — the helper's fail-closed gate (S06).
//!
//! Everything between "a plan file exists" and "run_plan may touch a
//! device" lives here, and it is deliberately read-only: nothing in
//! this module writes anywhere (only `inspect` samples the target with
//! plain reads). The rules follow PLAN §6 in the order the helper
//! reports them — cheap schema facts first, node/discovery TOCTOU
//! checks next, step semantics, and finally the **independent safety
//! re-check**: the helper re-assembles the *same* inspection + verdict
//! the unprivileged preview showed, from its own privileges, and
//! refuses on any [`furus_core::safety::Reason`] (PLAN §6 "enforced
//! twice").
//!
//! # Test hooks live in `Env`, never in argv
//!
//! The helper binary accepts **no** `--sysfs-root`/`--mountinfo`/
//! `--swaps`/`--device-file` flags; those exist only in the
//! unprivileged CLI. A root helper must look at the real system, so
//! `main` always builds [`Env::live`]. The `Env` fields exist only so
//! unit tests can inject the same fixtures the CLI tests point at (a
//! synthetic sysfs tree, a mountinfo/`/proc/swaps` fixture file, and —
//! mirroring the CLI's `--device-file` — a regular file the inspection
//! half samples *instead of* the device node, so verdict facts stay
//! fixture-determined without real media).
//!
//! # Reject codes
//!
//! Every refusal carries a stable snake_case code ([`Reject`]); codes
//! are `Reason::code()` strings from the safety layer wherever an
//! enforcement point already exists, otherwise this module's own — all
//! pinned by tests. Front ends key off these, never off messages,
//! which are human sentences.

use std::fs;
use std::io::Read;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use furus_core::hash::Algo;
use furus_core::hash::hash_reader;
use furus_core::planner;
use furus_core::safety::SafetyVerdict;
use furus_core::safety::Target;
use furus_core::safety::judge_with_policy;
use furus_core::text::device_text;
use furus_core::units::human_bytes;
use furus_linux::Device;
use furus_linux::MountTable;
use furus_linux::SysfsRoot;
use furus_linux::mounts::read_swaps;
use furus_linux::sysfs::Filter;
use furus_linux::sysfs::enumerate as enumerate_devices;
use furus_proto::BootloaderMode;
use furus_proto::Event;
use furus_proto::Filesystem;
use furus_proto::ImageKind;
use furus_proto::Layout;
use furus_proto::LogLevel;
use furus_proto::LogLine;
use furus_proto::PLAN_VERSION;
use furus_proto::Plan;
use furus_proto::Progress;
use furus_proto::Scheme;
use furus_proto::Step;
use furus_proto::WriteMode;

use crate::exec::CANCELLED_CODE;
use crate::exec::Cancel;
use crate::progress::ProgressSink;

/// One refusal of one rule: a stable code for the machines, one ASCII
/// sentence for the human. Codes are pinned in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    /// Machine-readable rule id, e.g. `"size_mismatch"`.
    pub code: String,
    /// ASCII-only, user-facing sentence (no jargon, no debug output).
    pub message: String,
}

/// Reject constructor: codes and messages are written once, here, as
/// literal ASCII — [`device_text`] runs as the belt over the suspenders
/// so a future interpolated fragment cannot smuggle bytes in.
fn reject(code: &str, message: impl Into<String>) -> Reject {
    Reject {
        code: device_text(code),
        message: device_text(message.into().as_str()),
    }
}

/// Where the validation's facts come from: a sysfs root for discovery,
/// optional fixture paths for the mount/swap tables, and the
/// CLI-mirroring `--device-file` stand-in (see the module docs).
#[derive(Debug, Clone)]
pub struct Env {
    /// sysfs root plus its udev data directory (`SysfsRoot::new` keeps
    /// a fixture's udev records inside the tree, `"/sys"` keeps
    /// `/run/udev/data`).
    pub sysfs: SysfsRoot,
    /// A `/proc/self/mountinfo`-shaped file, or `None` for the live
    /// one.
    pub mountinfo: Option<PathBuf>,
    /// A `/proc/swaps`-shaped file, or `None` for the live one.
    pub swaps: Option<PathBuf>,
    /// Test-only stand-in for the device node; **the binary never sets
    /// it** — production is always [`Env::live`], whose field is `None`,
    /// so every path-shape rule (`/dev/` prefix, no symlink, block
    /// device mode) is applied to `plan.device.path` itself, and the
    /// safety re-check samples exactly that node (PLAN §6).
    ///
    /// When a unit test sets this field, the check behind it runs
    /// against this file instead of the plan's path: the stand-in plays
    /// the node's role (a regular file, since only the kernel can mint
    /// a block device node in CI) while the graded device (path, name,
    /// size, serial) still comes from the plan and discovery. The seam
    /// therefore only chooses *which file is examined*: it cannot erode
    /// a production rule, because production never takes this branch.
    pub device_file: Option<PathBuf>,
}

impl Env {
    /// The real system — what `main` always uses.
    #[must_use]
    pub fn live() -> Env {
        Env {
            sysfs: SysfsRoot::new("/sys"),
            mountinfo: None,
            swaps: None,
            device_file: None,
        }
    }
}

/// A plan that passed every rule: the plan itself, the discovered
/// device it was judged against, and the [`Target`] the verdict used.
///
/// S06 part 3 wires `plan` and `device` into the run; `target` carries
/// the judged facts for the writing executor (S17) and for the tests,
/// so the S06 build marks it dead until then like the CLI's stubbed
/// exit classes.
#[derive(Debug, Clone)]
pub struct Validated {
    /// The plan, confirm intact, byte-identical to what was loaded.
    pub plan: Plan,
    /// The device the discovery half resolved the plan's path to.
    pub device: Device,
    /// The verdict input the safety re-check judged `Safe`.
    #[allow(dead_code)] // consumed by the S17 writing executor; tests assert on it
    pub target: Target,
}

/// The plan-file read cap (bytes): the plan schema is a small document
/// (one device reference, one image reference, a step list), so
/// anything past 1 MiB is hostile input or the wrong file, and a root
/// process must never buffer it (`--plan /dev/zero` would otherwise
/// grow without bound). The cap is enforced *during* the read, not
/// after it — `fs::read` alone would still OOM on a cap check.
pub const MAX_PLAN_BYTES: usize = 1_048_576; // 1 MiB

/// Load a plan file from disk, refusing anything that is not one.
///
/// I/O and parse failures refuse with separate codes
/// (`"unreadable_plan"` vs `"malformed_plan"`) so a front end can say
/// "path wrong / no permissions" vs "file is rot"; a read hitting the
/// [`MAX_PLAN_BYTES`] ceiling refuses as `"plan_too_large"`. Both
/// messages carry the sanitised path (the plan file path is user
/// input) and stay one ASCII line.
pub fn load(path: &Path) -> Result<Plan, Reject> {
    // The read itself is capped: read (up to) the cap, then probe one
    // more byte — any probe read means the file has content beyond the
    // cap, so it is not a plan.
    let mut file = fs::File::open(path).map_err(|source| {
        reject(
            "unreadable_plan",
            format!("cannot read the plan file {}: {source}", path.display()),
        )
    })?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_PLAN_BYTES as u64)
        .read_to_end(&mut bytes)
        .map_err(|source| {
            reject(
                "unreadable_plan",
                format!("cannot read the plan file {}: {source}", path.display()),
            )
        })?;
    let mut probe = [0u8; 1];
    let overrun = file.read(&mut probe).map_err(|source| {
        reject(
            "unreadable_plan",
            format!("cannot read the plan file {}: {source}", path.display()),
        )
    })? > 0;
    if overrun {
        return Err(reject(
            "plan_too_large",
            format!(
                "the plan file {} is larger than {} - a plan is a small \
                 document; rebuild the plan",
                path.display(),
                human_bytes(MAX_PLAN_BYTES as u64)
            ),
        ));
    }
    serde_json::from_slice::<Plan>(&bytes).map_err(|source| {
        reject(
            "malformed_plan",
            format!(
                "the plan file {} is not a valid plan: {source}",
                path.display()
            ),
        )
    })
}

/// Run every PLAN §6 helper rule against `plan`, in their documented
/// order, returning the validated bundle or the first refusal.
pub fn validate(plan: &Plan, env: &Env) -> Result<Validated, Reject> {
    // 1. Schema version: the whole-schema check; refuse anything this
    //    build does not speak (fail closed, PLAN §2).
    if plan.version != PLAN_VERSION {
        return Err(reject(
            "unsupported_version",
            format!(
                "the plan carries version {}, this build supports version \
                 {PLAN_VERSION} - rebuild the plan",
                plan.version
            ),
        ));
    }

    // 2. Integrity: the confirm hash must be reproducible from the plan
    //    contents. A recompute *error* is a hard failure, never an
    //    acceptance (PLAN §2).
    let recomputed = plan.confirm().map_err(|source| {
        reject(
            "confirm_error",
            format!("the plan integrity hash cannot be recomputed: {source}"),
        )
    })?;
    if recomputed != plan.confirm {
        return Err(reject(
            "confirm_mismatch",
            "the plan failed its integrity check (the confirm hash does not \
             match its contents) - rebuild the plan",
        ));
    }

    // 3. Travel shape: at least one step, and exactly one Finalize, at
    //    the end (the executor treats it as the flushing milestone).
    if plan.steps.is_empty() {
        return Err(reject("invalid_step", "the plan has no steps"));
    }
    if !matches!(plan.steps.last(), Some(Step::Finalize)) {
        return Err(reject(
            "invalid_step",
            "the last step of the plan must be finalize",
        ));
    }
    let finalize_count = plan
        .steps
        .iter()
        .filter(|step| matches!(step, Step::Finalize))
        .count();
    if finalize_count != 1 {
        return Err(reject(
            "invalid_step",
            "the plan must hold exactly one finalize step, moreover at the end",
        ));
    }

    // 4. The device: a real block device node under /dev, resolved on
    //    this system's device list (node facts first: the pre-open
    //    shape check on every path the helper would touch, before any
    //    content is read).
    device_node_checks(&plan.device.path, env.device_file.as_deref())?;
    let devices = collect_candidates(env)?;
    let Some(device) = resolve_device(&devices, &plan.device.path) else {
        return Err(reject(
            "unknown_device",
            format!(
                "device {} is no longer on this system's device list \
                 - replug it and rebuild the plan",
                plan.device.path
            ),
        ));
    };

    // 5. Size: the plan's recorded capacity within one sector of what
    //    discovery reports (the same stick, not another one).
    check_size(plan, &device)?;

    // 6. The image: a regular, non-world-writable file whose size and
    //    SHA-256 are exactly what the plan recorded (the contents
    //    re-read — see `check_image` for the narrow guarantee it
    //    provides and the S17 obligations it leaves). A standalone
    //    plan (slice 7c) carries the empty image placeholder and is
    //    skipped here; `check_image` itself refuses any other plan
    //    whose image path is empty.
    if !planner::standalone_plan(plan) {
        check_image(plan)?;
    }

    // 7. Step semantics: table/format arguments legal for this plan.
    check_steps(plan)?;

    // 8. The independent safety re-check (PLAN §6 enforced twice): the
    //    helper re-assembles the verdict from its own view of the host
    //    and refuses on any reason, fail closed.
    let target = judge_target(plan, env, &device)?;

    Ok(Validated {
        plan: plan.clone(),
        device,
        target,
    })
}

/// Rule 4a: the node the helper would touch must exist as a real block
/// device — never a symlink (which a hostile plan uses to redirect a
/// write), not a regular file, not a character device.
///
/// The `/dev/` prefix is a plan-shape rule and always applies to the
/// plan's own path. The file-type rules apply to the node that would be
/// opened: `plan.device.path` in production (the binary never sets
/// [`Env::device_file`]), or the test stand-in behind the seam — where a
/// regular file stands for the node, because only the kernel can mint a
/// block device node, and the check must stay runnable on CI.
fn device_node_checks(plan_path: &str, stand_in: Option<&Path>) -> Result<(), Reject> {
    if !plan_path.starts_with("/dev/") {
        return Err(reject(
            "not_a_block_device",
            format!("the device path must be under /dev (it says {plan_path})"),
        ));
    }
    let Some(name) = Path::new(plan_path).file_name() else {
        return Err(reject(
            "not_a_block_device",
            format!("the device path {plan_path} does not name a device"),
        ));
    };
    let name = device_text(&name.to_string_lossy());
    let node = stand_in.unwrap_or(Path::new(plan_path));
    let meta = fs::symlink_metadata(node).map_err(|source| {
        reject(
            "not_a_block_device",
            format!("device {name} is not a block device (it cannot be found: {source})"),
        )
    })?;
    // lstat on purpose: a symlink standing in as the device is exactly
    // what this check refuses (PLAN §6 canonicalised node requirement).
    if meta.file_type().is_symlink() {
        return Err(reject(
            "symlink",
            format!("device {name} is a symlink - this helper opens only real device nodes"),
        ));
    }
    if stand_in.is_some() {
        // The stand-in must be a plain file (the role it plays); a
        // directory or anything else would not sample either, so this
        // is fail-closed, not a licence.
        if !meta.is_file() {
            return Err(reject(
                "not_a_block_device",
                format!("device {name} is not a block device"),
            ));
        }
    } else if !meta.file_type().is_block_device() {
        // Production: the write target is opened by path at run time
        // (S17), so the node must genuinely be a block device.
        return Err(reject(
            "not_a_block_device",
            format!("device {name} is not a block device"),
        ));
    }
    Ok(())
}

/// Rule 4b: enumerate the sysfs and keep every candidate. An
/// unreadable `class/block` refuses (`"unreadable"`) — the helper has
/// no business guessing at a device list it cannot honestly read.
fn collect_candidates(env: &Env) -> Result<Vec<Device>, Reject> {
    let devices = enumerate_devices(&env.sysfs).map_err(|source| {
        reject(
            "unreadable",
            format!(
                "cannot read the device list from {}: {source}",
                env.sysfs.root.display()
            ),
        )
    })?;
    // show_all reveals fixed disks as candidates: the *serial gate*
    // (rule 8) still refuses them unless the plan carries the typed
    // confirmation, so nothing here is a write unlock (PLAN §6 rule 4).
    Ok(furus_linux::filter(devices, Filter { show_all: true }))
}

/// Rule 4c: find the enumerated device the plan names — the kernel
/// name and the `/dev/<name>` node path must both match.
fn resolve_device(devices: &[Device], path: &str) -> Option<Device> {
    let name = Path::new(path).file_name()?.to_str()?;
    devices
        .iter()
        .find(|device| device.name == name && device.dev_path == path)
        .cloned()
}

/// Rule 5: the plan's recorded capacity must sit within one sector of
/// the discovered size — the same stick, not a different one swapped
/// in between plan time and run time.
fn check_size(plan: &Plan, device: &Device) -> Result<(), Reject> {
    let Some(plan_size) = plan.device.size_bytes else {
        return Err(reject(
            "size_mismatch",
            "the plan does not record the device size - rebuild the plan",
        ));
    };
    // `sector_size` is never zero (a bogus 0 attribute is rejected when
    // sysfs facts are parsed, defaulting to 512), so the slack test
    // compares against a real number.
    let sector = u64::from(device.sector_size);
    if plan_size.abs_diff(device.size_bytes) > sector {
        return Err(reject(
            "size_mismatch",
            format!(
                "device {} is {} now but the plan expects {} - the stick \
                 changed? rebuild the plan",
                device_text(&plan.device.path),
                human_bytes(device.size_bytes),
                human_bytes(plan_size)
            ),
        ));
    }
    Ok(())
}

/// Open the image for reading with `O_NOFOLLOW`, so a symlink swap at
/// the plan path fails at the kernel boundary instead of silently
/// redirecting the read. Used by both the fast check and the digest
/// phase: neither ever follows a link.
fn open_image(path: &Path) -> Result<fs::File, Reject> {
    let displayed = device_text(&path.display().to_string());
    let file = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|source| {
        reject(
            "image_unreadable",
            format!("image {displayed} cannot be read ({source}) - rebuild the plan"),
        )
    })?;
    Ok(file.into())
}

/// Rule 6's fast half: image existence, regularity, world-writable bit
/// and recorded size — metadata only, so validation stays off the
/// multi-gigabyte read path. The digest half lives in
/// [`verify_image_digest`], which the two entry points run as a
/// separate, cancellable, streamed phase after the session exists.
///
/// # What this narrows, and what it does not
///
/// The image is opened once with `O_NOFOLLOW` and every fast fact
/// (regularity, mode, size) comes from that fd via `fstat`; a symlink
/// planted between the plan and the check is refused by the kernel at
/// open time, so the path can no longer be swapped for a link and
/// pass the checks. The digest half opens with the same helper and
/// hashes that fd, so neither phase follows a symlink. The bytes of a
/// *regular* file can still change between the digest and S17's write
/// (PLAN §6's "image passed as an open fd" is not implemented); the
/// device node is likewise re-checked by `lstat`, not held.
fn check_image(plan: &Plan) -> Result<(), Reject> {
    // The empty image placeholder is legal only for a standalone plan
    // (slice 7c), which the caller skips outright — so an empty path
    // reaching this gate belongs to a plan whose bootloader transfers
    // an image, and it is refused with a clear message instead of an
    // empty-named open failure.
    if plan.image.path.is_empty() {
        return Err(reject(
            "invalid_step",
            "the plan carries no image reference; this bootloader transfers an \
             image - rebuild the plan",
        ));
    }
    let path = Path::new(&plan.image.path);
    let displayed = device_text(&plan.image.path);
    let file = open_image(path)?;
    let meta = file.metadata().map_err(|source| {
        reject(
            "image_unreadable",
            format!("image {displayed} cannot be read ({source}) - rebuild the plan"),
        )
    })?;
    if !meta.is_file() {
        return Err(reject(
            "image_not_regular",
            format!("image {displayed} is not a regular file"),
        ));
    }
    if (meta.permissions().mode() & 0o002) != 0 {
        return Err(reject(
            "image_world_writable",
            format!(
                "image {displayed} is writable by everyone - tighten its \
                 permissions and rebuild the plan"
            ),
        ));
    }
    if meta.len() != plan.image.size_bytes {
        return Err(reject(
            "image_changed",
            format!(
                "image {displayed} changed size since the plan was built \
                 ({} now, {} recorded) - rebuild the plan",
                human_bytes(meta.len()),
                human_bytes(plan.image.size_bytes)
            ),
        ));
    }
    Ok(())
}

/// Rule 6's digest half, split out of fast validation (S35.3): stream
/// SHA-256 over the whole image, reporting cancellable progress, and
/// refuse before any unmount or device write if the bytes no longer
/// match the plan.
///
/// The first event is an `Info` log emitted *before* the first read, so
/// pkexec/D-Bus sees activity immediately instead of timing out over a
/// 10-25 s silent hash. Progress events are throttled to percent
/// changes (one per 1% at most) plus one terminal 100% update; `op` is
/// the fixed tag `"verify_image"` and `step` is 0 because this phase
/// precedes the plan's step loop. A cancellation or a rejection still
/// leaves the caller to emit the run's single terminal `Done`.
/// The `Read` seam that keeps `hash_reader` cancellable and chatty
/// while hashing an already-open fd. A cancelled reader yields EOF;
/// [`verify_image_digest`] checks the flag again and maps that to the
/// same cancellation code as the old path-based helper.
struct ProgressReader<'a> {
    file: &'a fs::File,
    cancelled: &'a AtomicBool,
    done: u64,
    total: u64,
    progress: &'a mut dyn FnMut(u64, u64),
}

impl Read for ProgressReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancelled.load(Ordering::Acquire) {
            return Ok(0);
        }
        let n = self.file.read(buf)?;
        self.done += n as u64;
        (self.progress)(self.done, self.total);
        Ok(n)
    }
}

pub fn verify_image_digest(
    plan: &Plan,
    sink: &mut dyn ProgressSink,
    session: &str,
    cancel: &Cancel,
) -> Result<(), Reject> {
    // Standalone media (slice 7c) carries no image to verify: the plan's
    // empty image placeholder is skipped here exactly as in `check_image`,
    // so no "Verifying image SHA-256..." log or progress is emitted
    // either — the run proceeds to its steps.
    if planner::standalone_plan(plan) {
        return Ok(());
    }
    // Before any read: a transport-visible sign of life (static ASCII).
    sink.event(&Event::Log(LogLine {
        session: session.to_string(),
        level: LogLevel::Info,
        message: "Verifying image SHA-256...".to_string(),
    }));

    let path = Path::new(&plan.image.path);
    let displayed = device_text(&plan.image.path);
    // The same O_NOFOLLOW open as the fast check: the digest hashes the
    // fd, never a path that a symlink swap could redirect.
    let file = open_image(path)?;
    let total = file.metadata().map_err(|source| {
        reject(
            "image_unreadable",
            format!("image {displayed} cannot be read ({source}) - rebuild the plan"),
        )
    })?;
    let total = total.len();
    let mut last_percent: Option<u8> = None;
    let hashed = {
        let mut reader = ProgressReader {
            file: &file,
            cancelled: cancel.flag(),
            done: 0,
            total,
            progress: &mut |done, total| {
                let progress = Progress::new(session, 0, "verify_image", done, Some(total));
                if last_percent != progress.percent {
                    last_percent = progress.percent;
                    sink.event(&Event::Progress(progress));
                }
            },
        };
        hash_reader(Algo::Sha256, &mut reader)
    };

    if cancel.is_set() {
        return Err(reject(
            CANCELLED_CODE,
            "image verification cancelled - no changes were made",
        ));
    }
    match hashed {
        Ok(sha256) => {
            if sha256 != plan.image.sha256 {
                return Err(reject(
                    "image_changed",
                    format!(
                        "image {displayed} changed since the plan was built (its \
                         SHA-256 no longer matches) - rebuild the plan"
                    ),
                ));
            }
            // Guarantee a terminal 100% milestone: the last chunk
            // usually reported it already (an empty file reports no
            // chunk at all), so only emit when no percent reached 100.
            if last_percent != Some(100) {
                sink.event(&Event::Progress(Progress::new(
                    session,
                    0,
                    "verify_image",
                    plan.image.size_bytes,
                    Some(plan.image.size_bytes),
                )));
            }
            Ok(())
        }
        Err(source) => Err(reject(
            "image_unreadable",
            format!("image {displayed} cannot be read ({source}) - rebuild the plan"),
        )),
    }
}

/// Check the user's MS-DOS directory before the bootloader may read
/// from it. This extends the existing pairing rules in [`check_steps`]
/// with the path shape the executor assumes: an absolute path (no
/// dependence on the helper's working directory), no `..` component
/// (no climbing out of the chosen tree), and no symlink anywhere in
/// the existing ancestor chain (no redirecting the read behind the
/// check). Every refusal is fail closed with the repo's `invalid_step`
/// code; nothing is canonicalised, so nothing can be resolved through
/// a link to look safe.
fn check_msdos_dir(dir: &Path) -> Result<(), Reject> {
    if !dir.is_absolute() {
        return Err(reject(
            "invalid_step",
            "--msdos-dir must be an absolute path - rebuild the plan",
        ));
    }
    let mut prefix = PathBuf::new();
    for component in dir.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => prefix.push(component.as_os_str()),
            Component::CurDir => continue,
            Component::Normal(name) => prefix.push(name),
            Component::ParentDir => {
                return Err(reject(
                    "invalid_step",
                    "--msdos-dir must not contain '..' - rebuild the plan",
                ));
            }
        }
        if let Ok(meta) = fs::symlink_metadata(&prefix)
            && meta.file_type().is_symlink()
        {
            return Err(reject(
                "invalid_step",
                format!(
                    "--msdos-dir {} passes through a symlink at {} - rebuild the plan",
                    device_text(&dir.display().to_string()),
                    prefix.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Rule 7: step arguments must be legal for this plan's options and
/// image kind; one readable message per rule, step numbers 1-based.
fn check_steps(plan: &Plan) -> Result<(), Reject> {
    // S37: Windows User Experience choices are a pre-flight gate — a
    // hand-built plan with an unsafe account name or locale is refused
    // with a stable code before any step is interpreted (and long before
    // the executor touches the device). An all-default customization is
    // inert, so it never enters this gate.
    if let Some(wue) = plan
        .options
        .windows_customization
        .as_ref()
        .filter(|wue| !wue.is_empty())
    {
        if let Some(ref username) = wue.local_account_username
            && let Err(error) = furus_core::windows::wue::validate_username(username)
        {
            return Err(reject(
                "invalid_username",
                format!("{error} - rebuild the plan"),
            ));
        }
        if let Some(ref locale) = wue.regional_locale
            && let Err(error) = furus_core::windows::wue::validate_locale_tag(locale)
        {
            return Err(reject(
                "invalid_locale",
                format!("{error} - rebuild the plan"),
            ));
        }
        // S40: the answer file's `<TimeZone>` element. The code stays
        // the generic `invalid_step` (the value is a step argument, not
        // an account or locale), while the message carries the
        // validator's own wording.
        if let Some(ref tz) = wue.time_zone
            && let Err(error) = furus_core::windows::wue::validate_windows_timezone(tz)
        {
            return Err(reject(
                "invalid_step",
                format!("{error} - rebuild the plan"),
            ));
        }
    }
    // The MS-DOS directory rides in the plan options for the `msdos`
    // bootloader only: an `msdos` plan without it, or any other plan
    // carrying it, is refused with the planner's own wording, so a
    // hand-built plan cannot slip past the CLI gate. An empty string
    // counts as absent, mirroring the planner.
    let msdos_dir = plan
        .options
        .msdos_dir
        .as_deref()
        .filter(|dir| !dir.is_empty());
    let msdos_plan = plan
        .steps
        .iter()
        .any(|step| matches!(step, Step::Bootloader { mode } if *mode == BootloaderMode::MsDos));
    if msdos_plan && msdos_dir.is_none() {
        return Err(reject(
            "invalid_step",
            "MS-DOS needs --msdos-dir with the user's IO.SYS, MSDOS.SYS and COMMAND.COM",
        ));
    }
    if !msdos_plan && msdos_dir.is_some() {
        return Err(reject(
            "invalid_step",
            "--msdos-dir only applies to --bootloader msdos",
        ));
    }
    // A hand-built plan can name any text it likes here; the executor
    // will read system files from that path as root, so apply the same
    // shape rules the CLI caller is expected to honour.
    if let Some(dir) = msdos_dir {
        check_msdos_dir(Path::new(dir))?;
    }
    // An `msdos` plan carries no transfer step by construction: the
    // installer must place `IO.SYS` as the first root entry of the
    // fresh volume, so a hand-built plan smuggling one in would leave
    // it not first. Refused before the per-step walk.
    if msdos_plan
        && plan
            .steps
            .iter()
            .any(|step| matches!(step, Step::Write { .. }))
    {
        return Err(reject(
            "invalid_step",
            "an msdos plan must not carry a write step (IO.SYS must be the first root entry) - rebuild the plan",
        ));
    }
    // A `windows` plan formats the data partition NTFS whatever
    // `--filesystem` says and stamps the Windows To Go layout (see the
    // planner): a hand-built plan pairing the bootloader with any other
    // mkfs filesystem or mkpart layout is refused with the planner's
    // own shape, mirroring the UefiNtfs layout arm below.
    let windows_plan = plan
        .steps
        .iter()
        .any(|step| matches!(step, Step::Bootloader { mode } if *mode == BootloaderMode::Windows));
    if windows_plan {
        let mkfs_ntfs = plan.steps.iter().any(
            |step| matches!(step, Step::Mkfs { filesystem, .. } if *filesystem == Filesystem::Ntfs),
        );
        let mkpart_wtg = plan.steps.iter().any(
            |step| matches!(step, Step::Mkpart { layout, .. } if *layout == Layout::WindowsToGo),
        );
        if !mkfs_ntfs || !mkpart_wtg {
            return Err(reject(
                "invalid_step",
                "Windows needs an NTFS data partition in the Windows To Go layout; rebuild the plan with --bootloader windows and --filesystem ntfs",
            ));
        }
    }
    // S40: a WIM edition index only applies to a `windows` (Windows To
    // Go) plan and must be 1-based, because image indices start at 1.
    // A hand-built plan pairing the index with any other bootloader —
    // or index 0 — is refused so it cannot slip past the CLI gate. The
    // message shares the CLI's prefix but omits the CLI-only
    // `(see furus analyze)` hint, because this rejection also reaches
    // GUI callers. `windows_plan` is the bootloader-step
    // check the block above runs.
    if let Some(index) = plan.options.wim_image_index {
        if index == 0 {
            return Err(reject("invalid_step", "image indices start at 1"));
        }
        if !windows_plan {
            return Err(reject(
                "invalid_step",
                "--win-image-index only applies to --bootloader windows",
            ));
        }
    }
    for (index, step) in plan.steps.iter().enumerate() {
        let number = index + 1;
        match step {
            Step::Mkpart { layout, .. }
                if *layout == Layout::UefiNtfs
                    && plan.options.filesystem != Filesystem::Ntfs
                    && plan.options.filesystem != Filesystem::Exfat =>
            {
                // The shim boots an NTFS or exFAT data partition the
                // image tree populates: any other filesystem is refused
                // with the planner's own wording, so a hand-built plan
                // cannot slip past the CLI gate.
                return Err(reject(
                    "invalid_step",
                    "UEFI:NTFS needs an NTFS or exFAT data partition; choose --filesystem ntfs or exfat",
                ));
            }
            Step::Mklabel { scheme } | Step::Mkpart { scheme, .. } => {
                if *scheme != plan.options.scheme {
                    return Err(reject(
                        "invalid_step",
                        format!(
                            "step {number} builds a {} table but the plan \
                             selected {} - rebuild the plan",
                            scheme_tag(scheme),
                            scheme_tag(&plan.options.scheme)
                        ),
                    ));
                }
            }
            Step::Mkfs {
                filesystem,
                label,
                cluster_bytes,
                ..
            } => {
                // Defence in depth: the CLI pre-flight pairs these, but
                // a hand-built plan must not be able to format a volume
                // with a filesystem other than the one its options
                // (and the rest of the step semantics) describe.
                if *filesystem != plan.options.filesystem {
                    return Err(reject(
                        "invalid_step",
                        format!(
                            "step {number} formats a {filesystem:?} volume but the plan \
                             selected {:?} - rebuild the plan",
                            plan.options.filesystem
                        ),
                    ));
                }
                if let Some(label) = label.as_deref()
                    && let Err(err) =
                        furus_core::fs::label::validate_label(label, filesystem.clone())
                {
                    return Err(reject("invalid_label", err.to_string()));
                }
                if let Some(cluster) = cluster_bytes
                    && !cluster_ok(*cluster)
                {
                    return Err(reject(
                        "invalid_step",
                        format!(
                            "step {number} has a cluster size of {cluster} \
                             bytes (only power-of-two sizes from 512 bytes \
                             to 1 MiB) - rebuild the plan"
                        ),
                    ));
                }
            }
            Step::Write { mode } => {
                // `dd` streams sector images; a structured container
                // reaches the device through a copier instead, so an
                // impossible pairing is refused before any byte moves.
                let dd = *mode == WriteMode::Dd;
                let streamable = matches!(plan.image.kind, ImageKind::Iso | ImageKind::Raw);
                if dd && !streamable {
                    return Err(reject(
                        "invalid_step",
                        format!(
                            "step {number} streams a {} image directly, but \
                             that kind is written by copying - rebuild the \
                             plan",
                            plan.image.kind
                        ),
                    ));
                }
            }
            Step::Bootloader { mode }
                if (*mode == BootloaderMode::Freedos
                    || *mode == BootloaderMode::Kolibri
                    || *mode == BootloaderMode::MsDos)
                    && plan.options.filesystem != Filesystem::Fat32 =>
            {
                // The three installers write a FAT32 volume: any other
                // filesystem is refused with the planner's own wording,
                // so a hand-built plan cannot slip past the CLI gate.
                let message = if *mode == BootloaderMode::Freedos {
                    "FreeDOS needs a FAT32 data partition; choose --filesystem fat32"
                } else if *mode == BootloaderMode::MsDos {
                    "MS-DOS needs a FAT32 data partition; choose --filesystem fat32"
                } else {
                    "KolibriOS needs a FAT32 data partition; choose --filesystem fat32"
                };
                return Err(reject("invalid_step", message));
            }
            Step::Bootloader { mode }
                if (*mode == BootloaderMode::Grub2 || *mode == BootloaderMode::Grub4dos)
                    && plan.options.scheme == Scheme::Gpt =>
            {
                // Both installers write BIOS boot code into the
                // post-MBR gap and preserve the MBR table bytes a GPT
                // disk uses for its protective MBR: refuse with the
                // planner's own wording, so a hand-built plan cannot
                // slip past the CLI gate and corrupt the layout.
                let name = if *mode == BootloaderMode::Grub2 {
                    "grub2"
                } else {
                    "grub4dos"
                };
                return Err(reject(
                    "invalid_step",
                    format!(
                        "{name} writes BIOS boot code into the post-MBR gap and preserves the MBR partition table at bytes 446..510, which a GPT disk holds as its protective MBR; choose --scheme mbr or the UEFI path instead"
                    ),
                ));
            }
            Step::Bootloader { .. } | Step::Wipe | Step::Finalize => {}
        }
    }
    Ok(())
}

/// Rule 8: the independent safety re-check for fast validation. Mount/
/// swap tables come from the `Env` fixture paths or their live `/proc`
/// paths; the auto-unmount policy (`allow_auto_unmount = true`) lets an
/// ordinary mount on removable media through because the caller owns the
/// unmount step (S35.2b). Every other reason stays unconditional.
fn judge_target(plan: &Plan, env: &Env, device: &Device) -> Result<Target, Reject> {
    judge_target_impl(plan, env, device, true)
}

/// The strict post-unmount re-check (S35.2b). Both entry points call this
/// after the host unmount and *before* entering the private mount
/// namespace: it re-reads mountinfo from `env` (`None` means the live
/// `/proc/self/mountinfo`) and judges with the strict policy, so a device
/// still mounted — the unmount failed, or something remounted it — is a
/// clean [`Reject`] carrying the reason's own code (`"mounted"`, ...).
/// The validated device (path/name/serial) is reused unchanged; only the
/// mount view is fresh.
pub fn recheck_strict(validated: &Validated, env: &Env) -> Result<(), Reject> {
    judge_target_impl(&validated.plan, env, &validated.device, false).map(|_| ())
}

/// One independent safety re-check, parameterised by the caller's mount
/// policy. [`judge_target`] passes `true` for fast validation;
/// [`recheck_strict`] passes `false` for the strict `judge` verdict.
fn judge_target_impl(
    plan: &Plan,
    env: &Env,
    device: &Device,
    allow_auto_unmount: bool,
) -> Result<Target, Reject> {
    let mount_table = MountTable::read(env.mountinfo.as_deref()).map_err(|source| {
        reject(
            "unreadable",
            format!("the mount table cannot be read: {source}"),
        )
    })?;
    let swaps = read_swaps(env.swaps.as_deref()).map_err(|source| {
        reject(
            "unreadable",
            format!("the swap table cannot be read: {source}"),
        )
    })?;
    // The CLI hook mirror: sample a stand-in *file* when `Env` says so
    // (unit fixtures); the graded device facts themselves stay put.
    let sampled = match &env.device_file {
        Some(file) => {
            let mut sampled = device.clone();
            sampled.dev_path = file.display().to_string();
            sampled
        }
        None => device.clone(),
    };
    let inspected = furus_linux::inspect(
        &env.sysfs,
        &sampled,
        &furus_linux::inspect::Options {
            mount_table: &mount_table,
            swaps: &swaps,
            image_bytes: Some(plan.image.size_bytes),
            allow_fixed: plan.options.show_all,
            confirmed_serial: plan.options.confirmed_serial.as_deref(),
        },
    );
    match judge_with_policy(&inspected.target, allow_auto_unmount) {
        SafetyVerdict::Safe => Ok(inspected.target),
        SafetyVerdict::Refuse(reason) => Err(reject(reason.code(), reason.to_string())),
    }
}

/// The displays of a [`Scheme`], equal to its serde JSON tags (pinned
/// by tests so a `rename_all` change cannot drift the messages).
fn scheme_tag(scheme: &Scheme) -> &'static str {
    match scheme {
        Scheme::Mbr => "mbr",
        Scheme::Gpt => "gpt",
    }
}

/// Cluster size rule: a power of two in `512..=1048576` bytes.
fn cluster_ok(cluster: u32) -> bool {
    cluster.is_power_of_two() && (512..=1_048_576).contains(&cluster)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::path::PathBuf;

    use furus_core::hash::hash_file;
    use furus_core::partition::MBR_SIGNATURE;
    use furus_linux::SysfsRoot;
    use furus_proto::BootloaderMode;
    use furus_proto::DeviceRef;
    use furus_proto::Event;
    use furus_proto::Filesystem;
    use furus_proto::ImageKind;
    use furus_proto::ImageRef;
    use furus_proto::LogLevel;
    use furus_proto::Options;
    use furus_proto::PLAN_VERSION;
    use furus_proto::Plan;
    use furus_proto::Scheme;
    use furus_proto::Step;
    use furus_proto::Target as Firmware;
    use furus_proto::WindowsCustomization;
    use furus_proto::WriteMode;

    use super::Env;
    use super::MAX_PLAN_BYTES;
    use super::Validated;
    use super::load;
    use super::scheme_tag;
    use super::validate;
    use super::verify_image_digest;
    use crate::exec::CANCELLED_CODE;
    use crate::exec::Cancel;
    use crate::progress::VecSink;

    // ----------------------------------------------------------------------
    // Fixtures: synthetic sysfs tree + sparse scratch images, mirroring
    // the style of furus-linux/src/inspect.rs tests byte-for-byte where
    // the same facts are seeded (`class/block/<name>` sibling links,
    // `partition` attributes, `size` in 512-byte units). No test scans
    // `/dev` or touches live state: the device node role is played by
    // `Env.device_file` (the documented test-only stand-in).
    // ----------------------------------------------------------------------

    /// The device-tree chain every seeded stick links in at.
    const STICK_CHAIN: &str = "devices/pci/usb1/1-2/1-2:1.0/host1/target1:0:0/6:0:0:0";
    /// The whole disk's kernel name (and the plan's `/dev/<name>`).
    const NAME: &str = "sdb";
    const DISK_DEVNUM: &str = "8:16";
    const PART_DEVNUM: &str = "8:17";
    /// sysfs `size` is in 512-byte units regardless of media geometry.
    const SECTOR: u64 = 512;
    const STICK_UNITS: u64 = 8192; // 4 MiB of synthetic stick
    const STICK_BYTES: u64 = STICK_UNITS * SECTOR;
    /// The image the samples describe: 1.5 MiB, well inside the stick.
    const IMAGE_LEN: u64 = 1_572_864;
    /// The stick fixture's serial (rides into show-all tests).
    const SERIAL: &str = "SER123";

    struct Fixture {
        _scratch: tempfile::TempDir,
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let scratch = tempfile::tempdir().expect("scratch dir");
            let root = scratch.path().to_path_buf();
            Self {
                _scratch: scratch,
                root,
            }
        }

        fn write_text(&self, rel: &str, content: &str) -> PathBuf {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("fixture parent directories");
            }
            fs::write(&path, content).unwrap_or_else(|err| panic!("seed {rel}: {err}"));
            path
        }

        fn mkdir(&self, rel: &str) {
            fs::create_dir_all(self.root.join(rel))
                .unwrap_or_else(|err| panic!("mkdir {rel}: {err}"));
        }

        fn symlink(&self, target: &Path, link: &str) {
            if let Some(parent) = self.root.join(link).parent() {
                fs::create_dir_all(parent).unwrap_or_else(|err| panic!("link dirs: {err}"));
            }
            let link_path = self.root.join(link);
            // Re-seeding is legal in loops: a previous link of the same
            // name is replaced, a real file is never clobbered.
            if let Ok(meta) = std::fs::symlink_metadata(&link_path) {
                assert!(
                    meta.file_type().is_symlink(),
                    "refusing to overwrite a real file at {link}"
                );
                std::fs::remove_file(&link_path)
                    .unwrap_or_else(|err| panic!("drop stale link {link}: {err}"));
            }
            std::os::unix::fs::symlink(target, &link_path)
                .unwrap_or_else(|err| panic!("link {link}: {err}"));
        }

        /// A sparse stand-in or image file: `len` zero bytes on disk.
        fn sparse(&self, rel: &str, len: u64) -> PathBuf {
            let path = self.root.join(rel);
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .unwrap_or_else(|err| panic!("sparse {rel}: {err}"));
            file.set_len(len)
                .unwrap_or_else(|err| panic!("length {rel}: {err}"));
            path
        }

        /// Stamp `bytes` at `offset` of a sparse file.
        fn patch(&self, path: &Path, offset: u64, bytes: &[u8]) {
            use std::io::Seek as _;
            use std::io::SeekFrom;
            use std::io::Write as _;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap_or_else(|err| panic!("open {:?}: {err}", path));
            file.seek(SeekFrom::Start(offset))
                .expect("seek within the scratch file");
            file.write_all(bytes)
                .unwrap_or_else(|err| panic!("patch {:?}: {err}", path));
        }

        /// Seed the synthetic stick exactly like live sysfs: the S04
        /// chain (`devices/<chain>/block/<name>`), device identity on
        /// the four-up USB node, and class/block sibling links whose
        /// partitions carry the `partition` attribute.
        fn seed_stick(&self, removable: bool) {
            let real = format!("{STICK_CHAIN}/block/{NAME}");
            self.write_text(&format!("{real}/size"), &STICK_UNITS.to_string());
            self.write_text(
                &format!("{real}/removable"),
                if removable { "1" } else { "0" },
            );
            self.write_text(&format!("{real}/ro"), "0");
            self.write_text(&format!("{real}/dev"), DISK_DEVNUM);
            self.write_text(&format!("{STICK_CHAIN}/vendor"), "SanDisk");
            self.write_text(&format!("{STICK_CHAIN}/model"), "Test Stick");
            self.write_text(&format!("{STICK_CHAIN}/serial"), SERIAL);
            let part = format!("{real}/{NAME}1");
            self.write_text(&format!("{part}/size"), "6144");
            self.write_text(&format!("{part}/dev"), PART_DEVNUM);
            self.write_text(&format!("{part}/partition"), "1");

            self.symlink(&self.root.join(STICK_CHAIN), &format!("{real}/device"));
            self.symlink(&self.root.join(&real), &format!("class/block/{NAME}"));
            self.symlink(&self.root.join(&part), &format!("class/block/{NAME}1"));
        }

        /// A mountinfo file carrying one extra foreign line (never the
        /// fixture's own devnums, so the seeded stick is unmounted).
        fn foreign_mountinfo(&self) -> PathBuf {
            self.write_text(
                "mountinfo.tsv",
                "1 0 252:0 / / rw,relatime - ext4 /dev/simroot rw\n",
            )
        }

        /// One mountinfo line in the kernel's own five-part shape.
        fn mount_line(majmin: &str, mountpoint: &str) -> String {
            format!("2 1 {majmin} / {mountpoint} rw,relatime - vfat /dev/{majmin} rw")
        }

        /// A `/proc/swaps` file with the header row and nothing on it.
        fn empty_swaps(&self) -> PathBuf {
            self.write_text("swaps.tsv", "Filename Type Size Used Priority\n")
        }

        fn swaps(&self, rows: &str) -> PathBuf {
            self.write_text("swaps.tsv", rows)
        }

        /// The full test window for `validate`: fixture sysfs, fixture
        /// tables and (unless explicitly production-mode) the regular
        /// file stand-in that plays the device node.
        fn env(&self, stand_in: Option<&Path>) -> Env {
            Env {
                sysfs: SysfsRoot::new(self.root.clone()),
                mountinfo: Some(self.foreign_mountinfo()),
                swaps: Some(self.empty_swaps()),
                device_file: stand_in.map(Path::to_path_buf),
            }
        }

        /// A plan-shaped file (the canonical happy-path steps of the
        /// provisional CLI plan) for the seeded stick.
        fn plan_for(&self, image: &Path, image_len: u64, sha: &str) -> Plan {
            Plan {
                version: PLAN_VERSION,
                created_by: "furus-helper tests".to_string(),
                device: DeviceRef {
                    path: format!("/dev/{NAME}"),
                    block_device: true,
                    size_bytes: Some(STICK_BYTES),
                    serial: Some(SERIAL.to_string()),
                    model: Some("Test Stick".to_string()),
                    sysfs: Some(format!("/sys/class/block/{NAME}")),
                },
                image: ImageRef {
                    path: image.display().to_string(),
                    size_bytes: image_len,
                    sha256: sha.to_string(),
                    kind: ImageKind::Raw,
                },
                options: Options {
                    scheme: Scheme::Mbr,
                    target: Firmware::Uefi,
                    filesystem: Filesystem::Fat32,
                    label: Some("FURUS".to_string()),
                    cluster_bytes: Some(32768),
                    quick_format: true,
                    bad_blocks: false,
                    verify: false,
                    persistence: false,
                    show_all: false,
                    confirmed_serial: None,
                    msdos_dir: None,
                    windows_customization: None,
                    wim_image_index: None,
                    runtime_validation: false,
                    extended_label: false,
                },
                steps: vec![
                    Step::Wipe,
                    Step::Mklabel {
                        scheme: Scheme::Mbr,
                    },
                    Step::Mkpart {
                        scheme: Scheme::Mbr,
                        layout: furus_proto::Layout::Single,
                    },
                    Step::Mkfs {
                        filesystem: Filesystem::Fat32,
                        label: Some("FURUS".to_string()),
                        cluster_bytes: Some(32768),
                        quick: true,
                    },
                    Step::Write {
                        mode: WriteMode::Dd,
                    },
                    Step::Bootloader {
                        mode: BootloaderMode::Auto,
                    },
                    Step::Finalize,
                ],
                confirm: String::new(),
            }
        }

        /// Sparse image of `len` zero bytes plus its SHA-256.
        fn image(&self, rel: &str, len: u64) -> (PathBuf, String) {
            let path = self.sparse(rel, len);
            let sha = hash_file(&path).expect("image hashes");
            (path, sha)
        }

        /// The canonical good case: clean removable stick, blank device
        /// bytes, an image the plan describes exactly.
        fn good(&self, removable: bool) -> (Plan, Env, PathBuf) {
            self.seed_stick(removable);
            let device = self.sparse("device.img", STICK_BYTES);
            let (image, sha) = self.image("image.img", IMAGE_LEN);
            let plan = signed(self.plan_for(&image, IMAGE_LEN, &sha));
            let env = self.env(Some(&device));
            (plan, env, device)
        }
    }

    /// A plan whose confirm hash is freshly recomputed from its own
    /// contents (the CLI's contract).
    fn signed(mut plan: Plan) -> Plan {
        plan.confirm = plan
            .confirm()
            .expect("tests build JSON-native plans that always serialise");
        plan
    }

    //"#[must_use]"-style: every refusal test asserts through this.
    fn refused_code(tested: Result<Validated, super::Reject>) -> String {
        match tested {
            Ok(_) => panic!("expected a refusal, got acceptance"),
            Err(reject) => reject.code,
        }
    }

    fn refused_message(tested: Result<Validated, super::Reject>) -> String {
        match tested {
            Ok(_) => panic!("expected a refusal, got acceptance"),
            Err(reject) => reject.message,
        }
    }

    // ----------------------------------------------------------------------
    // The good path
    // ----------------------------------------------------------------------

    #[test]
    fn good_plan_is_accepted() {
        let fixture = Fixture::new();
        let (plan, env, _device) = fixture.good(true);
        let validated = validate(&plan, &env).expect("a good plan is accepted");

        assert_eq!(validated.plan, plan, "the plan rides unmodified");
        assert_eq!(validated.device.name, NAME);
        assert_eq!(validated.device.size_bytes, STICK_BYTES);
        assert_eq!(validated.device.serial.as_deref(), Some(SERIAL));
        assert_eq!(validated.target.name, NAME);
        assert_eq!(validated.target.size_bytes, STICK_BYTES);
        // The stand-in redirected only the sampling: the graded device
        // keeps the plan's /dev path while the target records the file
        // that was actually read.
        assert_eq!(validated.target.dev_path, _device.display().to_string());
        assert!(validated.target.mounted_at.is_none());
        assert!(validated.target.holders.is_empty());
    }

    #[test]
    fn validate_is_deterministic() {
        // Running the rules twice over the same fixtures must agree
        // (no hidden state, no tidy order dependence).
        let fixture = Fixture::new();
        let (plan, env, _device) = fixture.good(true);
        let first = validate(&plan, &env).expect("accepted");
        let second = validate(&plan, &env).expect("accepted");
        assert_eq!(first.device, second.device);
        assert_eq!(first.target.serial, second.target.serial);
    }

    // ----------------------------------------------------------------------
    // Slice 7c: standalone (image-less) plans
    // ----------------------------------------------------------------------

    /// Re-sign a good plan as standalone media: the image reference
    /// becomes the empty placeholder the front ends seal for
    /// `Options::no_image` plans, the write step disappears (nothing
    /// reads an image that was never supplied) and the bootloader step
    /// carries the requested standalone mode. The `msdos` mode needs
    /// the plan's `msdos_dir` too (rule 7 pairs the two), seeded from a
    /// real fixture folder when asked.
    fn with_standalone(
        fixture: &Fixture,
        mode: BootloaderMode,
        msdos_dir: Option<&Path>,
    ) -> (Plan, Env, PathBuf) {
        let (mut plan, env, device) = fixture.good(true);
        plan.image = ImageRef {
            path: String::new(),
            size_bytes: 0,
            sha256: String::new(),
            kind: ImageKind::Unknown,
        };
        plan.steps = vec![
            Step::Wipe,
            Step::Mklabel {
                scheme: Scheme::Mbr,
            },
            Step::Mkpart {
                scheme: Scheme::Mbr,
                layout: furus_proto::Layout::Single,
            },
            Step::Mkfs {
                filesystem: Filesystem::Fat32,
                label: Some("FURUS".to_string()),
                cluster_bytes: Some(32768),
                quick: true,
            },
            Step::Bootloader { mode },
            Step::Finalize,
        ];
        plan.options.msdos_dir = msdos_dir.map(|dir| dir.display().to_string());
        (signed(plan), env, device)
    }

    #[test]
    fn a_standalone_non_bootable_plan_passes_validation() {
        // Slice 7c: the empty image placeholder is legal for the
        // image-less bootloaders — the image gate (rule 6) is skipped,
        // every other rule (travel shape, device, size, safety verdict)
        // still runs on the same seeded stick.
        let fixture = Fixture::new();
        let (plan, env, _device) = with_standalone(&fixture, BootloaderMode::None, None);
        let validated = validate(&plan, &env).expect("a standalone non-bootable plan is accepted");
        assert_eq!(validated.plan, plan, "the plan rides unmodified");
    }

    #[test]
    fn a_standalone_freedos_plan_passes_validation() {
        let fixture = Fixture::new();
        let (plan, env, _device) = with_standalone(&fixture, BootloaderMode::Freedos, None);
        validate(&plan, &env).expect("a standalone FreeDOS plan is accepted with no image checks");
    }

    #[test]
    fn a_standalone_msdos_plan_with_a_folder_passes_validation() {
        let fixture = Fixture::new();
        fixture.mkdir("dos");
        fixture.write_text("dos/IO.SYS", "bios");
        fixture.write_text("dos/MSDOS.SYS", "kernel");
        fixture.write_text("dos/COMMAND.COM", "shell");
        let (plan, env, _device) = with_standalone(
            &fixture,
            BootloaderMode::MsDos,
            Some(&fixture.root.join("dos")),
        );
        validate(&plan, &env).expect("a standalone MS-DOS plan is accepted");
    }

    #[test]
    fn an_empty_image_path_with_an_image_bound_bootloader_refuses() {
        // Fail closed: the empty placeholder is only legal for the
        // standalone modes, so an empty path with an image-bound
        // bootloader is refused with a clear message instead of an
        // empty-named open failure.
        let fixture = Fixture::new();
        let (plan, env, _device) = with_standalone(&fixture, BootloaderMode::Grub2, None);
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
        assert_eq!(
            refused_message(validate(&plan, &env)),
            "the plan carries no image reference; this bootloader transfers an \
             image - rebuild the plan",
            "the refusal carries the exact message"
        );
    }

    #[test]
    fn a_wiped_then_failed_plan_with_a_write_step_refuses_before_the_wipe() {
        // Slice 7c review fix: the wiped-then-failed shape — a
        // hand-built plan that keeps a write step behind an image-less
        // bootloader (wipe, table, partition, format, write, no
        // bootloader, finalize) with the empty image placeholder. It
        // must not classify as standalone: the empty path reaches the
        // image gate (rule 6) and is refused there, before any step
        // runs, instead of the image checks being skipped and the run
        // wiping and formatting the device before `write` fails on the
        // empty path.
        let fixture = Fixture::new();
        let (mut plan, env, _device) = with_standalone(&fixture, BootloaderMode::None, None);
        plan.steps.insert(
            4,
            Step::Write {
                mode: WriteMode::Copy,
            },
        );
        let plan = signed(plan); // every mutation re-signs: confirm gates first
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
        assert_eq!(
            refused_message(validate(&plan, &env)),
            "the plan carries no image reference; this bootloader transfers an \
             image - rebuild the plan",
            "the refusal carries the exact message"
        );
    }

    // ----------------------------------------------------------------------
    // S37: Windows User Experience pre-flight (part of rule 7)
    // ----------------------------------------------------------------------

    /// Re-sign a good plan after setting its Windows customization.
    fn with_wue(fixture: &Fixture, wue: Option<WindowsCustomization>) -> (Plan, Env, PathBuf) {
        let (mut plan, env, device) = fixture.good(true);
        plan.options.windows_customization = wue;
        (signed(plan), env, device)
    }

    #[test]
    fn a_valid_windows_customization_passes() {
        let fixture = Fixture::new();
        let (plan, env, _device) = with_wue(
            &fixture,
            Some(WindowsCustomization {
                bypass_tpm_secure_boot_ram: true,
                bypass_microsoft_account: true,
                local_account_username: Some("installer".to_string()),
                regional_locale: Some("fa-IR".to_string()),
                disable_data_collection: true,
                disable_bitlocker: true,
                use_ca_2023_bootloaders: true,
                time_zone: Some("Iran Standard Time".to_string()),
                qol_tweaks: true,
                apply_sku_si_policy: true,
            }),
        );
        validate(&plan, &env).expect("a valid WUE plan is accepted");
    }

    #[test]
    fn an_invalid_windows_username_is_refused_with_its_code() {
        let fixture = Fixture::new();
        let (plan, env, _device) = with_wue(
            &fixture,
            Some(WindowsCustomization {
                local_account_username: Some("Administrator".to_string()),
                ..WindowsCustomization::default()
            }),
        );
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_username");
        assert!(
            refused_message(validate(&plan, &env)).contains("reserved"),
            "the message explains why the name was refused"
        );
    }

    #[test]
    fn an_invalid_windows_locale_is_refused_with_its_code() {
        let fixture = Fixture::new();
        let (plan, env, _device) = with_wue(
            &fixture,
            Some(WindowsCustomization {
                regional_locale: Some("en_US".to_string()),
                ..WindowsCustomization::default()
            }),
        );
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_locale");
        assert!(
            refused_message(validate(&plan, &env)).contains("ASCII"),
            "the message explains why the tag was refused"
        );
    }

    #[test]
    fn an_invalid_windows_time_zone_is_refused_as_an_invalid_step() {
        let fixture = Fixture::new();
        let (plan, env, _device) = with_wue(
            &fixture,
            Some(WindowsCustomization {
                time_zone: Some("Iran < Standard Time".to_string()),
                ..WindowsCustomization::default()
            }),
        );
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
        assert!(
            refused_message(validate(&plan, &env)).contains("time zone"),
            "the message explains why the zone was refused"
        );
    }

    #[test]
    fn a_valid_windows_time_zone_passes_the_preflight_gate() {
        let fixture = Fixture::new();
        let (plan, env, _device) = with_wue(
            &fixture,
            Some(WindowsCustomization {
                time_zone: Some("UTC".to_string()),
                ..WindowsCustomization::default()
            }),
        );
        validate(&plan, &env).expect("a valid Windows time zone is accepted");
    }

    #[test]
    fn an_inert_windows_customization_passes() {
        let fixture = Fixture::new();
        // None (pre-S37 plans) and an all-default struct both bypass the
        // WUE gate: neither asks for any tweak.
        for wue in [None, Some(WindowsCustomization::default())] {
            let (plan, env, _device) = with_wue(&fixture, wue);
            validate(&plan, &env).expect("an inert WUE plan is accepted");
        }
    }

    #[test]
    fn a_non_empty_bootloader_only_customization_passes() {
        let fixture = Fixture::new();
        let (plan, env, _device) = with_wue(
            &fixture,
            Some(WindowsCustomization {
                use_ca_2023_bootloaders: true,
                ..WindowsCustomization::default()
            }),
        );
        validate(&plan, &env).expect("a non-empty WUE with no text fields is accepted");
    }

    // ----------------------------------------------------------------------
    // S40: WIM edition index pre-flight (part of rule 7)
    // ----------------------------------------------------------------------

    /// Re-sign a good plan as a Windows To Go plan: the NTFS options/mkfs
    /// filesystem, the WindowsToGo mkpart layout and the Windows
    /// bootloader step are exactly what the planner seals and what the
    /// earlier `check_steps` rules expect, so the index rules below are
    /// the only thing under test.
    fn with_windows_and_index(fixture: &Fixture, index: Option<u32>) -> (Plan, Env, PathBuf) {
        let (mut plan, env, device) = fixture.good(true);
        for step in &mut plan.steps {
            match step {
                Step::Mkpart { layout, .. } => *layout = furus_proto::Layout::WindowsToGo,
                Step::Mkfs { filesystem, .. } => *filesystem = Filesystem::Ntfs,
                Step::Bootloader { mode } => *mode = BootloaderMode::Windows,
                _ => {}
            }
        }
        plan.options.filesystem = Filesystem::Ntfs;
        plan.options.wim_image_index = index;
        (signed(plan), env, device)
    }

    #[test]
    fn wim_image_index_zero_refuses_with_its_code() {
        let fixture = Fixture::new();
        let (plan, env, _device) = with_windows_and_index(&fixture, Some(0));
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
        assert_eq!(
            refused_message(validate(&plan, &env)),
            "image indices start at 1"
        );
    }

    #[test]
    fn wim_image_index_on_a_non_windows_plan_refuses_with_its_code() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.options.wim_image_index = Some(2);
        let plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
        assert_eq!(
            refused_message(validate(&plan, &env)),
            "--win-image-index only applies to --bootloader windows"
        );
    }

    #[test]
    fn wim_image_index_one_on_a_windows_plan_is_accepted() {
        let fixture = Fixture::new();
        let (plan, env, _device) = with_windows_and_index(&fixture, Some(1));
        validate(&plan, &env).expect("a windows plan with a 1-based index is accepted");
    }

    // ----------------------------------------------------------------------
    // Schema and integrity (rules 1–2)
    // ----------------------------------------------------------------------

    #[test]
    fn wrong_version_is_refused_naming_both_numbers() {
        let fixture = Fixture::new();
        for (version, label) in [(1u32, "v1 plan"), (PLAN_VERSION + 1, "future plan")] {
            let (mut plan, env, _device) = fixture.good(true);
            plan.version = version;
            plan = signed(plan);
            let code = refused_code(validate(&plan, &env));
            assert_eq!(code, "unsupported_version", "{label}");
            let message = refused_message(validate(&plan, &env));
            assert!(
                message.contains(&format!("version {version}"))
                    && message.contains("supports version"),
                "the message names both numbers: {message}"
            );
        }
    }

    #[test]
    fn tampered_confirm_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.confirm = format!("sha256:{}", "0".repeat(64));
        assert_eq!(refused_code(validate(&plan, &env)), "confirm_mismatch");
    }

    #[test]
    fn descriptive_confirm_without_the_hash_shape_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.confirm = String::new(); // not recomputed from plan content
        assert_eq!(refused_code(validate(&plan, &env)), "confirm_mismatch");
    }

    // ----------------------------------------------------------------------
    // Step shape (rule 3)
    // ----------------------------------------------------------------------

    #[test]
    fn a_plan_without_steps_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.steps = Vec::new();
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
        assert!(
            refused_message(validate(&plan, &env)).contains("no steps"),
            "the message says what is wrong"
        );
    }

    #[test]
    fn a_plan_without_a_final_step_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.steps.pop();
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
    }

    #[test]
    fn duplicate_finalize_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        // Finalize twice: the last-step shape is intact, the count rules
        // separately refuse it.
        plan.steps.insert(3, Step::Finalize);
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
    }

    // ----------------------------------------------------------------------
    // Device node rules (rule 4)
    // ----------------------------------------------------------------------

    #[test]
    fn device_path_must_say_dev() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.device.path = "/home/user/usb.img".to_string();
        plan = signed(plan); // every mutation re-signs: confirm gates first
        assert_eq!(refused_code(validate(&plan, &env)), "not_a_block_device");
        // A relative name equally fails the prefix rule.
        plan.device.path = "sdb".to_string();
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "not_a_block_device");
    }

    /// The production shape forces regular nodes to refuse: with
    /// `device_file: None` the path-shape rules examine
    /// `plan.device.path` itself, exactly as the helper binary does.
    #[test]
    fn production_mode_refuses_a_regular_file_as_the_device() {
        let fixture = Fixture::new();
        let plain = fixture.write_text("plain-device", "not a block device");
        // `/dev/../<scratch>` keeps the `/dev/` prefix on the literal
        // plan path while pointing at a scratch regular file the test
        // controls (what the kernel path walk resolves to), so the
        // file-type rule can be exercised hermetically.
        let plan_path = format!("/dev/../{}", plain.display());
        let (mut plan, mut env, _device) = fixture.good(true);
        // Production mode: no stand-in, the plan path itself is checked.
        env.device_file = None;
        plan.device.path = plan_path.clone();
        plan = signed(plan);
        let tested = validate(&plan, &env);
        assert_eq!(refused_code(tested), "not_a_block_device");
        assert!(
            refused_message(validate(&plan, &env)).contains(
                Path::new(plan_path.as_str())
                    .file_name()
                    .and_then(std::ffi::OsStr::to_str)
                    .expect("plain file name")
            ),
            "the message names the device"
        );
    }

    #[test]
    fn production_mode_refuses_a_missing_node() {
        let fixture = Fixture::new();
        let absent = format!(
            "/dev/../{}",
            fixture.root.join("definitely-not-there").display()
        );
        let (mut plan, mut env, _device) = fixture.good(true);
        env.device_file = None;
        plan.device.path = absent;
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "not_a_block_device");
    }

    #[test]
    fn symlink_device_is_refused() {
        let fixture = Fixture::new();
        let target = fixture.write_text("real-target", "content");
        fixture.symlink(&target, "linked-device");
        let absent = format!("/dev/../{}", fixture.root.join("linked-device").display());
        let (mut plan, mut env, _device) = fixture.good(true);
        env.device_file = None;
        plan.device.path = absent;
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "symlink");
    }

    #[test]
    fn unknown_device_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.device.path = "/dev/no_such_helper_device".to_string();
        plan = signed(plan);
        // The node check passes (it examines the stand-in), discovery
        // cannot find the name: the device is gone from this system.
        assert_eq!(refused_code(validate(&plan, &env)), "unknown_device");
    }

    #[test]
    fn unreadable_sysfs_refuses_instead_of_passing() {
        let fixture = Fixture::new();
        let (plan, mut env, _device) = fixture.good(true);
        let bare = tempfile::tempdir().expect("bare root");
        env.sysfs = SysfsRoot::new(bare.path().to_path_buf());
        assert_eq!(refused_code(validate(&plan, &env)), "unreadable");
    }

    // The documented seam: `device_file` only redirects WHICH file the
    // node check and the safety re-check examine. Pinned by the pair
    // below: the same plan, the same plan path, two stand-ins — one
    // carrying LVM2 magic (refused as `refused_filesystem`), one with
    // clean blank bytes (accepted). Only the stand-in content decides,
    // so the plan's own `/dev/<name>` path is never even opened.

    #[test]
    fn device_file_redirects_which_file_is_examined() {
        let fixture = Fixture::new();
        fixture.seed_stick(true);

        let hostile = fixture.sparse("hostile.img", STICK_BYTES);
        fixture.patch(&hostile, 512, b"LABELONE");
        fixture.patch(&hostile, 536, b"LVM2 001");
        let (image, sha) = fixture.image("image.img", IMAGE_LEN);
        let plan = signed(fixture.plan_for(&image, IMAGE_LEN, &sha));

        let code = refused_code(validate(&plan, &fixture.env(Some(&hostile))));
        assert_eq!(code, "refused_filesystem", "the stand-in was examined");
        assert!(
            refused_message(validate(&plan, &fixture.env(Some(&hostile)))).contains("lvm2"),
            "the probed kind is named"
        );
    }

    #[test]
    fn device_file_clean_stand_in_runs_verdict_clean() {
        // The exact twin of the hostile test: clean stand-in bytes over
        // the same plan accept, proving the sampled file is the seam.
        let fixture = Fixture::new();
        let (plan, env, _device) = fixture.good(true);
        validate(&plan, &env).expect("a clean stand-in plays the device");
        // And, equally, the stand-in is what judged NOT the host's own
        // node: the plan path stays a string reference throughout.
        assert_eq!(plan.device.path, format!("/dev/{NAME}"));
    }

    // ----------------------------------------------------------------------
    // Size rule (rule 5)
    // ----------------------------------------------------------------------

    #[test]
    fn size_within_one_sector_is_accepted_both_ways() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.device.size_bytes = Some(STICK_BYTES + SECTOR);
        plan = signed(plan);
        validate(&plan, &env).expect("exactly one sector more is planned correctly");

        let (mut plan, env, _device) = fixture.good(true);
        plan.device.size_bytes = Some(STICK_BYTES - SECTOR);
        plan = signed(plan);
        validate(&plan, &env).expect("exactly one sector less is planned correctly");
    }

    #[test]
    fn size_beyond_one_sector_is_refused_both_ways() {
        let fixture = Fixture::new();
        for (size, label) in [
            (STICK_BYTES + 2 * SECTOR, "more than a sector"),
            (STICK_BYTES - 2 * SECTOR, "less than a sector"),
        ] {
            let (mut plan, env, _device) = fixture.good(true);
            plan.device.size_bytes = Some(size);
            plan = signed(plan);
            assert_eq!(
                refused_code(validate(&plan, &env)),
                "size_mismatch",
                "{label}"
            );
            let message = refused_message(validate(&plan, &env));
            assert!(
                message.contains("device"),
                "the message names the device and both numbers: {message}"
            );
        }
    }

    #[test]
    fn a_plan_without_recorded_size_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.device.size_bytes = None;
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "size_mismatch");
    }

    // ----------------------------------------------------------------------
    // Image rules (rule 6)
    // ----------------------------------------------------------------------

    #[test]
    fn image_missing_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.image.path = fixture.root.join("gone.iso").display().to_string();
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "image_unreadable");
    }

    #[test]
    fn image_not_a_regular_file_is_refused() {
        let fixture = Fixture::new();
        let dir = fixture.root.join("image-dir");
        fixture.mkdir("image-dir");
        let (mut plan, env, _device) = fixture.good(true);
        plan.image.path = dir.display().to_string();
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "image_not_regular");
    }

    #[test]
    fn world_writable_image_is_refused() {
        let fixture = Fixture::new();
        let (image, sha) = fixture.image("ww.img", IMAGE_LEN);
        fs::set_permissions(&image, fs::Permissions::from_mode(0o666)).expect("fixture chmod");
        let plan = signed(fixture.plan_for(&image, IMAGE_LEN, &sha));
        let (_p2, env, _d2) = fixture.good(true);
        assert_eq!(refused_code(validate(&plan, &env)), "image_world_writable");
    }

    #[test]
    fn world_writable_flag_is_not_limited_to_the_owner_bits() {
        // 0o600 (owner write, group/other none) must pass; the rule is
        // only about the world-write bit.
        let fixture = Fixture::new();
        let (image, sha) = fixture.image("600.img", IMAGE_LEN);
        fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).expect("fixture chmod");
        let plan = signed(fixture.plan_for(&image, IMAGE_LEN, &sha));
        let (_p2, env, _d2) = fixture.good(true);
        validate(&plan, &env).expect("owner-only writable image is fine");
    }

    /// A symlink planted at the plan's image path must be refused at
    /// the kernel boundary, not followed to whatever it points at —
    /// both by the fast check and by the digest phase.
    #[test]
    fn symlinked_image_is_refused_at_open_by_both_phases() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        let real = PathBuf::from(&plan.image.path);
        let link = fixture.root.join("linked.iso");
        std::os::unix::fs::symlink(&real, &link).expect("seed image symlink");
        plan.image.path = link.display().to_string();
        plan = signed(plan);

        assert_eq!(refused_code(validate(&plan, &env)), "image_unreadable");
        let mut sink = VecSink::new();
        let rejected = verify_image_digest(&plan, &mut sink, "s-verify", &Cancel::new())
            .expect_err("the digest refuses the symlink too");
        assert_eq!(rejected.code, "image_unreadable");
        assert!(
            rejected.message.contains("linked.iso"),
            "the refusal names the planted path: {rejected:?}"
        );
    }

    #[test]
    fn shrunken_image_is_refused_talking_about_the_change() {
        let fixture = Fixture::new();
        let (plan, env, _device) = fixture.good(true);
        fs::OpenOptions::new()
            .write(true)
            .open(Path::new(&plan.image.path))
            .and_then(|file| file.set_len(plan.image.size_bytes - 1))
            .expect("shrink the image behind the plan");
        assert_eq!(refused_code(validate(&plan, &env)), "image_changed");
        assert!(
            refused_message(validate(&plan, &env)).contains("changed size"),
            "the message says what changed: {}",
            refused_message(validate(&plan, &env))
        );
    }

    #[test]
    fn patched_image_bytes_are_refused_as_changed() {
        let fixture = Fixture::new();
        let (plan, env, _device) = fixture.good(true);
        // Same length, different bytes: fast validation (metadata only)
        // accepts, and the streamed digest half is what catches the
        // change before any device byte is touched.
        fixture.patch(Path::new(&plan.image.path), 4096, b"vanished");
        validate(&plan, &env).expect("the fast checks see an unchanged shape");
        let mut sink = VecSink::new();
        let rejected = verify_image_digest(&plan, &mut sink, "s-verify", &Cancel::new())
            .expect_err("the digest refuses the patched bytes");
        assert_eq!(rejected.code, "image_changed");
        assert!(rejected.message.contains("SHA-256"), "{rejected:?}");
    }

    #[test]
    fn digest_verification_logs_before_the_first_read() {
        let fixture = Fixture::new();
        let (plan, _env, _device) = fixture.good(true);
        let mut sink = VecSink::new();
        verify_image_digest(&plan, &mut sink, "s-verify", &Cancel::new())
            .expect("a good image verifies");
        let events = sink.events();
        assert_eq!(
            events[0],
            Event::Log(furus_proto::LogLine {
                session: "s-verify".to_string(),
                level: LogLevel::Info,
                message: "Verifying image SHA-256...".to_string(),
            }),
            "the transport sees a sign of life before hashing"
        );
        assert!(events.iter().all(|event| match event {
            Event::Progress(p) => {
                p.session == "s-verify" && p.op == "verify_image" && p.step == 0
            }
            Event::Log(l) => l.session == "s-verify",
            Event::Done(_) => false,
        }));
    }

    #[test]
    fn digest_progress_is_throttled_and_ends_at_one_hundred_percent() {
        let fixture = Fixture::new();
        // 3 MiB = three 1 MiB chunks, so the callback runs three times
        // but throttling keeps one event per percent change.
        let len = 3 * 1024 * 1024;
        let (image, sha) = fixture.image("big.img", len);
        let plan = signed(fixture.plan_for(&image, len, &sha));
        let mut sink = VecSink::new();
        verify_image_digest(&plan, &mut sink, "s-verify", &Cancel::new())
            .expect("a good image verifies");

        let progresses: Vec<_> = sink
            .events()
            .iter()
            .filter_map(|event| match event {
                Event::Progress(p) => Some(p),
                _ => None,
            })
            .collect();
        assert!(!progresses.is_empty(), "at least the terminal milestone");
        assert!(progresses.len() <= 100, "one update per percent at most");
        for (earlier, later) in progresses.iter().zip(progresses.iter().skip(1)) {
            assert!(later.done >= earlier.done, "progress never rewinds");
            assert_ne!(later.percent, earlier.percent, "no repeated percent");
        }
        let last = progresses.last().expect("at least one progress");
        assert_eq!(last.done, len);
        assert_eq!(last.total, Some(len));
        assert_eq!(last.percent, Some(100));
    }

    #[test]
    fn digest_verification_honours_cancellation_before_any_digest_is_published() {
        let fixture = Fixture::new();
        let (plan, _env, _device) = fixture.good(true);
        let cancel = Cancel::new();
        cancel.set();
        let mut sink = VecSink::new();
        let rejected = verify_image_digest(&plan, &mut sink, "s-verify", &cancel)
            .expect_err("a pre-cancelled verification refuses");
        assert_eq!(rejected.code, CANCELLED_CODE);
        assert!(rejected.message.contains("no changes were made"));
        // The sign-of-life log still arrived, but no progress was emitted.
        assert_eq!(sink.events().len(), 1, "only the immediate log: {sink:?}");
        assert!(matches!(sink.events()[0], Event::Log(_)));
    }

    #[test]
    fn an_unreadable_image_is_rejected_with_the_same_fast_check_code() {
        let fixture = Fixture::new();
        let (mut plan, _env, _device) = fixture.good(true);
        plan.image.path = fixture.root.join("gone.iso").display().to_string();
        let mut sink = VecSink::new();
        let rejected = verify_image_digest(&plan, &mut sink, "s-verify", &Cancel::new())
            .expect_err("a missing image refuses");
        assert_eq!(rejected.code, "image_unreadable");
        assert!(rejected.message.contains("gone.iso"), "{rejected:?}");
    }

    #[test]
    fn an_absolute_zero_grew_image_bytes_are_read_back() {
        // A plan that LIES about the image size (records more than
        // exists) refuses as changed.
        let fixture = Fixture::new();
        let (image, sha) = fixture.image("img.img", IMAGE_LEN);
        let mut plan = fixture.plan_for(&image, IMAGE_LEN + 1, &sha);
        plan = signed(plan);
        let (_p2, env, _d2) = fixture.good(true);
        assert_eq!(refused_code(validate(&plan, &env)), "image_changed");
    }

    // ----------------------------------------------------------------------
    // Step semantics (rule 7)
    // ----------------------------------------------------------------------

    #[test]
    fn mklabel_scheme_mismatch_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        if let Step::Mklabel { scheme } = &mut plan.steps[1] {
            *scheme = Scheme::Gpt; // the plan selected Mbr
        }
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
    }

    #[test]
    fn mkpart_scheme_mismatch_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        if let Step::Mkpart { scheme, .. } = &mut plan.steps[2] {
            *scheme = Scheme::Gpt;
        }
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
    }

    #[test]
    fn uefi_ntfs_layout_without_ntfs_or_exfat_is_refused() {
        // The shim boots an NTFS or exFAT data partition: a hand-built
        // plan pairing the two-partition layout with the default FAT32
        // filesystem is refused with the planner's own wording.
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        if let Step::Mkpart { layout, .. } = &mut plan.steps[2] {
            *layout = furus_proto::Layout::UefiNtfs;
        }
        plan = signed(plan);
        let refused = validate(&plan, &env).expect_err("fat32 data refuses");
        assert_eq!(refused.code, "invalid_step");
        assert_eq!(
            refused.message,
            "UEFI:NTFS needs an NTFS or exFAT data partition; choose --filesystem ntfs or exfat"
        );
    }

    #[test]
    fn uefi_ntfs_layout_with_ntfs_or_exfat_is_accepted() {
        // The same layout over either filesystem it boots passes: the
        // rule only fires on a mismatched pairing.
        for filesystem in [Filesystem::Ntfs, Filesystem::Exfat] {
            let fixture = Fixture::new();
            let (mut plan, env, _device) = fixture.good(true);
            if let Step::Mkpart { layout, .. } = &mut plan.steps[2] {
                *layout = furus_proto::Layout::UefiNtfs;
            }
            plan.options.filesystem = filesystem.clone();
            // Keep the mkfs step consistent with the options: the
            // mkfs/filesystem rule is tested on its own below.
            if let Step::Mkfs {
                filesystem: slot, ..
            } = &mut plan.steps[3]
            {
                *slot = filesystem.clone();
            }
            plan = signed(plan);
            validate(&plan, &env).expect("the pairing passes");
        }
    }

    #[test]
    fn windows_bootloader_plan_is_accepted() {
        // The planner's Windows To Go shape — WindowsToGo layout, NTFS
        // data, copy write of a WIM, windows bootloader — passes: the
        // installer refusal is the executor's job in slice 10, not the
        // validator's.
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.image.kind = ImageKind::Wim;
        if let Step::Mkpart { layout, .. } = &mut plan.steps[2] {
            *layout = furus_proto::Layout::WindowsToGo;
        }
        if let Step::Mkfs { filesystem, .. } = &mut plan.steps[3] {
            *filesystem = Filesystem::Ntfs;
        }
        if let Step::Write { mode } = &mut plan.steps[4] {
            *mode = WriteMode::Copy;
        }
        if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
            *slot = BootloaderMode::Windows;
        }
        plan.options.filesystem = Filesystem::Ntfs;
        plan = signed(plan);
        validate(&plan, &env).expect("the windows plan passes");
    }

    #[test]
    fn windows_bootloader_needs_ntfs_and_windows_to_go() {
        // Mirror of the planner's override (NTFS data, Windows To Go
        // layout): a hand-built windows plan with any other mkfs
        // filesystem or mkpart layout is refused naming what the
        // windows plan requires.
        for (label, layout, filesystem) in [
            (
                "fat32 data",
                furus_proto::Layout::WindowsToGo,
                Filesystem::Fat32,
            ),
            (
                "single layout",
                furus_proto::Layout::Single,
                Filesystem::Ntfs,
            ),
        ] {
            let fixture = Fixture::new();
            let (mut plan, env, _device) = fixture.good(true);
            plan.image.kind = ImageKind::Wim;
            if let Step::Mkpart { layout: slot, .. } = &mut plan.steps[2] {
                *slot = layout;
            }
            if let Step::Mkfs {
                filesystem: slot, ..
            } = &mut plan.steps[3]
            {
                *slot = filesystem;
            }
            if let Step::Write { mode } = &mut plan.steps[4] {
                *mode = WriteMode::Copy;
            }
            if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
                *slot = BootloaderMode::Windows;
            }
            plan.options.filesystem = Filesystem::Ntfs;
            plan = signed(plan);
            let refused = validate(&plan, &env).expect_err("a mismatched windows plan refuses");
            assert_eq!(refused.code, "invalid_step", "{label}");
            assert_eq!(
                refused.message,
                "Windows needs an NTFS data partition in the Windows To Go layout; rebuild the plan with --bootloader windows and --filesystem ntfs",
                "{label}"
            );
            assert!(
                refused.message.is_ascii(),
                "the refusal stays ASCII: {label}"
            );
        }
    }

    #[test]
    fn freedos_kolibri_and_msdos_bootloaders_need_fat32() {
        // The three installers write a FAT32 volume: a hand-built plan
        // pairing any of the modes with NTFS is refused with the
        // planner's own wording. The `msdos` pairing also carries the
        // directory, so only the filesystem pairing is under test.
        for (mode, message) in [
            (
                BootloaderMode::Freedos,
                "FreeDOS needs a FAT32 data partition; choose --filesystem fat32",
            ),
            (
                BootloaderMode::Kolibri,
                "KolibriOS needs a FAT32 data partition; choose --filesystem fat32",
            ),
            (
                BootloaderMode::MsDos,
                "MS-DOS needs a FAT32 data partition; choose --filesystem fat32",
            ),
        ] {
            let fixture = Fixture::new();
            let (mut plan, env, _device) = fixture.good(true);
            if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
                *slot = mode.clone();
            }
            if mode == BootloaderMode::MsDos {
                plan.options.msdos_dir = Some("/tmp/dos".to_string());
                // A real `msdos` plan carries no transfer step, so the
                // fixture's `Write` goes: the filesystem pairing stays
                // the only thing under test.
                plan.steps
                    .retain(|step| !matches!(step, Step::Write { .. }));
            }
            plan.options.filesystem = Filesystem::Ntfs;
            if let Step::Mkfs {
                filesystem: slot, ..
            } = &mut plan.steps[3]
            {
                *slot = Filesystem::Ntfs;
            }
            plan = signed(plan);
            let refused = validate(&plan, &env).expect_err("ntfs data refuses");
            assert_eq!(refused.code, "invalid_step");
            assert_eq!(refused.message, message);
        }
    }

    #[test]
    fn freedos_kolibri_and_msdos_bootloaders_accepted_on_fat32() {
        // Any of the modes over the FAT32 filesystem it writes passes:
        // the rule only fires on a mismatched pairing.
        for mode in [
            BootloaderMode::Freedos,
            BootloaderMode::Kolibri,
            BootloaderMode::MsDos,
        ] {
            let fixture = Fixture::new();
            let (mut plan, env, _device) = fixture.good(true);
            if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
                *slot = mode.clone();
            }
            if mode == BootloaderMode::MsDos {
                plan.options.msdos_dir = Some("/tmp/dos".to_string());
                // A real `msdos` plan carries no transfer step (see the
                // write-step rule below), so the fixture's `Write` goes.
                plan.steps
                    .retain(|step| !matches!(step, Step::Write { .. }));
            }
            plan = signed(plan);
            validate(&plan, &env).expect("the pairing passes");
        }
    }

    /// The good fixture with the GPT scheme stamped in both the
    /// options and the table steps, so the bootloader pairing is the
    /// only rule under test (a mismatched step would refuse earlier).
    fn gpt_plan(fixture: &Fixture, mode: BootloaderMode) -> (Plan, Env) {
        let (mut plan, env, _device) = fixture.good(true);
        plan.options.scheme = Scheme::Gpt;
        for step in &mut plan.steps {
            match step {
                Step::Mklabel { scheme } | Step::Mkpart { scheme, .. } => {
                    *scheme = Scheme::Gpt;
                }
                Step::Bootloader { mode: slot } => *slot = mode.clone(),
                _ => {}
            }
        }
        (signed(plan), env)
    }

    #[test]
    fn grub2_and_grub4dos_bootloaders_need_mbr() {
        // A hand-built plan JSON can bypass the planner, so the helper
        // must refuse the same pairing with the planner's wording;
        // MBR and an unrelated GPT bootloader stay accepted.
        for (mode, name) in [
            (BootloaderMode::Grub2, "grub2"),
            (BootloaderMode::Grub4dos, "grub4dos"),
        ] {
            let fixture = Fixture::new();
            let (plan, env) = gpt_plan(&fixture, mode);
            let refused = validate(&plan, &env).expect_err("a gpt plan refuses");
            assert_eq!(refused.code, "invalid_step", "refusal: {refused:?}");
            assert!(
                refused.message.contains(name),
                "names the mode: {refused:?}"
            );
            assert!(
                refused.message.contains("protective MBR"),
                "names what would be lost: {refused:?}"
            );
            assert!(
                refused.message.contains("--scheme mbr"),
                "names the fix: {refused:?}"
            );
            assert!(
                refused.message.is_ascii(),
                "the refusal stays ASCII: {refused:?}"
            );
        }
        for mode in [BootloaderMode::Grub2, BootloaderMode::Grub4dos] {
            let fixture = Fixture::new();
            let (mut plan, env, _device) = fixture.good(true);
            if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
                *slot = mode;
            }
            plan = signed(plan);
            validate(&plan, &env).expect("the mbr pairing passes");
        }
        let fixture = Fixture::new();
        let (plan, env) = gpt_plan(&fixture, BootloaderMode::Auto);
        validate(&plan, &env).expect("an unrelated gpt bootloader passes");
    }

    #[test]
    fn msdos_bootloader_needs_its_directory() {
        // The three system files are user-supplied for licensing
        // reasons: an `msdos` plan without one (or with an empty
        // string, which counts as absent like the planner) is refused
        // with the planner's own wording; a non-empty directory
        // passes this rule.
        for dir in [None, Some(String::new())] {
            let fixture = Fixture::new();
            let (mut plan, env, _device) = fixture.good(true);
            if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
                *slot = BootloaderMode::MsDos;
            }
            plan.options.msdos_dir = dir;
            plan = signed(plan);
            let refused = validate(&plan, &env).expect_err("no dir refuses");
            assert_eq!(refused.code, "invalid_step");
            assert_eq!(
                refused.message,
                "MS-DOS needs --msdos-dir with the user's IO.SYS, MSDOS.SYS and COMMAND.COM"
            );
            assert!(refused.message.is_ascii(), "the refusal stays ASCII");
        }
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
            *slot = BootloaderMode::MsDos;
        }
        plan.options.msdos_dir = Some("/tmp/dos".to_string());
        // A real `msdos` plan carries no transfer step (see the
        // write-step rule below), so the fixture's `Write` goes.
        plan.steps
            .retain(|step| !matches!(step, Step::Write { .. }));
        plan = signed(plan);
        validate(&plan, &env).expect("a directory passes");
    }

    /// The MS-DOS system files are read as root, so a hand-built plan
    /// may not name a relative path, a `..` escape or a symlinked
    /// ancestor. A plain absolute directory still passes.
    #[test]
    fn hostile_msdos_dir_paths_are_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
            *slot = BootloaderMode::MsDos;
        }
        plan.steps
            .retain(|step| !matches!(step, Step::Write { .. }));
        fixture.mkdir("dos-ok");
        fixture.symlink(&fixture.root.join("dos-ok"), "dos-link");

        let hostile = [
            "dos-relative".to_string(),
            format!("{}/../etc", fixture.root.display()),
            format!("{}/../../etc", fixture.root.display()),
            fixture
                .root
                .join("dos-link")
                .join("sub")
                .display()
                .to_string(),
        ];
        for dir in hostile {
            plan.options.msdos_dir = Some(dir.clone());
            let refused = validate(&signed(plan.clone()), &env)
                .expect_err("a hostile MS-DOS directory refuses");
            assert_eq!(refused.code, "invalid_step", "dir {dir}: {refused:?}");
            assert!(refused.message.is_ascii(), "the refusal stays ASCII");
        }

        plan.options.msdos_dir = Some(fixture.root.join("dos-ok").display().to_string());
        validate(&signed(plan), &env).expect("a plain absolute directory passes");
    }

    #[test]
    fn msdos_plan_with_a_write_step_is_refused() {
        // The installer must place `IO.SYS` as the first root entry of
        // the fresh volume: a hand-built `msdos` plan smuggling a
        // transfer step in is refused naming the rule, and dropping
        // the step (what the planner emits) passes.
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
            *slot = BootloaderMode::MsDos;
        }
        plan.options.msdos_dir = Some("/tmp/dos".to_string());
        plan = signed(plan);
        let refused = validate(&plan, &env).expect_err("a write step refuses");
        assert_eq!(refused.code, "invalid_step");
        assert_eq!(
            refused.message,
            "an msdos plan must not carry a write step (IO.SYS must be the first root entry) - rebuild the plan"
        );
        assert!(refused.message.is_ascii(), "the refusal stays ASCII");
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
            *slot = BootloaderMode::MsDos;
        }
        plan.options.msdos_dir = Some("/tmp/dos".to_string());
        plan.steps
            .retain(|step| !matches!(step, Step::Write { .. }));
        plan = signed(plan);
        validate(&plan, &env).expect("a write-less msdos plan passes");
    }

    #[test]
    fn msdos_dir_with_other_modes_is_refused() {
        // No other installer reads the directory: pairing it with any
        // other bootloader mode is refused with the planner's own
        // wording.
        for mode in [
            BootloaderMode::Auto,
            BootloaderMode::Freedos,
            BootloaderMode::None,
        ] {
            let fixture = Fixture::new();
            let (mut plan, env, _device) = fixture.good(true);
            if let Step::Bootloader { mode: slot } = &mut plan.steps[5] {
                *slot = mode;
            }
            plan.options.msdos_dir = Some("/tmp/dos".to_string());
            plan = signed(plan);
            let refused = validate(&plan, &env).expect_err("a misplaced dir refuses");
            assert_eq!(refused.code, "invalid_step");
            assert_eq!(
                refused.message,
                "--msdos-dir only applies to --bootloader msdos"
            );
            assert!(refused.message.is_ascii(), "the refusal stays ASCII");
        }
    }

    #[test]
    fn label_too_long_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        if let Step::Mkfs { label, .. } = &mut plan.steps[3] {
            *label = Some("Fedora-KDE-Live-45".to_string());
        }
        plan = signed(plan);
        let refused = validate(&plan, &env).expect_err("18 bytes cannot fit FAT32's 11-byte field");
        assert_eq!(refused.code, "invalid_label");
        assert!(
            refused.message.contains("11"),
            "the shared validator's ceiling is carried through: {}",
            refused.message
        );
    }

    #[test]
    fn label_with_control_characters_is_refused() {
        let fixture = Fixture::new();
        for hostiled in ["bad\u{0007}label", "bad\u{00e9}label"] {
            let (mut plan, env, _device) = fixture.good(true);
            if let Step::Mkfs { label, .. } = &mut plan.steps[3] {
                *label = Some(hostiled.to_string());
            }
            plan = signed(plan);
            assert_eq!(
                refused_code(validate(&plan, &env)),
                "invalid_label",
                "label {hostiled:?}"
            );
        }
    }

    #[test]
    fn label_of_32_units_is_accepted_on_ntfs() {
        // The old 32-printable-char rule is now per-filesystem: 32
        // UTF-16 units are exactly NTFS's ceiling (FAT32 allows only
        // 11 ASCII bytes, so the same label is refused there).
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        let label = "R".repeat(32);
        if let Step::Mkfs {
            filesystem,
            label: slot,
            ..
        } = &mut plan.steps[3]
        {
            *filesystem = Filesystem::Ntfs;
            *slot = Some(label.clone());
        }
        plan.options.filesystem = Filesystem::Ntfs;
        plan.options.label = Some(label);
        plan = signed(plan);
        validate(&plan, &env).expect("32 UTF-16 units stay valid on NTFS");
    }

    #[test]
    fn cluster_size_rules_are_enforced() {
        let fixture = Fixture::new();
        for (cluster, accepted, why) in [
            (300u32, false, "no power of two"),
            (0, false, "not a size at all"),
            (256, false, "below the floor"),
            (2_097_152, false, "above the ceiling"),
            (1024, true, "smallest common upward size"),
            (1_048_576, true, "the 1 MiB ceiling"),
        ] {
            let (mut plan, env, _device) = fixture.good(true);
            if let Step::Mkfs { cluster_bytes, .. } = &mut plan.steps[3] {
                *cluster_bytes = Some(cluster);
            }
            plan = signed(plan);
            let tested = validate(&plan, &env);
            assert_eq!(tested.is_ok(), accepted, "cluster {cluster}: {why}");
        }
    }

    /// A hand-built plan cannot format one filesystem while claiming
    /// another in its options: the helper repeats the CLI pre-flight
    /// pairing as defence in depth.
    #[test]
    fn mkfs_filesystem_must_match_plan_options() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        let matching = plan.clone();
        for step in &mut plan.steps {
            if let Step::Mkfs { filesystem, .. } = step {
                *filesystem = Filesystem::Ntfs;
            }
        }
        let refused =
            validate(&signed(plan.clone()), &env).expect_err("a mismatched mkfs step refuses");
        assert_eq!(refused.code, "invalid_step");
        assert!(
            refused.message.contains("formats a Ntfs"),
            "the refusal names the step's filesystem: {refused:?}"
        );
        assert!(
            refused.message.contains("Fat32"),
            "and the plan's choice: {refused:?}"
        );
        validate(&matching, &env).expect("the matching plan still passes");
    }

    #[test]
    fn dd_write_of_a_wim_image_is_refused() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.image.kind = ImageKind::Wim; // steps still say Write{Dd}
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "invalid_step");
    }

    #[test]
    fn copy_write_of_a_wim_image_is_accepted() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.image.kind = ImageKind::Wim;
        if let Step::Write { mode } = &mut plan.steps[4] {
            *mode = WriteMode::Copy;
        }
        plan = signed(plan);
        validate(&plan, &env).expect("copy mode fits structured images");
    }

    #[test]
    fn iso_images_stay_ddable() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(true);
        plan.image.kind = ImageKind::Iso;
        plan = signed(plan);
        validate(&plan, &env).expect("iso is a streamable kind");
    }

    // ----------------------------------------------------------------------
    // The independent safety re-check (rule 8)
    // ----------------------------------------------------------------------

    /// Fast validation owns the unmount step, so an ordinary mount on
    /// removable media is no longer a refusal here (the strict re-check
    /// after the unmount, in the next slice, still uses plain `judge`).
    #[test]
    fn mounted_removable_usb_passes_the_auto_unmount_policy() {
        let fixture = Fixture::new();
        let (plan, mut env, _device) = fixture.good(true);
        env.mountinfo = Some(fixture.write_text(
            "mountinfo.tsv",
            &format!(
                "{}\n",
                Fixture::mount_line(DISK_DEVNUM, "/media/user/STICK")
            ),
        ));
        let validated = validate(&plan, &env).expect("an ordinary mount is auto-unmounted");
        assert_eq!(
            validated.target.mounted_at.as_deref(),
            Some("/media/user/STICK"),
            "the mount is still recorded for the unmount step"
        );
    }

    #[test]
    fn mounted_removable_partition_also_passes_the_auto_unmount_policy() {
        let fixture = Fixture::new();
        let (plan, mut env, _device) = fixture.good(true);
        env.mountinfo = Some(fixture.write_text(
            "mountinfo.tsv",
            &format!("{}\n", Fixture::mount_line(PART_DEVNUM, "/run/media/usb")),
        ));
        validate(&plan, &env).expect("an ordinary partition mount is auto-unmounted");
    }

    /// The strict re-check is the second enforcement point: the very
    /// mount fast validation tolerates is refused here until the host
    /// unmount has actually removed it from a freshly read mount table.
    #[test]
    fn strict_recheck_fails_while_mounted_and_passes_after_unmount() {
        let fixture = Fixture::new();
        let (plan, mut env, _device) = fixture.good(true);
        env.mountinfo = Some(fixture.write_text(
            "mountinfo.tsv",
            &format!(
                "{}\n",
                Fixture::mount_line(DISK_DEVNUM, "/media/user/STICK")
            ),
        ));
        let validated = validate(&plan, &env).expect("fast validation owns the unmount step");
        assert_eq!(
            validated.target.mounted_at.as_deref(),
            Some("/media/user/STICK")
        );

        let still_mounted = super::recheck_strict(&validated, &env)
            .expect_err("the strict verdict refuses a live mount");
        assert_eq!(still_mounted.code, "mounted");
        assert!(still_mounted.message.contains("/media/user/STICK"));

        // Simulate a successful host unmount: a fresh read of the
        // mountinfo fixture with the target's line gone.
        env.mountinfo = Some(fixture.foreign_mountinfo());
        super::recheck_strict(&validated, &env)
            .expect("an unmounted target passes the strict judge");
    }

    /// Paths outside the core's protected list are ordinary mounts, and
    /// furus-linux does not mark them as system disks either.
    #[test]
    fn protected_mountpoints_outside_the_system_prefixes_are_still_refused() {
        for mountpoint in ["/home", "/etc", "/opt", "/srv", "/root"] {
            let fixture = Fixture::new();
            let (plan, mut env, _device) = fixture.good(true);
            env.mountinfo = Some(fixture.write_text(
                "mountinfo.tsv",
                &format!("{}\n", Fixture::mount_line(PART_DEVNUM, mountpoint)),
            ));
            assert_eq!(
                refused_code(validate(&plan, &env)),
                "mounted",
                "{mountpoint} is protected even with auto-unmount"
            );
        }
    }

    #[test]
    fn active_swap_is_refused() {
        let fixture = Fixture::new();
        let (plan, mut env, _device) = fixture.good(true);
        env.swaps = Some(fixture.swaps(
            "Filename Type Size Used Priority\n\
             /dev/sdb1 partition 3000 0 -2\n",
        ));
        assert_eq!(refused_code(validate(&plan, &env)), "swap");
    }

    #[test]
    fn held_device_is_refused() {
        let fixture = Fixture::new();
        let (plan, env, _device) = fixture.good(true);
        fixture.mkdir(&format!("{STICK_CHAIN}/block/{NAME}/holders/dm-0"));
        assert_eq!(refused_code(validate(&plan, &env)), "holder");
        assert!(
            refused_message(validate(&plan, &env)).contains("dm-0"),
            "the holder is named: {}",
            refused_message(validate(&plan, &env))
        );
    }

    #[test]
    fn system_disk_is_refused_before_mount_state() {
        let fixture = Fixture::new();
        let (plan, mut env, _device) = fixture.good(true);
        // The fixture partition mounted at / backs the running system.
        env.mountinfo = Some(fixture.write_text(
            "mountinfo.tsv",
            &format!("{}\n", Fixture::mount_line(PART_DEVNUM, "/")),
        ));
        assert_eq!(refused_code(validate(&plan, &env)), "system_disk");
    }

    #[test]
    fn lvm_partition_is_refused_by_kind() {
        let fixture = Fixture::new();
        fixture.seed_stick(true);
        // An MBR table plus an LVM2 label inside the partition window.
        let mut lba0 = [0u8; 512];
        lba0[510..512].copy_from_slice(&MBR_SIGNATURE);
        lba0[446 + 4] = 0x0b;
        lba0[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        lba0[446 + 12..446 + 16].copy_from_slice(&6144u32.to_le_bytes());
        let stand_in = fixture.sparse("device.img", STICK_BYTES);
        fixture.patch(&stand_in, 0, &lba0);
        fixture.patch(&stand_in, 2048 * SECTOR + 512, b"LABELONE");
        fixture.patch(&stand_in, 2048 * SECTOR + 536, b"LVM2 001");
        let (image, sha) = fixture.image("image.img", IMAGE_LEN);
        let plan = signed(fixture.plan_for(&image, IMAGE_LEN, &sha));
        let env = fixture.env(Some(&stand_in));

        assert_eq!(refused_code(validate(&plan, &env)), "refused_filesystem");
        assert!(
            refused_message(validate(&plan, &env)).contains("lvm2")
                && refused_message(validate(&plan, &env)).contains(&format!("{NAME}1")),
            "the probed kind and partition are named"
        );
    }

    // The show-all serial gate (PLAN §6 rule 4): a non-removable target
    // is refused until the plan carries show-all *and* a typed serial
    // identical to the device's own.

    #[test]
    fn fixed_disk_without_a_serial_is_refused() {
        let fixture = Fixture::new();
        // Show-all turned on but nothing typed: still not removable.
        let (mut plan, env, _device) = fixture.good(false);
        plan.options.show_all = true;
        plan.options.confirmed_serial = None;
        plan = signed(plan);
        let tested = validate(&plan, &env);
        assert!(tested.is_err(), "an unconfirmed fixed disk got through");
        assert_eq!(refused_code(tested), "not_removable");

        // The gate is the serial, not show-all alone: show-all off (a
        // serial typed nobody asked for) is refused the same way.
        let (mut plan, env, _device2) = fixture.good(false);
        plan.options.show_all = false;
        plan.options.confirmed_serial = Some(SERIAL.to_string());
        plan = signed(plan);
        assert_eq!(refused_code(validate(&plan, &env)), "not_removable");
    }

    #[test]
    fn fixed_disk_with_the_wrong_serial_is_refused() {
        let fixture = Fixture::new();
        for (typed, label) in [
            ("WRONG".to_string(), "different serial"),
            (String::new(), "empty serial"),
            ("ser123\u{2000}".to_string(), "padded serial"),
        ] {
            let (mut plan, env, _device) = fixture.good(false);
            plan.options.show_all = true;
            plan.options.confirmed_serial = Some(typed.trim_end().to_string());
            plan = signed(plan);
            assert_eq!(
                refused_code(validate(&plan, &env)),
                "not_removable",
                "{label}"
            );
        }
    }

    #[test]
    fn fixed_disk_with_the_exact_serial_is_accepted() {
        let fixture = Fixture::new();
        let (mut plan, env, _device) = fixture.good(false);
        plan.options.show_all = true;
        plan.options.confirmed_serial = Some(SERIAL.to_string());
        plan = signed(plan);
        validate(&plan, &env).expect("typed serial unblocks the fixed disk");
    }

    #[test]
    fn removable_disk_stays_ungated() {
        // No show-all, no serial: a plain removable stick runs.
        let fixture = Fixture::new();
        let (plan, env, _device) = fixture.good(true);
        validate(&plan, &env).expect("removable media is the normal case");
    }

    // ----------------------------------------------------------------------
    // Environment rot refuses (never passes silently)
    // ----------------------------------------------------------------------

    #[test]
    fn a_rotten_mount_table_refuses_as_unreadable() {
        let fixture = Fixture::new();
        let (plan, mut env, _device) = fixture.good(true);
        env.mountinfo = Some(fixture.write_text(
            "mountinfo.tsv",
            "this line is not a kernel mountinfo record\n",
        ));
        assert_eq!(
            refused_code(validate(&plan, &env)),
            "unreadable",
            "table rot must never read as \"not mounted\""
        );
    }

    #[test]
    fn a_rotten_swap_table_refuses_as_unreadable() {
        let fixture = Fixture::new();
        let (plan, mut env, _device) = fixture.good(true);
        env.swaps = Some(fixture.swaps("only one field here\n"));
        assert_eq!(refused_code(validate(&plan, &env)), "unreadable");
    }

    // ----------------------------------------------------------------------
    // load()
    // ----------------------------------------------------------------------

    #[test]
    fn load_round_trips_a_saved_plan() {
        let fixture = Fixture::new();
        let (plan, _env, _device) = fixture.good(true);
        let path = fixture.write_text(
            "plan.json",
            &serde_json::to_string(&plan).expect("plan serialises"),
        );
        let loaded = load(&path).expect("the saved plan loads");
        assert_eq!(loaded, plan);
    }

    #[test]
    fn load_refuses_a_missing_file() {
        let fixture = Fixture::new();
        let err = load(&fixture.root.join("absent.json")).expect_err("a missing plan file refuses");
        assert_eq!(err.code, "unreadable_plan");
        assert!(err.message.contains("cannot read the plan file"));
    }

    #[test]
    fn load_refuses_a_plan_file_beyond_the_size_cap() {
        let fixture = Fixture::new();
        // One byte past the cap is enough; the reader never parses it.
        let oversized = " ".repeat(MAX_PLAN_BYTES + 1);
        let path = fixture.write_text("huge.json", &oversized);
        let err = load(&path).expect_err("a plan larger than the cap refuses");
        assert_eq!(err.code, "plan_too_large");
        assert!(err.message.contains("plan file"), "{}", err.message);
    }

    #[test]
    fn an_image_larger_than_the_device_is_refused_as_too_small() {
        let fixture = Fixture::new();
        fixture.seed_stick(true);
        let device = fixture.sparse("device.img", STICK_BYTES);
        // Two sectors past the device, which is beyond the plan's own
        // size slack and therefore a `TooSmall` refusal, not a mismatch.
        let oversize = STICK_BYTES + 2 * SECTOR;
        let (image, sha) = fixture.image("image.img", oversize);
        let plan = signed(fixture.plan_for(&image, oversize, &sha));
        let env = fixture.env(Some(&device));

        let reject = validate(&plan, &env).expect_err("an image bigger than the device refuses");
        assert_eq!(reject.code, "too_small", "{}", reject.message);
    }

    #[test]
    fn load_refuses_rot() {
        let fixture = Fixture::new();
        let path = fixture.write_text("plan.json", "{");
        let err = load(&path).expect_err("rot refuses");
        assert_eq!(err.code, "malformed_plan");
        let path = fixture.write_text("plan.json", "{\"version\": 2}");
        let err = load(&path).expect_err("an incomplete plan refuses");
        assert_eq!(err.code, "malformed_plan");
    }

    // ----------------------------------------------------------------------
    // Pinned machine-facing strings
    // ----------------------------------------------------------------------

    #[test]
    fn scheme_tags_match_the_serde_wire_tags() {
        for (scheme, tag) in [(Scheme::Mbr, "mbr"), (Scheme::Gpt, "gpt")] {
            assert_eq!(scheme_tag(&scheme), tag, "scheme human tag");
            let wire = serde_json::to_value(&scheme).expect("scheme serialises");
            assert_eq!(
                wire, tag,
                "the human message cannot drift from the wire tag"
            );
        }
    }
}
