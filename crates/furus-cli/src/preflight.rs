//! Fail-closed pre-flight gates for `furus write` (S40, slice 2).
//!
//! Everything between "a plan file was named" and "`pipeline::run`
//! may touch a device" lives here. The gates run in the same order as
//! the helper's equivalent rules (see `furus-helper::validate`): a
//! bounded load and integrity check, plan semantics that do not need
//! host facts, the image's size and streaming digest, and — for any
//! plan that claims a real block device — the live device node,
//! identity and independent safety verdict.
//!
//! The CLI's test hooks are honoured without weakening a production
//! rule: `--sysfs-root`/`--mountinfo`/`--swaps` provide the facts the
//! gate judges, and `--device-file` redirects *only* the file the
//! inspection half samples (exactly as `cmd_analyze` does). A plan
//! marked `--dry-run` (`block_device: false`) with a seam is the one
//! legacy case that has no device to gate: the seam file is the whole
//! target and no real device path is ever opened.

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::FileTypeExt;
use std::path::Component;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use furus_core::error::CoreError;
use furus_core::hash::hash_file_cancellable;
use furus_core::planner;
use furus_core::safety::SafetyVerdict;
use furus_core::text::device_text;
use furus_linux::Device;
use furus_linux::Filter;
use furus_linux::SysfsRoot;
use furus_proto::PLAN_VERSION;
use furus_proto::Plan;
use furus_proto::Step;

use crate::Exit;
use crate::Fail;
use crate::HostPaths;
use crate::commands::find_device;

/// The plan-file read cap (bytes), mirroring `furus_helper::validate::MAX_PLAN_BYTES`.
/// A plan is one small document; anything past 1 MiB is hostile input or
/// the wrong file, and the cap is enforced *during* the read so
/// `--plan /dev/zero` cannot grow a buffer without bound.
pub(crate) const MAX_PLAN_BYTES: usize = 1_048_576; // 1 MiB

/// A usage failure carrying the plan-invalid class used throughout `write`.
fn invalid_plan(message: String) -> Fail {
    Fail {
        exit: Exit::Usage,
        kind: "invalid_plan",
        message,
    }
}

fn device_fail(message: String) -> Fail {
    Fail {
        exit: Exit::Device,
        kind: "device",
        message,
    }
}

/// Load a plan under the byte cap, then check the schema version and
/// the confirm hash. Every refusal here happens before any device or
/// image work; a recompute failure is fatal, never an acceptance.
pub(crate) fn load_plan(path: &Path) -> Result<Plan, Fail> {
    let mut file =
        fs::File::open(path).map_err(|source| Fail::from_core(CoreError::io(path, source)))?;
    let mut bytes = Vec::new();
    // One byte past the cap is enough to prove the file is too large
    // without reading (or allocating) any more of it.
    file.by_ref()
        .take(MAX_PLAN_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| Fail::from_core(CoreError::io(path, source)))?;
    if bytes.len() > MAX_PLAN_BYTES {
        return Err(invalid_plan(format!(
            "plan '{}' is larger than 1 MiB - a plan is a small document; rebuild the plan",
            path.display()
        )));
    }
    let parsed: Plan = serde_json::from_slice(&bytes)
        .map_err(|err| invalid_plan(format!("failed to parse plan '{}': {err}", path.display())))?;
    if parsed.version != PLAN_VERSION {
        return Err(Fail {
            exit: Exit::Usage,
            kind: "unsupported_version",
            message: format!(
                "plan '{}' carries version {}, but this build supports {}",
                path.display(),
                parsed.version,
                PLAN_VERSION
            ),
        });
    }
    let recomputed = parsed
        .confirm()
        .map_err(|err| Fail::json(format!("failed to recompute confirm hash: {err}")))?;
    if recomputed != parsed.confirm {
        return Err(Fail {
            exit: Exit::Usage,
            kind: "confirm_mismatch",
            message: format!(
                "plan '{}' confirm hash mismatch (file says {}, recomputed {}); modified after signing?",
                path.display(),
                parsed.confirm,
                recomputed
            ),
        });
    }
    Ok(parsed)
}

/// Steps that need no host facts: travel shape, format arguments and
/// the Windows User Experience text fields. The table/partition
/// consistency check stays in `commands::opener_table_kind`, which is
/// also the authority the opener uses for its partition window; an
/// `options.scheme` that merely disagrees with the steps is *not* a
/// refusal (the steps are what get stamped).
pub(crate) fn check_plan(plan: &Plan) -> Result<(), Fail> {
    if plan.steps.is_empty() {
        return Err(invalid_plan(
            "the plan has no steps - rebuild it before writing".to_owned(),
        ));
    }
    let finalize_count = plan
        .steps
        .iter()
        .filter(|step| matches!(step, Step::Finalize))
        .count();
    if finalize_count != 1 || !matches!(plan.steps.last(), Some(Step::Finalize)) {
        return Err(invalid_plan(format!(
            "the plan must hold exactly one finalize step, moreover at the end (found {finalize_count}) - rebuild it before writing"
        )));
    }

    let formatting = plan
        .steps
        .iter()
        .any(|step| matches!(step, Step::Mkfs { .. }));
    if formatting
        && let Some(label) = plan.options.label.as_deref()
        && let Err(err) =
            furus_core::fs::label::validate_label(label, plan.options.filesystem.clone())
    {
        return Err(invalid_plan(format!("{err} - rebuild the plan")));
    }

    for (index, step) in plan.steps.iter().enumerate() {
        if let Step::Mkfs {
            filesystem, label, ..
        } = step
        {
            if *filesystem != plan.options.filesystem {
                return Err(invalid_plan(format!(
                    "step {} formats as {filesystem:?} but the plan selected {:?} - rebuild the plan",
                    index + 1,
                    plan.options.filesystem
                )));
            }
            if let Some(label) = label.as_deref()
                && let Err(err) = furus_core::fs::label::validate_label(label, filesystem.clone())
            {
                return Err(invalid_plan(format!("{err} - rebuild the plan")));
            }
        }
    }

    if let Some(wue) = plan
        .options
        .windows_customization
        .as_ref()
        .filter(|wue| !wue.is_empty())
    {
        if let Some(username) = wue.local_account_username.as_deref()
            && let Err(err) = furus_core::windows::wue::validate_username(username)
        {
            return Err(invalid_plan(format!("{err} - rebuild the plan")));
        }
        if let Some(locale) = wue.regional_locale.as_deref()
            && let Err(err) = furus_core::windows::wue::validate_locale_tag(locale)
        {
            return Err(invalid_plan(format!("{err} - rebuild the plan")));
        }
    }

    // S40: the WIM edition index only applies to a `windows` (Windows
    // To Go) plan and must be 1-based, because image indices start at 1
    // (see `furus analyze`). A hand-built plan pairing the index with
    // any other bootloader — or index 0 — is refused here with the same
    // wording `set_wim_image_index` and the helper use, so it cannot
    // slip past the CLI gate.
    if let Some(index) = plan.options.wim_image_index {
        if index == 0 {
            return Err(invalid_plan(
                "image indices start at 1 (see `furus analyze`)".to_owned(),
            ));
        }
        let windows_plan = plan
            .steps
            .iter()
            .any(|step| matches!(step, Step::Bootloader { mode } if *mode == furus_proto::BootloaderMode::Windows));
        if !windows_plan {
            return Err(invalid_plan(
                "--win-image-index only applies to --bootloader windows".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Metadata plus a streaming SHA-256 check of the image the plan
/// describes. The digest is cancellable, so a large image cannot hold
/// a Ctrl-C hostage before any device is touched.
///
/// `allow_pipeline_mismatch` is the test-seam narrow exception: when
/// the caller writes through `--device-file` with `plan.options.verify`
/// on, the pipeline's own read-back verification re-checks the digest
/// (and maps its failure to exit 4). Existing seam tests exercise that
/// path with a deliberately lying digest; production never passes a
/// device file, so the exception cannot relax a real-device write.
pub(crate) fn check_image(
    plan: &Plan,
    cancel: &furus_linux::Cancel,
    allow_pipeline_mismatch: bool,
) -> Result<(), Fail> {
    // Standalone media (slice 7c) carries no image: the plan's empty
    // image placeholder is skipped here exactly as the helper's
    // `check_image` skips it. Every other plan is checked in full;
    // `standalone_plan` is false for an empty path with a bootloader
    // that transfers an image, and the explicit refusal below keeps
    // that combination fail closed.
    if planner::standalone_plan(plan) {
        return Ok(());
    }
    if plan.image.path.is_empty() {
        return Err(invalid_plan(
            "the plan carries no image reference; this bootloader transfers an \
             image - rebuild the plan"
                .to_owned(),
        ));
    }
    let path = Path::new(&plan.image.path);
    let displayed = device_text(&plan.image.path);
    let meta = fs::metadata(path).map_err(|source| {
        invalid_plan(format!(
            "image {displayed} cannot be read ({source}) - rebuild the plan"
        ))
    })?;
    if !meta.is_file() {
        return Err(invalid_plan(format!(
            "image {displayed} is not a regular file - rebuild the plan"
        )));
    }
    if meta.len() != plan.image.size_bytes {
        return Err(invalid_plan(format!(
            "image {displayed} changed size since the plan was built ({} now, {} recorded) - rebuild the plan",
            meta.len(),
            plan.image.size_bytes
        )));
    }

    let probe = cancel.as_fn();
    let flag = AtomicBool::new(false);
    if probe() {
        return Err(Fail {
            exit: Exit::Cancelled,
            kind: "cancelled",
            message: "image verification cancelled - no changes were made".to_owned(),
        });
    }
    let hashed = hash_file_cancellable(path, &flag, |_, _| {
        if probe() {
            flag.store(true, Ordering::SeqCst);
        }
    });
    match hashed {
        Ok(None) => Err(Fail {
            exit: Exit::Cancelled,
            kind: "cancelled",
            message: "image verification cancelled - no changes were made".to_owned(),
        }),
        Ok(Some(actual)) => {
            if actual != plan.image.sha256 {
                if allow_pipeline_mismatch {
                    return Ok(());
                }
                return Err(invalid_plan(format!(
                    "image {displayed} changed since the plan was built (its SHA-256 no longer matches) - rebuild the plan"
                )));
            }
            Ok(())
        }
        Err(source) => Err(Fail::from_core(source)),
    }
}

/// The live gate for any plan claiming a real block device:
///
/// 1. the path is a plain `/dev/<name>` node spelling (no traversal);
/// 2. on a live host, `lstat` really is a block device — no symlink,
///    no regular file standing in for the kernel node (fixture tests
///    skip only this OS-node check, never the spelling rule);
/// 3. the device is discovered on this sysfs root and matches the
///    plan's path, capacity (one sector of slack) and serial (an
///    exact match catches a `/dev/sdX` renumbering);
/// 4. a fresh inspection + strict verdict refuses on every safety
///    reason before any opener or pipeline step is created.
///
/// `sample` redirects only the bytes inspected (the test seam); the
/// graded device facts always come from discovery and the plan.
pub(crate) fn gate_device(
    plan: &Plan,
    paths: &HostPaths,
    sample: Option<&Path>,
) -> Result<Device, Fail> {
    if !plan.device.block_device {
        return Err(invalid_plan(
            "the plan was built with --dry-run (block_device: false); it must not be written to a real device - rebuild the plan".to_owned(),
        ));
    }
    let requested = Path::new(&plan.device.path);
    if !requested.starts_with("/dev/")
        || requested.file_name().is_none()
        || requested
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return Err(invalid_plan(format!(
            "device path {} must be a plain /dev/<name> node",
            device_text(&plan.device.path)
        )));
    }
    if paths.sysfs_root.is_none() {
        let meta = fs::symlink_metadata(requested).map_err(|source| {
            invalid_plan(format!(
                "device {} is not a block device (it cannot be found: {source})",
                device_text(&plan.device.path)
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_block_device() {
            return Err(invalid_plan(format!(
                "device {} is not a real block device",
                device_text(&plan.device.path)
            )));
        }
    }

    let sysfs: SysfsRoot = paths.sysfs();
    let devices = furus_linux::enumerate(&sysfs)
        .map(|devices| furus_linux::filter(devices, Filter { show_all: true }))
        .map_err(|core| device_fail(core.to_string()))?;
    let device = find_device(&devices, requested)?;

    let planned_size = plan.device.size_bytes.ok_or_else(|| {
        device_fail(format!(
            "device {} has no recorded size - rebuild the plan",
            device_text(&plan.device.path)
        ))
    })?;
    if planned_size.abs_diff(device.size_bytes) > u64::from(device.sector_size) {
        return Err(device_fail(format!(
            "device {} is {} now but the plan expects {} - the device changed? rebuild the plan",
            device_text(&plan.device.path),
            furus_core::human_bytes(device.size_bytes),
            furus_core::human_bytes(planned_size)
        )));
    }
    if let Some(planned_serial) = plan.device.serial.as_deref()
        && device.serial.as_deref() != Some(planned_serial)
    {
        return Err(device_fail(format!(
            "device {} has serial {:?} now but the plan expects {planned_serial:?} - the device changed? rebuild the plan",
            device_text(&plan.device.path),
            device.serial.as_deref()
        )));
    }

    let mounts = paths.mount_table()?;
    let swaps = paths.swaps()?;
    let mut sampled = device.clone();
    if let Some(sample) = sample {
        sampled.dev_path = sample.display().to_string();
    }
    let inspected = furus_linux::inspect(
        &sysfs,
        &sampled,
        &furus_linux::inspect::Options {
            mount_table: &mounts,
            swaps: &swaps,
            image_bytes: Some(plan.image.size_bytes),
            allow_fixed: plan.options.show_all,
            confirmed_serial: plan.options.confirmed_serial.as_deref(),
        },
    );
    match furus_core::safety::judge(&inspected.target) {
        SafetyVerdict::Safe => Ok(device),
        SafetyVerdict::Refuse(reason) => Err(Fail {
            exit: Exit::Safety,
            kind: "safety",
            message: reason.to_string(),
        }),
    }
}
