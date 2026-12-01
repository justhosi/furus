//! The display-independent `GuiState` view model and its planner bridge.
//!
//! Every business rule of the Furus form lives here, never in the UI
//! toolkit: which options are enabled, which defaults are selected, what
//! status text is shown, and the resulting [`furus_proto::Plan`] (or a
//! named refusal). Plan construction and every scheme/target/filesystem
//! compatibility rule go through the shared S23 planner
//! (`furus_core::planner`), and partition-layout refusals through
//! `furus_core::part::plan` — the GUI surfaces their text and never
//! re-implements the rules.

use std::fmt;
use std::path::Path;

use furus_core::image;
use furus_core::part::TableKind;
use furus_core::part::plan::{DataType, LayoutKind};
use furus_core::planner::{self, BootloaderOpt, DeviceProbe, PlanError};
use furus_core::report::ImageReport;
use furus_core::text::device_text;
use furus_core::windows::wue::host_locale_to_windows_tag;
use furus_core::windows::wue::host_timezone_to_windows_name;
use furus_linux::Device;
use furus_proto::WindowsCustomization;
use furus_proto::{Filesystem, ImageKind, ImageRef, Layout, Plan, Scheme, Step, Target};

/// The Windows-specific image handling choice shown by the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WindowsImageOption {
    /// Preserve the image's normal installation flow.
    #[default]
    Standard,
    /// Plan the portable Windows (Windows To Go) layout.
    WindowsToGo,
}

/// Display facts for the currently selected device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSelection {
    pub identity: String,
    pub path: String,
    pub size_bytes: u64,
    pub sector_size: u32,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub sysfs: String,
    pub mount_summary: String,
    /// The discovery `removable` bit: `false` marks a fixed/internal disk
    /// that only appears with "show all devices" and needs the typed
    /// serial confirmation (slice 7b).
    pub removable: bool,
    /// USB protocol version discovery read from the device node
    /// (`"2.00"`, `"3.20"`, S40.8 part b); `None` when unread or not USB.
    pub usb_version: Option<String>,
    /// Negotiated USB link speed in Mbps from the same node; `None` when
    /// unread, not USB, or fractional (`1.5`).
    pub usb_speed_mbps: Option<u32>,
}

/// Inspected image facts plus the analyzer's Windows classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootSelection {
    pub image: ImageRef,
    /// The real SHA-256 only after background hashing has completed.
    pub sha256: Option<String>,
    /// Latest background digest progress, when hashing is pending.
    pub digest_progress: Option<u8>,
    pub is_windows: bool,
    pub report: ImageReport,
}

/// Whether a boot selector plans standalone media: no image is read or
/// needed at all (Rufus 4.16 slice 7/9 part c). The GUI picks these
/// from the same Boot selection combo as every other mode; the
/// planner enforces the same set on `Options.no_image`, so the two
/// lists cannot drift.
#[must_use]
pub fn standalone_boot(bootloader: BootloaderOpt) -> bool {
    matches!(
        bootloader,
        BootloaderOpt::Freedos | BootloaderOpt::MsDos | BootloaderOpt::None
    )
}

/// The empty image reference a standalone plan seals: the proto's
/// `Plan.image` is a required field with no "no image" shape, so the
/// front end records zeroes. The planner plans no write step for
/// standalone media and no step touches the placeholder; the
/// write-time gates (helper and CLI preflight) skip the image checks
/// for exactly this shape — an empty path with a standalone
/// bootloader — and refuse an empty path with anything else.
fn imageless_ref() -> ImageRef {
    ImageRef {
        path: String::new(),
        size_bytes: 0,
        sha256: String::new(),
        kind: ImageKind::Unknown,
    }
}

/// Headless MS-DOS folder validation, delegating to the executor's
/// own gate (`furus_core::boot::msdos::check`): names matched
/// ASCII-case-insensitively, each entry a regular file by
/// `symlink_metadata` (a symlink refuses, never resolves) and within
/// the executor's read cap — the exact refusals
/// `MsDosFiles::load` applies at install time, without reading
/// bytes. The deeper path-shape rules (absolute path, no `..`,
/// symlinked ancestors) stay the helper's write-time job
/// (`furus_helper::validate::check_msdos_dir`); the GUI mirrors the
/// executor's file-level gate only and never re-writes it.
fn validate_msdos_dir(dir: &Path) -> Result<(), String> {
    furus_core::boot::msdos::check(dir).map_err(|error| error.to_string())
}

/// A state or planner error surfaced to the GUI without panicking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuiError {
    ImageInspection(String),
    Layout(String),
    NoDevice,
    NoImage,
    /// Slice 7c: the MS-DOS folder is missing, unreadable or does not
    /// hold all three system files. The message names the missing or
    /// non-regular file, mirroring
    /// `furus_core::boot::msdos::MsDosFiles::load`'s refusals.
    MsDosDir(String),
    Plan(PlanError),
    /// Slice 7b: the selected device is non-removable (fixed) and the
    /// typed serial confirmation is missing or does not match. The
    /// message names the serial field and mirrors the gate
    /// `furus_core::safety` applies at write time.
    SerialConfirmation(String),
}

impl fmt::Display for GuiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ImageInspection(message) => formatter.write_str(message),
            Self::Layout(message) => formatter.write_str(message),
            Self::NoDevice => formatter.write_str("Select a removable device before planning."),
            Self::NoImage => formatter.write_str("Select a boot image before planning."),
            Self::MsDosDir(message) => formatter.write_str(message),
            Self::Plan(error) => error.fmt(formatter),
            Self::SerialConfirmation(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for GuiError {}

/// Pure, display-independent model of the Furus form and planner bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuiState {
    pub device: Option<DeviceSelection>,
    pub image: Option<BootSelection>,
    pub image_option: WindowsImageOption,
    pub scheme: Scheme,
    pub target: Target,
    pub filesystem: Filesystem,
    pub cluster_bytes: Option<u32>,
    pub volume_label: Option<String>,
    /// True while the volume label is owned by image analysis: set when
    /// ISO metadata is applied, cleared when the user edits the field.
    /// A fresh analysis restores it even when the report has no label
    /// (then there is simply no label to track).
    pub label_is_auto: bool,
    /// The unmodified ISO volume ID from `report.labels.best()`, kept so
    /// an auto-filled label can be re-sanitized after a filesystem change.
    pub raw_image_label: Option<String>,
    pub quick_format: bool,
    pub extended_label: bool,
    /// Rufus 4.16's runtime media validation: verify the copied Windows
    /// media at boot with the pinned uefi-md5sum EFI loader. Seeded from
    /// `Config.advanced.enable_runtime_validation` at startup (S40 part
    /// b), toggled by the advanced-section checkbox, never persisted
    /// back by the GUI: the checkbox is a per-run choice.
    pub runtime_validation: bool,
    /// Read-back verification (`--verify`): re-read the written blocks
    /// after the write. Seeded once at session start from
    /// `Config.advanced.verify` (slice 7a), toggled by the
    /// advanced-section checkbox, never persisted back by the GUI.
    pub verify: bool,
    /// Linux persistence partition (`--persistence`): a 256 MiB ext4
    /// tail for live media. Only meaningful for an image whose report
    /// fills `persistence` (the analysed persistence-mode label), so
    /// the plan value is gated by [`GuiState::persistence_available`]
    /// and a fresh analysis resets the selection with the rest of the
    /// image-dependent form. No config key backs it (slice 7a), so the
    /// checkbox always starts off.
    pub persistence: bool,
    pub bad_blocks_passes: u8,
    /// Copy an ISO tree rather than writing its sectors.
    pub iso_mode: bool,
    /// Planner selector needed to express supported installer combinations.
    pub bootloader: BootloaderOpt,
    /// Slice 7c: the folder holding the user's MS-DOS system files
    /// (`--msdos-dir`), `Some` only while the MS-DOS boot mode is
    /// selected. Set by `set_msdos_dir` (the Browse button), cleared
    /// by leaving that mode and by every fresh image analysis. Stored
    /// as a plain string: the planner carries it verbatim into the
    /// plan's `options.msdos_dir` and `build_plan_inner` re-validates
    /// it headlessly through `boot::msdos::check` on every build, so a
    /// folder emptied after the pick can never seal a plan.
    pub msdos_dir: Option<String>,
    /// Windows User Experience choices from the S37 form. Kept in the
    /// headless state (never in Slint) so plan building remains pure.
    pub windows_customization: WindowsCustomization,
    /// Host locale captured when a Windows image was analysed. Kept apart
    /// from `windows_customization.regional_locale` so unchecking "match
    /// locale" does not lose the value needed when the user checks it
    /// again; cleared only by a fresh image analysis.
    pub host_locale_tag: Option<String>,
    /// Host Windows time zone name captured when a Windows image was
    /// analysed (mirrors [`GuiState::host_locale_tag`]). Kept apart from
    /// `windows_customization.time_zone` so unchecking "match timezone"
    /// does not lose the value; cleared only by a fresh image analysis.
    pub host_time_zone: Option<String>,
    /// 1-based WIM edition index chosen from the analysed image's
    /// `report.wim_images` (`None` = the WIM's boot index). Only ever
    /// written through `select_wim_image` and only consumed by plan
    /// building when the Windows To Go installer is selected; reset on
    /// every new image analysis so a stale index can never be planned.
    pub wim_image_index: Option<u32>,
    /// Slice 7b: "show all devices" was checked. Mirrors the CLI's
    /// `--show-all`: the GUI re-filters the discovered snapshot through
    /// the same `sysfs::filter` (`crates/furus-gui/src/devices.rs`) and
    /// the choice rides into the plan's `options.show_all`, which is the
    /// helper's `allow_fixed` at write time.
    pub show_all: bool,
    /// Slice 7b: the serial the user typed to confirm a non-removable
    /// (fixed) device, set by `build_plan_inner` only when the typed
    /// field satisfies the same exact case-sensitive gate
    /// `furus_core::safety` enforces at write time. A removable device
    /// never carries a confirmed serial, whatever the typed field holds.
    pub confirmed_serial: Option<String>,
    /// Slice 7b: whatever the user typed into the serial-confirmation
    /// field. Compared against the device's own serial by
    /// [`GuiState::confirm_serial`]; cleared whenever the selection
    /// changes to a different device.
    pub serial_confirmation: String,
    status: String,
    last_error: Option<GuiError>,
}

impl GuiState {
    /// Set the selected device's display facts.
    pub fn select_device(&mut self, device: &Device, mount_summary: impl Into<String>) {
        let selection = DeviceSelection {
            identity: device.identity(),
            path: device.dev_path.clone(),
            size_bytes: device.size_bytes,
            sector_size: device.sector_size,
            model: device.model.clone(),
            serial: device.serial.clone(),
            sysfs: device.sysfs.clone(),
            mount_summary: mount_summary.into(),
            removable: device.removable,
            // S40.8 part b: the link facts ride the selection so the
            // info line and the downgrade note need no second lookup.
            usb_version: device.usb_version.clone(),
            usb_speed_mbps: device.usb_speed_mbps,
        };
        // The typed serial belongs to the previously confirmed device, so a
        // genuinely different selection starts with a clean confirmation.
        // Re-selecting the *same* device (a hotplug snapshot refresh) keeps
        // what the user typed: the identity is stable across hotplug.
        let changed = self
            .device
            .as_ref()
            .is_none_or(|current| current.identity != selection.identity);
        self.device = Some(selection);
        if changed {
            self.confirmed_serial = None;
            self.serial_confirmation = String::new();
        }
        self.status = format!("Selected {}", device.dev_path);
        self.last_error = None;
    }

    /// Clear the selected device when a hotplug refresh removes it.
    pub fn clear_device(&mut self) {
        self.device = None;
        // The confirmation belongs to the (now absent) device; nothing
        // typed for it may survive onto whatever is selected next.
        self.confirmed_serial = None;
        self.serial_confirmation = String::new();
        self.status = "Selected device was disconnected.".to_string();
        self.last_error = None;
    }

    /// Mark a newly selected image as pending and clear the previous image
    /// so no plan can be built against stale facts while analysis runs.
    pub fn begin_image_analysis(&mut self, path: &Path) {
        self.image = None;
        self.last_error = None;
        self.image_option = WindowsImageOption::Standard;
        self.bootloader = BootloaderOpt::Auto;
        // Slice 7c: an image selection ends any standalone boot mode
        // (the reset above) and its MS-DOS folder with it.
        self.msdos_dir = None;
        self.iso_mode = false;
        self.scheme = Scheme::Gpt;
        self.target = Target::Uefi;
        self.filesystem = Filesystem::Fat32;
        self.volume_label = None;
        self.label_is_auto = false;
        self.raw_image_label = None;
        // A new analysis starts from stock Windows settings; the S37 form
        // is repopulated with Rufus-aligned defaults only if the image
        // turns out to be Windows (see `apply_image_metadata`).
        self.windows_customization = WindowsCustomization::default();
        self.host_locale_tag = None;
        self.host_time_zone = None;
        // The edition list of the previous image can never match the
        // next one; drop the selection with the rest of the form.
        self.wim_image_index = None;
        // Slice 7a: the persistence choice belongs to the previous
        // image's report; whether the next image supports persistence
        // is decided by its own facts.
        self.persistence = false;
        self.status = format!("Analyzing image '{}'…", path.display());
    }

    /// Apply fast image facts before the background digest is available.
    pub fn apply_image_metadata(&mut self, metadata: image::ImageMetadata, report: ImageReport) {
        let is_windows = report.is_windows;
        let raw_image_label = report.labels.best().map(str::to_string);
        let image = BootSelection {
            image: ImageRef {
                path: metadata.path,
                size_bytes: metadata.size_bytes,
                // Empty only in the view model while `sha256` is `None`; the
                // planner is explicitly gated until a genuine digest arrives.
                sha256: String::new(),
                kind: metadata.kind,
            },
            sha256: None,
            digest_progress: Some(0),
            is_windows,
            report,
        };
        let status = format!("{} (computing SHA-256… 0%)", analysis_summary(&image));
        self.image = Some(image);
        self.image_option = WindowsImageOption::Standard;
        self.bootloader = BootloaderOpt::Auto;
        // Slice 7c: the fresh analysis is an image selection; the
        // standalone MS-DOS folder can never carry over.
        self.msdos_dir = None;
        self.iso_mode = false;
        self.scheme = Scheme::Gpt;
        self.target = Target::Uefi;
        self.filesystem = if is_windows {
            Filesystem::Ntfs
        } else {
            Filesystem::Fat32
        };
        // Sanitize against the filesystem this analysis just selected, not
        // the one that happened to be on screen beforehand.
        self.raw_image_label = raw_image_label;
        self.volume_label = self.auto_label_for(&self.filesystem);
        self.label_is_auto = true;
        // S37: Rufus-aligned defaults for a Windows image. They are
        // suggestions shown in the WUE form, not a silent change to the
        // plan: the user can uncheck every one before START. A non-Windows
        // image keeps the empty default so its plan keeps its old hash.
        let defaults = if is_windows {
            windows_defaults()
        } else {
            WindowsCustomization::default()
        };
        // The host tag is captured once here and stored independently of
        // the checkbox value, so toggling "match locale" off and on again
        // restores the same tag instead of inventing a new one.
        self.host_locale_tag = defaults.regional_locale.clone();
        // Same for the host time zone (S40): captured from the host
        // environment, never from a checkbox, so "match timezone" can be
        // toggled freely without losing the name.
        self.host_time_zone = is_windows.then(host_timezone_to_windows_name).flatten();
        self.windows_customization = defaults;
        // A fresh report carries a fresh edition list: the selection from
        // the previous image can never describe these editions.
        self.wim_image_index = None;
        // Slice 7a: same reset for the persistence choice — the new
        // report alone decides whether persistence is offered again.
        self.persistence = false;
        self.status = status;
        self.last_error = None;
    }

    /// Update digest progress for the currently selected image.
    pub fn update_image_digest_progress(&mut self, percent: u8) {
        let Some(image) = self.image.as_mut() else {
            return;
        };
        if image.sha256.is_some() {
            return;
        }
        image.digest_progress = Some(percent);
        self.status = format!(
            "{} (computing SHA-256… {percent}%)",
            analysis_summary(image)
        );
    }

    /// Store the completed real digest and make planning available.
    pub fn apply_image_digest(&mut self, sha256: String) {
        let Some(image) = self.image.as_mut() else {
            return;
        };
        image.image.sha256.clone_from(&sha256);
        image.sha256 = Some(sha256);
        image.digest_progress = None;
        self.status = analysis_summary(image);
        self.last_error = None;
    }

    /// Apply facts produced by the synchronous inspector, which already
    /// includes a completed digest.
    pub fn apply_image_analysis(&mut self, info: image::ImageInfo, report: ImageReport) {
        self.apply_image_metadata(
            image::ImageMetadata {
                path: info.path,
                size_bytes: info.size_bytes,
                kind: info.kind,
            },
            report,
        );
        self.apply_image_digest(info.sha256);
    }

    /// Whether a digest is still being computed for the current image.
    /// Standalone boot modes never read the image, so a pending digest
    /// cannot hold START back for them (slice 7c).
    #[must_use]
    pub fn image_digest_pending(&self) -> bool {
        !standalone_boot(self.bootloader)
            && self
                .image
                .as_ref()
                .is_some_and(|image| image.sha256.is_none())
    }

    /// Apply a named analyzer failure, leaving the selected image absent.
    pub fn fail_image_analysis(&mut self, path: &Path, message: impl fmt::Display) {
        self.image = None;
        let error = GuiError::ImageInspection(format!(
            "Could not analyze image '{}': {message}",
            path.display()
        ));
        self.status = error.to_string();
        self.last_error = Some(error);
    }

    /// Inspect a selected image synchronously. Retained for headless callers;
    /// the desktop picker uses `begin_image_analysis` and the worker instead.
    pub fn select_image(&mut self, path: &Path, is_windows: bool) -> Result<(), GuiError> {
        self.begin_image_analysis(path);
        match image::inspect(path) {
            Ok(info) => {
                let report = ImageReport {
                    is_windows,
                    ..ImageReport::default()
                };
                self.apply_image_analysis(info, report);
                Ok(())
            }
            Err(error) => {
                self.fail_image_analysis(path, &error);
                Err(self.last_error.clone().unwrap_or(GuiError::NoImage))
            }
        }
    }

    /// Whether START is actionable; the shared planner remains the single
    /// source of truth for whether current state has a valid plan.
    #[must_use]
    pub fn start_enabled(&self) -> bool {
        let mut state = self.clone();
        // Slice 7b: the typed serial is delivered through the
        // START-opened confirmation modal, so the button must stay
        // actionable while that one gate is unsatisfied — START opens
        // the modal instead of planning, and `build_plan` still refuses
        // with [`GuiError::SerialConfirmation`] until the serial
        // actually matches. The typed value is pre-satisfied with the
        // device's own serial for this probe only; nothing is stored.
        if state.serial_confirmation_required()
            && let Some(serial) = state
                .device
                .as_ref()
                .and_then(|device| device.serial.clone())
        {
            state.serial_confirmation = serial;
        }
        state.build_plan().is_ok()
    }

    /// The typed-serial gate (PLAN §6 rule 4) for a non-removable device.
    ///
    /// `Ok(typed)` exactly when show-all is on and `typed` (trimmed once
    /// here, like the CLI's `--confirm-serial` acceptance) is non-empty
    /// and matches the device's own serial exactly — the same
    /// case-sensitive comparison `furus_core::safety::judge` applies at
    /// write time, on the same `Device.serial` field. `Err` carries the
    /// user-facing refusal, always naming the serial field.
    pub fn confirm_serial(
        show_all: bool,
        typed: &str,
        device: &DeviceSelection,
    ) -> Result<String, String> {
        if !show_all {
            return Err(
                "This device is not removable: turn on 'Show all devices' and type its serial to confirm it."
                    .to_string(),
            );
        }
        let Some(expected) = device.serial.as_deref() else {
            return Err(
                "This device is not removable and reports no serial, so it cannot be confirmed."
                    .to_string(),
            );
        };
        let typed = typed.trim();
        if typed.is_empty() {
            return Err(
                "This device is not removable: type its serial exactly in the serial field to confirm it."
                    .to_string(),
            );
        }
        if typed != expected {
            return Err(
                "The typed serial does not match this device's serial (the serial comparison is exact and case-sensitive)."
                    .to_string(),
            );
        }
        Ok(typed.to_string())
    }

    /// Whether START must open the typed-serial confirmation modal before
    /// it can plan: the selected device is non-removable (it only appears
    /// with show-all) and the typed serial does not already satisfy the
    /// [`GuiState::confirm_serial`] gate `build_plan` enforces.
    #[must_use]
    pub fn serial_confirmation_required(&self) -> bool {
        let Some(device) = self.device.as_ref() else {
            return false;
        };
        !device.removable
            && Self::confirm_serial(self.show_all, &self.serial_confirmation, device).is_err()
    }

    /// Whether the Windows image option selector should be shown/enabled.
    #[must_use]
    pub fn image_option_enabled(&self) -> bool {
        self.image.as_ref().is_some_and(|image| image.is_windows)
    }

    /// Whether the analysed image supports Linux persistence: the
    /// report's persistence-mode label (`ImageReport.persistence`) is
    /// filled. Slice 7a: this is the only gate on the persistence
    /// checkbox — the planner's own layout refusals are surfaced at
    /// plan time like every other refusal.
    #[must_use]
    pub fn persistence_available(&self) -> bool {
        self.image
            .as_ref()
            .is_some_and(|image| image.report.persistence.is_some())
    }

    /// Concise list of enabled S37 tweaks for the confirmation dialog.
    ///
    /// `None` when no Windows image is selected or every tweak is at its
    /// default, so non-Windows plans and stock Windows installs print no
    /// extra line. The labels match the CLI's `Windows customization:`
    /// output (`crates/furus-cli/src/output.rs`).
    #[must_use]
    pub fn windows_options_summary(&self) -> Option<String> {
        if !self.image_option_enabled() || self.windows_customization.is_empty() {
            return None;
        }
        let wue = &self.windows_customization;
        let mut tweaks = Vec::new();
        if wue.bypass_tpm_secure_boot_ram {
            tweaks.push("bypass-tpm".to_string());
        }
        if wue.bypass_microsoft_account {
            tweaks.push("bypass-nro".to_string());
        }
        if let Some(username) = &wue.local_account_username {
            tweaks.push(format!("local-user={username}"));
        }
        if let Some(locale) = &wue.regional_locale {
            tweaks.push(format!("locale={locale}"));
        }
        if let Some(zone) = &wue.time_zone {
            tweaks.push(format!("time-zone={zone}"));
        }
        if wue.disable_data_collection {
            tweaks.push("disable-privacy".to_string());
        }
        if wue.disable_bitlocker {
            tweaks.push("disable-bitlocker".to_string());
        }
        if wue.use_ca_2023_bootloaders {
            tweaks.push("ca-2023".to_string());
        }
        if wue.qol_tweaks {
            tweaks.push("qol-tweaks".to_string());
        }
        if wue.apply_sku_si_policy {
            tweaks.push("sku-si-policy".to_string());
        }
        (!tweaks.is_empty()).then(|| tweaks.join(", "))
    }

    /// Concise list of the enabled slice-7a format toggles (read-back
    /// verification, Linux persistence) for the confirmation dialog.
    /// `None` when both are off (or persistence was requested on an
    /// image that does not support it), so stock plans print no extra
    /// line. The labels match the CLI's `options:` output
    /// (`crates/furus-cli/src/output.rs`).
    #[must_use]
    pub fn format_options_summary(&self) -> Option<String> {
        let mut toggles = Vec::new();
        if self.verify {
            toggles.push("verify".to_string());
        }
        if self.persistence && self.persistence_available() {
            toggles.push("persistence".to_string());
        }
        (!toggles.is_empty()).then(|| toggles.join(", "))
    }

    /// Apply the image option; non-Windows images cannot select Windows To Go.
    pub fn set_image_option(&mut self, option: WindowsImageOption) -> bool {
        if !self.image_option_enabled() {
            return false;
        }
        self.image_option = option;
        if option == WindowsImageOption::WindowsToGo {
            self.bootloader = BootloaderOpt::Windows;
            self.filesystem = Filesystem::Ntfs;
        } else if self.bootloader == BootloaderOpt::Windows {
            self.bootloader = BootloaderOpt::Auto;
        }
        self.status = match option {
            WindowsImageOption::Standard => "Standard Windows installation selected.".to_string(),
            WindowsImageOption::WindowsToGo => "Windows To Go selected.".to_string(),
        };
        self.last_error = None;
        true
    }

    /// Whether the filesystem picker is editable for the current options.
    #[must_use]
    pub fn filesystem_enabled(&self) -> bool {
        self.image_option != WindowsImageOption::WindowsToGo || !self.image_option_enabled()
    }

    /// Apply a Boot selection combo choice (slice 7c).
    ///
    /// `FreeDOS`, `MS-DOS` and `None (non-bootable)` are standalone
    /// modes: they plan without any image (see [`standalone_boot`]),
    /// so the analysed image stays selected but is not read. Entering
    /// or switching between them clears stale errors and the status
    /// names the mode; leaving MS-DOS drops its folder, because the
    /// planner refuses an `msdos_dir` with any other bootloader.
    /// Image-bound modes keep the previous behaviour: the field is set
    /// and the status line is left alone.
    pub fn select_boot_mode(&mut self, bootloader: BootloaderOpt) {
        let standalone = standalone_boot(bootloader);
        self.bootloader = bootloader;
        if bootloader != BootloaderOpt::MsDos {
            self.msdos_dir = None;
        }
        if standalone {
            self.status = match bootloader {
                BootloaderOpt::Freedos => {
                    "FreeDOS selected: the media is planned without an image.".to_string()
                }
                BootloaderOpt::MsDos => {
                    "MS-DOS selected: pick the folder holding IO.SYS, MSDOS.SYS and COMMAND.COM."
                        .to_string()
                }
                _ => "Non-bootable media selected: the media is planned without an image."
                    .to_string(),
            };
        }
        self.last_error = None;
    }

    /// Apply the MS-DOS folder the user picked (slice 7c).
    ///
    /// The folder is stored verbatim — the planner carries it into the
    /// plan's `options.msdos_dir` — and validated headlessly through
    /// the executor's own gate ([`validate_msdos_dir`], i.e.
    /// `furus_core::boot::msdos::check`), so an incomplete folder
    /// surfaces immediately with an error naming the missing or
    /// non-regular file. An invalid folder is still stored (so the row
    /// shows what was picked) but `build_plan` re-validates and never
    /// seals a plan over it.
    pub fn set_msdos_dir(&mut self, dir: &Path) {
        let stored = dir.to_string_lossy().to_string();
        self.msdos_dir = Some(stored.clone());
        match validate_msdos_dir(dir) {
            Ok(()) => {
                self.status = format!(
                    "MS-DOS folder '{stored}' checked: IO.SYS, MSDOS.SYS and COMMAND.COM are present."
                );
                self.last_error = None;
            }
            Err(message) => {
                let error = GuiError::MsDosDir(message);
                self.status = error.to_string();
                self.last_error = Some(error);
            }
        }
    }

    /// One `"index: name"` label per WIM edition of the analysed image,
    /// in report order (`WimImage.index` is the 1-based index inside the
    /// WIM). Empty when the image carries no edition list.
    #[must_use]
    pub fn wim_image_labels(&self) -> Vec<String> {
        self.image
            .as_ref()
            .map(|image| {
                wim_edition_labels(&image.report)
                    .into_iter()
                    .map(|(_, label)| label)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether the edition picker should be shown: the analysed image
    /// publishes editions and the Windows To Go installer is selected.
    #[must_use]
    pub fn wim_selection_visible(&self) -> bool {
        self.image_option == WindowsImageOption::WindowsToGo
            && self.image_option_enabled()
            && !self.wim_image_labels().is_empty()
    }

    /// The label of the selected edition for the combo box, empty when
    /// nothing is selected (the combo then shows no choice).
    #[must_use]
    pub fn wim_edition_current(&self) -> String {
        let Some(image) = self.image.as_ref() else {
            return String::new();
        };
        let Some(index) = self.wim_image_index else {
            return String::new();
        };
        wim_edition_labels(&image.report)
            .into_iter()
            .find(|(candidate, _)| *candidate == index)
            .map_or_else(String::new, |(_, label)| label)
    }

    /// Apply the user's edition choice by combo label (the state-side
    /// update entry point for the UI). Unknown labels are refused and
    /// leave the selection untouched; the plan builder additionally
    /// drops any index the current report no longer contains.
    pub fn select_wim_image(&mut self, label: &str) -> bool {
        let Some(image) = self.image.as_ref() else {
            return false;
        };
        let Some(index) = wim_edition_labels(&image.report)
            .into_iter()
            .find(|(_, candidate)| candidate == label)
            .map(|(index, _)| index)
        else {
            return false;
        };
        self.wim_image_index = Some(index);
        true
    }

    /// Best-effort label for `filesystem` derived from the ISO volume ID.
    /// An absent or wholly unstorable label means "no label", matching the
    /// form's empty-entry behaviour.
    fn auto_label_for(&self, filesystem: &Filesystem) -> Option<String> {
        self.raw_image_label
            .as_deref()
            .map(|raw| furus_core::fs::label::sanitize_label(raw, filesystem.clone()))
            .filter(|label| !label.is_empty())
    }

    /// Apply a user-edited volume label. Empty input means "no label", and
    /// editing ends auto tracking of the analyzer's ISO label.
    pub fn set_volume_label(&mut self, label: impl Into<String>) {
        let label = label.into();
        self.volume_label = (!label.is_empty()).then_some(label);
        self.label_is_auto = false;
    }

    /// Select the data filesystem, keeping the volume label storable.
    ///
    /// An auto-filled label is always re-derived from the raw ISO volume
    /// ID for the new filesystem. A manual label is left alone while it
    /// stays valid; a label the new filesystem cannot store is
    /// re-sanitized in place. Re-sanitizing a manual label does **not**
    /// hand tracking back to the analyzer: the user still owns that text
    /// and may edit it again at any time.
    pub fn select_filesystem(&mut self, filesystem: Filesystem) {
        self.filesystem = filesystem;
        if self.label_is_auto {
            self.volume_label = self.auto_label_for(&self.filesystem);
            return;
        }
        let Some(label) = self.volume_label.as_deref() else {
            return;
        };
        if furus_core::fs::label::validate_label(label, self.filesystem.clone()).is_err() {
            let clean = furus_core::fs::label::sanitize_label(label, self.filesystem.clone());
            self.volume_label = (!clean.is_empty()).then_some(clean);
        }
    }

    /// The most recent status or planner/inspection refusal text.
    #[must_use]
    pub fn status_text(&self) -> &str {
        &self.status
    }

    /// Build the current plan, storing a user-readable result status.
    pub fn build_plan(&mut self) -> Result<Plan, GuiError> {
        self.build_plan_with_bootloader(self.bootloader)
    }

    /// Build through the shared planner using a specific bootloader selector.
    pub fn build_plan_with_bootloader(
        &mut self,
        bootloader: BootloaderOpt,
    ) -> Result<Plan, GuiError> {
        let result = self.build_plan_inner(bootloader);
        match &result {
            Ok(_) => {
                self.status = "Plan ready.".to_string();
                self.last_error = None;
            }
            Err(error) => {
                self.status = error.to_string();
                self.last_error = Some(error.clone());
            }
        }
        result
    }

    /// Return the provisional plan or the named refusal for current state.
    pub fn plan_result(&mut self) -> Result<Plan, GuiError> {
        if let Some(error) = &self.last_error {
            return Err(error.clone());
        }
        self.build_plan()
    }

    /// The planner selector the form resolves: standalone boot modes
    /// plan exactly as picked (slice 7c), everything else routes a
    /// Windows To Go installer through the Windows (WIM-applying)
    /// bootloader.
    fn effective_bootloader(&self, requested: BootloaderOpt) -> BootloaderOpt {
        if standalone_boot(requested) {
            requested
        } else if self.image_option_enabled()
            && self.image_option == WindowsImageOption::WindowsToGo
        {
            BootloaderOpt::Windows
        } else {
            requested
        }
    }

    fn build_plan_inner(&mut self, bootloader: BootloaderOpt) -> Result<Plan, GuiError> {
        // Clone the selection up front: the gate below stores the derived
        // confirmation back into `self`, which would conflict with the
        // borrow otherwise.
        let device = self.device.as_ref().ok_or(GuiError::NoDevice)?.clone();
        // Slice 7c: standalone boot modes plan without any image — the
        // image gate, its digest checks and the analysed image's facts
        // all apply only to image-bound modes.
        let standalone = standalone_boot(bootloader);
        let image = if standalone {
            None
        } else {
            let image = self
                .image
                .as_ref()
                .ok_or_else(|| self.last_error.clone().unwrap_or(GuiError::NoImage))?
                .clone();
            let Some(sha256) = image.sha256.as_deref() else {
                return Err(GuiError::ImageInspection(
                    "Image SHA-256 is still being computed.".to_string(),
                ));
            };
            if sha256.len() != 64
                || !sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(GuiError::ImageInspection(
                    "Image SHA-256 is not a valid lowercase hexadecimal digest.".to_string(),
                ));
            }
            Some(image)
        };
        // Slice 7b: the typed-serial gate for a device that only appears
        // with show-all. `self.confirmed_serial` is derived fresh on every
        // plan build, so a stale confirmation can never ride into a plan:
        // a removable device never carries one, and a fixed device carries
        // the typed serial only after the same exact case-sensitive match
        // `furus_core::safety::judge` re-applies at write time (rule 11,
        // through `options.show_all` = `allow_fixed`).
        self.confirmed_serial = if device.removable {
            None
        } else {
            Some(
                Self::confirm_serial(self.show_all, &self.serial_confirmation, &device)
                    .map_err(GuiError::SerialConfirmation)?,
            )
        };
        let probe = DeviceProbe {
            path: device.path.clone(),
            exists: true,
            block_device: true,
            error: None,
            facts: Some(planner::DeviceFacts {
                size_bytes: device.size_bytes,
                serial: device.serial.clone(),
                model: device.model.clone(),
                sysfs: device.sysfs.clone(),
            }),
        };
        let device_ref = planner::device_ref(&probe, false).map_err(GuiError::Plan)?;
        // S37 slice 5: carry the form's value only for a Windows image with
        // at least one chosen tweak. Every other case keeps the `None`
        // serialization (and confirm hash) from before S37. Standalone
        // plans carry none either (slice 7c): no image is installed, so
        // the Windows User Experience form has no meaning there.
        let windows_customization =
            if !standalone && self.image_option_enabled() && !self.windows_customization.is_empty()
            {
                Some(self.windows_customization.clone())
            } else {
                None
            };
        let bootloader = self.effective_bootloader(bootloader);
        // Slice 7c: the MS-DOS folder rides into the plan only for the
        // MS-DOS bootloader (`select_boot_mode` clears it on every other
        // choice) and only after the executor's own metadata gate passes —
        // an incomplete or emptied folder fails closed here, naming the
        // missing file, never as a sealed plan.
        let msdos_dir = if bootloader == BootloaderOpt::MsDos {
            let dir = self
                .msdos_dir
                .clone()
                .filter(|dir| !dir.is_empty())
                .ok_or_else(|| {
                    GuiError::MsDosDir(
                        "MS-DOS needs a folder holding the user's IO.SYS, MSDOS.SYS and \
                         COMMAND.COM; pick one with the Browse button."
                            .to_string(),
                    )
                })?;
            validate_msdos_dir(Path::new(&dir)).map_err(GuiError::MsDosDir)?;
            Some(dir)
        } else {
            None
        };
        // S40: carry the edition index only for the Windows (WIM-applying)
        // installer and only while the selected index is still in the
        // analysed report's edition list. Every other case keeps the
        // `None` serialization (and confirm hash) from before S40; the
        // planner re-validates through `set_wim_image_index`.
        let wim_image_index = if bootloader == BootloaderOpt::Windows {
            image.as_ref().and_then(|image| {
                self.wim_image_index.filter(|index| {
                    image
                        .report
                        .wim_images
                        .iter()
                        .any(|edition| &edition.index == index)
                })
            })
        } else {
            None
        };
        let options = planner::Options {
            scheme: self.scheme.clone(),
            target: self.target.clone(),
            // `planner::build` pins NTFS for `BootloaderOpt::Windows`
            // whatever is asked here; the GUI never re-implements the pin.
            filesystem: self.filesystem.clone(),
            label: self.volume_label.clone(),
            cluster_bytes: self.cluster_bytes,
            quick_format: self.quick_format,
            // Slice 7c: standalone media never transfers an image, so the
            // copy-mode flag is meaningless there and is pinned off.
            iso_mode: if standalone { false } else { self.iso_mode },
            bootloader,
            msdos_dir,
            // Slice 7c: standalone media (no image) for the FreeDOS,
            // MS-DOS and non-bootable selectors; `planner::build` refuses
            // the flag with any other bootloader, so the GUI's list and
            // the planner's cannot drift.
            no_image: standalone,
            bad_blocks: self.bad_blocks_passes > 0,
            // S40 slice 7 part a: the advanced checkboxes' choices ride
            // into the sealed plan; `false` keeps the pre-S40 bytes.
            verify: self.verify,
            // Persistence rides into the plan only while the analysed
            // image's report declares a persistence mode; an
            // unsupported image keeps the plan value `false` whatever
            // the state field said.
            persistence: self.persistence && self.persistence_available(),
            // Slice 7b: "show all devices" and the typed-serial
            // confirmation ride into the sealed plan exactly like the
            // CLI's `--show-all` / `--confirm-serial`; the helper
            // re-judges them through `furus_core::safety::judge`.
            show_all: self.show_all,
            confirmed_serial: self.confirmed_serial.clone(),
            windows_customization,
            wim_image_index,
            // S40 part b: the advanced checkbox's choice rides into the
            // sealed plan; `false` keeps the pre-S40 bytes.
            runtime_validation: self.runtime_validation,
            // S40 slice 6 part b: the extended-label checkbox's choice
            // rides into the sealed plan; `false` keeps the pre-S40 bytes.
            extended_label: self.extended_label,
        };
        // Slice 7c: a standalone plan seals the empty image reference
        // (see `imageless_ref`); an image-bound plan seals the analysed
        // image's own reference.
        let image_ref = image
            .as_ref()
            .map(|image| image.image.clone())
            .unwrap_or_else(imageless_ref);
        let plan = planner::build(device_ref, image_ref, &options).map_err(GuiError::Plan)?;
        check_layout(&plan, &device)?;
        Ok(plan)
    }
}

/// Surface, at plan time, the refusals `furus_core::part::plan` raises
/// for the sealed plan's mkpart geometry — the same `request` + `plan`
/// pair `pipeline::mkpart` runs at write time (including the
/// GPT-only `windows-to-go` layout). The `CoreError` text is surfaced
/// verbatim in [`GuiError::Layout`]; the GUI never re-writes the rule.
fn check_layout(plan: &Plan, device: &DeviceSelection) -> Result<(), GuiError> {
    let Some((scheme, layout)) = plan.steps.iter().find_map(|step| match step {
        Step::Mkpart { scheme, layout } => Some((scheme, layout)),
        _ => None,
    }) else {
        return Ok(());
    };
    let request = furus_core::part::plan::request(
        layout_kind(layout),
        table_kind(scheme),
        device.sector_size,
        device.size_bytes,
        data_type(&plan.options.filesystem),
    )
    .map_err(|error| GuiError::Layout(error.to_string()))?;
    furus_core::part::plan::plan(&request).map_err(|error| GuiError::Layout(error.to_string()))?;
    Ok(())
}

impl Default for GuiState {
    fn default() -> Self {
        Self {
            device: None,
            image: None,
            image_option: WindowsImageOption::Standard,
            scheme: Scheme::Gpt,
            target: Target::Uefi,
            filesystem: Filesystem::Fat32,
            cluster_bytes: None,
            volume_label: None,
            label_is_auto: false,
            raw_image_label: None,
            quick_format: true,
            extended_label: false,
            runtime_validation: false,
            verify: false,
            persistence: false,
            bad_blocks_passes: 0,
            iso_mode: false,
            bootloader: BootloaderOpt::Auto,
            msdos_dir: None,
            windows_customization: WindowsCustomization::default(),
            host_locale_tag: None,
            host_time_zone: None,
            wim_image_index: None,
            show_all: false,
            confirmed_serial: None,
            serial_confirmation: String::new(),
            status: "Select a device and boot image.".to_string(),
            last_error: None,
        }
    }
}

/// Rufus-aligned starting choices for a freshly analysed Windows image.
///
/// Source of truth is the host environment via `host_locale_to_windows_tag`:
/// when no POSIX locale can be mapped the form leaves the locale unset
/// rather than inventing a tag. The S40 choices default to Rufus 4.16's
/// fresh-install option mask `0x15` (`0x1|0x4|0x10`): no time zone is
/// set, and the QoL (`0x1000`) and SkuSiPolicy (`0x400`) options stay
/// off. Every default is a suggestion the user may clear in the S37
/// modal before START.
fn windows_defaults() -> WindowsCustomization {
    WindowsCustomization {
        bypass_tpm_secure_boot_ram: true,
        bypass_microsoft_account: true,
        local_account_username: None,
        regional_locale: host_locale_to_windows_tag(),
        disable_data_collection: true,
        disable_bitlocker: true,
        use_ca_2023_bootloaders: false,
        // Rufus 4.16's fresh-install mask 0x15 leaves the three S40
        // choices unset: no `<TimeZone>`, QoL and SkuSiPolicy unchecked.
        time_zone: None,
        qol_tweaks: false,
        apply_sku_si_policy: false,
    }
}

/// A user-facing summary of analyzer facts; planning remains in `GuiState`
/// and the shared planner.
fn analysis_summary(image: &BootSelection) -> String {
    let report = &image.report;
    let boot_modes = match (report.has_bios, report.has_efi) {
        (true, true) => "BIOS/UEFI",
        (true, false) => "BIOS",
        (false, true) => "UEFI",
        (false, false) => "no BIOS/UEFI boot path",
    };
    let windows = if report.is_windows {
        let version = report.windows_version.as_deref().map_or_else(
            || "Windows".to_string(),
            |version| format!("Windows {version}"),
        );
        let edition = report
            .wim_images
            .first()
            .and_then(|edition| edition.display_name.as_deref().or(edition.name.as_deref()));
        match edition {
            Some(edition) => format!("{version} / {edition}"),
            None => version,
        }
    } else {
        report
            .distro
            .as_deref()
            .unwrap_or("non-Windows image")
            .to_string()
    };
    let distro = report
        .distro
        .as_deref()
        .map(|distro| format!(" — distro: {distro}"))
        .unwrap_or_default();
    let mut summary = format!(
        "Analyzed: {} — {windows} — {boot_modes}{distro}",
        report.kind
    );
    // S40 slice 4b: the offline Secure Boot audit result joins the same
    // status text as a multi-line block ([`secure_boot_notice`]); a
    // fresh analysis rebuilds the summary, so an audited-clean image
    // carries no stale notice.
    if let Some(notice) = secure_boot_notice(report) {
        summary.push('\n');
        summary.push_str(&notice);
    }
    summary
}

/// The S40 Secure Boot audit findings as a compact multi-line status
/// block: a `Secure Boot: N warning(s)` head, then up to three
/// `<path>: <detail>` findings, then `... and N more` when truncated.
/// `None` for an audited-clean image (and for the audit-capped "not
/// seen" case, which reports no findings either). Each finding's `path`
/// and `detail` route through [`furus_core::text::device_text`] like
/// every other image-derived display string, so the block stays ASCII;
/// the established display surface is the multi-line `status` text — no
/// banner element, no new colour.
#[must_use]
fn secure_boot_notice(report: &ImageReport) -> Option<String> {
    const MAX_FINDINGS: usize = 3;
    let warnings = &report.secure_boot_warnings;
    if warnings.is_empty() {
        return None;
    }
    let count = warnings.len();
    let plural = if count == 1 { "" } else { "s" };
    let mut lines = vec![format!("Secure Boot: {count} warning{plural}")];
    for finding in warnings.iter().take(MAX_FINDINGS) {
        lines.push(format!(
            "  {}: {}",
            device_text(&finding.path),
            device_text(&finding.detail)
        ));
    }
    if count > MAX_FINDINGS {
        lines.push(format!("  ... and {} more", count - MAX_FINDINGS));
    }
    Some(lines.join("\n"))
}

/// One `(index, "index: name")` pair per WIM edition, in report order:
/// the pairing the edition combo shows and maps back through
/// `GuiState::select_wim_image`. An edition with neither a display name
/// nor a `<NAME>` is shown by its bare index.
fn wim_edition_labels(report: &ImageReport) -> Vec<(u32, String)> {
    report
        .wim_images
        .iter()
        .map(|edition| {
            let label = match edition.display_name.as_deref().or(edition.name.as_deref()) {
                Some(name) => format!("{}: {name}", edition.index),
                None => edition.index.to_string(),
            };
            (edition.index, label)
        })
        .collect()
}

/// `Scheme` to the shared layout planner's `TableKind`: the same wire
/// mapping `furus-cli` and `pipeline::mkpart` write at their boundaries.
fn table_kind(scheme: &Scheme) -> TableKind {
    match scheme {
        Scheme::Mbr => TableKind::Mbr,
        Scheme::Gpt => TableKind::Gpt,
    }
}

/// `Layout` to the shared layout planner's `LayoutKind`: the same wire
/// mapping `pipeline::steps::layout_kind_of` writes.
fn layout_kind(layout: &Layout) -> LayoutKind {
    match layout {
        Layout::Single => LayoutKind::Single,
        Layout::UefiNtfs => LayoutKind::UefiNtfs,
        Layout::WindowsToGo => LayoutKind::WindowsToGo,
        Layout::Persistence => LayoutKind::Persistence,
    }
}

/// The `data` partition type for the plan's filesystem: the same wire
/// mapping `pipeline::mkpart::data_type_of` writes.
fn data_type(filesystem: &Filesystem) -> DataType {
    match filesystem {
        Filesystem::Fat32 => DataType::Fat32,
        Filesystem::Exfat => DataType::Exfat,
        Filesystem::Ntfs => DataType::Ntfs,
        Filesystem::Ext2 | Filesystem::Ext3 | Filesystem::Ext4 => DataType::Linux,
        Filesystem::Udf => DataType::MicrosoftBasicData,
    }
}

/// Convert a discovered Linux device to the shared planner probe shape.
#[must_use]
pub fn device_probe_from_device(device: &Device) -> DeviceProbe {
    DeviceProbe {
        path: device.dev_path.clone(),
        exists: true,
        block_device: true,
        error: None,
        facts: Some(planner::DeviceFacts {
            size_bytes: device.size_bytes,
            serial: device.serial.clone(),
            model: device.model.clone(),
            sysfs: device.sysfs.clone(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use furus_core::fs::label::validate_label;
    use furus_core::image;
    use furus_core::part::TableKind;
    use furus_core::part::plan::{self, DataType, LayoutKind};
    use furus_core::planner::{BootloaderOpt, PlanError};
    use furus_core::report::{ImageReport, Labels, WimImage};
    use furus_core::uefi_sb::SecureBootFinding;
    use furus_core::windows::wue::host_locale_to_windows_tag;
    use furus_core::windows::wue::host_timezone_to_windows_name;
    use furus_linux::{Device, Partition, Transport};
    use furus_proto::{
        BootloaderMode, Filesystem, ImageKind, Layout, Scheme, Step, Target, WindowsCustomization,
        WriteMode,
    };

    use super::{
        GuiError, GuiState, WindowsImageOption, device_probe_from_device, secure_boot_notice,
        windows_defaults,
    };

    static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);

    struct ImageFile(PathBuf);

    impl ImageFile {
        fn at(extension: &str) -> PathBuf {
            let serial = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
            std::env::temp_dir().join(format!(
                "furus-gui-state-{}-{serial}.{extension}",
                std::process::id()
            ))
        }

        /// A sector image with no recognised container magic.
        fn raw() -> Self {
            let path = Self::at("img");
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .expect("create unique raw fixture");
            std::io::Write::write_all(&mut file, &[0xA5; 4096]).expect("write raw fixture");
            Self(path)
        }

        /// A file shorter than every detection probe: `ImageKind::Unknown`.
        fn unknown() -> Self {
            let path = Self::at("img");
            fs::write(&path, []).expect("write empty fixture");
            Self(path)
        }

        /// A synthetic ISO9660 image (`CD001` at 0x8001).
        fn iso() -> Self {
            let path = Self::at("iso");
            let mut bytes = vec![0; 0x9000];
            bytes[0x8001..0x8006].copy_from_slice(b"CD001");
            fs::write(&path, bytes).expect("write ISO fixture");
            Self(path)
        }
    }

    impl Drop for ImageFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn sample_device() -> Device {
        Device {
            sysfs: "/sys/class/block/sdz".to_string(),
            name: "sdz".to_string(),
            dev_path: "/dev/sdz".to_string(),
            size_bytes: 32_010_928_128,
            sector_size: 512,
            physical_sector_size: 4096,
            removable: true,
            read_only: false,
            usb: true,
            vendor: Some("Furus".to_string()),
            model: Some("Test Stick".to_string()),
            serial: Some("ABC123".to_string()),
            transport: Transport::Usb,
            partition_table: None,
            vid_pid: Some("1234:5678".to_string()),
            port_path: Some("usb-1:2".to_string()),
            usb_version: None,
            usb_speed_mbps: None,
            partitions: vec![Partition {
                name: "sdz1".to_string(),
                number: Some(1),
                size_bytes: 1_048_576,
                fstype: Some("vfat".to_string()),
            }],
        }
    }

    fn selected_state(image: &ImageFile, is_windows: bool) -> GuiState {
        let mut state = GuiState::default();
        state.select_device(&sample_device(), "not mounted");
        state
            .select_image(&image.0, is_windows)
            .expect("inspect test image");
        state
    }

    /// The same stick with the removable bit cleared: a fixed/internal
    /// disk that only a `show_all` discovery can list (slice 7b).
    fn fixed_sample_device() -> Device {
        let mut device = sample_device();
        device.removable = false;
        device.usb = false;
        device.transport = Transport::Sata;
        device
    }

    /// A ready-to-plan form around an arbitrary device; the fixture file
    /// stays alive with the returned state's caller.
    fn selected_state_with_device(image: &ImageFile, device: &Device) -> GuiState {
        let mut state = GuiState::default();
        state.select_device(device, "not mounted");
        state
            .select_image(&image.0, false)
            .expect("inspect test image");
        state
    }

    /// A selected device plus an inspected image whose analyzer report
    /// carries a chosen ISO volume ID, so `plan()` is immediately live.
    fn analyzed_state_with_label(image: &ImageFile, is_windows: bool, label: &str) -> GuiState {
        let info = image::inspect(&image.0).expect("inspect test image");
        let mut state = GuiState::default();
        state.select_device(&sample_device(), "not mounted");
        state.apply_image_analysis(
            info,
            ImageReport {
                kind: "iso".to_string(),
                is_windows,
                labels: Labels {
                    primary: Some(label.to_string()),
                    ..Labels::default()
                },
                ..ImageReport::default()
            },
        );
        state
    }

    /// A selected device plus an analysed Windows image whose report
    /// carries a two-edition WIM list, so the edition picker is live.
    fn analyzed_windows_state_with_editions(image: &ImageFile) -> GuiState {
        let info = image::inspect(&image.0).expect("inspect test image");
        let mut state = GuiState::default();
        state.select_device(&sample_device(), "not mounted");
        state.apply_image_analysis(
            info,
            ImageReport {
                kind: "iso".to_string(),
                is_windows: true,
                labels: Labels {
                    primary: Some("W11".to_string()),
                    ..Labels::default()
                },
                wim_images: vec![
                    WimImage {
                        index: 1,
                        name: Some("Windows 11 Home".to_string()),
                        display_name: None,
                        description: None,
                    },
                    WimImage {
                        index: 2,
                        name: Some("Windows 11 Pro".to_string()),
                        display_name: None,
                        description: None,
                    },
                ],
                ..ImageReport::default()
            },
        );
        state
    }

    fn bootloader(plan: &furus_proto::Plan) -> Option<&BootloaderMode> {
        plan.steps.iter().find_map(|step| match step {
            Step::Bootloader { mode } => Some(mode),
            _ => None,
        })
    }

    fn write_mode(plan: &furus_proto::Plan) -> Option<&WriteMode> {
        plan.steps.iter().find_map(|step| match step {
            Step::Write { mode } => Some(mode),
            _ => None,
        })
    }

    fn mkfs(plan: &furus_proto::Plan) -> Option<&Filesystem> {
        plan.steps.iter().find_map(|step| match step {
            Step::Mkfs { filesystem, .. } => Some(filesystem),
            _ => None,
        })
    }

    #[test]
    fn clearing_a_hot_unplugged_device_removes_it_from_planning_state() {
        let mut state = GuiState::default();
        state.select_device(&sample_device(), "not mounted");

        state.clear_device();

        assert!(state.device.is_none());
        assert_eq!(state.status_text(), "Selected device was disconnected.");
        assert!(matches!(state.build_plan(), Err(GuiError::NoDevice)));
    }

    /// Slice 7b: a non-removable (fixed) device is fail-closed until the
    /// user types the device's own serial exactly; on success the typed
    /// serial rides into the sealed plan together with `show_all`.
    #[test]
    fn fixed_device_refuses_until_the_serial_is_typed_exactly() {
        let image = ImageFile::raw();
        let mut state = selected_state_with_device(&image, &fixed_sample_device());

        // Without show-all the gate is unsatisfiable and fails closed
        // (the error names the serial field, not a generic refusal).
        let error = state.build_plan().expect_err("no show-all, no plan");
        assert!(matches!(error, GuiError::SerialConfirmation(_)), "{error}");
        assert!(error.to_string().contains("serial"), "{error}");
        assert!(state.confirmed_serial.is_none());

        state.show_all = true;
        // No typed serial yet.
        let error = state.build_plan().expect_err("no typed serial");
        assert!(matches!(error, GuiError::SerialConfirmation(_)), "{error}");
        assert!(error.to_string().contains("serial"), "{error}");
        // A case-shifted serial mirrors the CLI's exact comparison.
        state.serial_confirmation = "abc123".to_string();
        let error = state.build_plan().expect_err("case-shifted serial");
        assert!(matches!(error, GuiError::SerialConfirmation(_)), "{error}");
        assert!(error.to_string().contains("serial"), "{error}");
        assert!(
            error.to_string().contains("case-sensitive"),
            "the mismatch names the comparison rule: {error}"
        );

        state.serial_confirmation = " ABC123 ".to_string();
        let plan = state.build_plan().expect("the trimmed serial matches");
        assert_eq!(plan.options.confirmed_serial.as_deref(), Some("ABC123"));
        assert!(plan.options.show_all);
        assert_eq!(state.confirmed_serial.as_deref(), Some("ABC123"));
    }

    /// Slice 7b: a device that never needed show-all never carries a
    /// confirmed serial, whatever the typed field holds.
    #[test]
    fn removable_device_never_carries_a_confirmed_serial() {
        let image = ImageFile::raw();
        let mut state = selected_state_with_device(&image, &sample_device());
        state.show_all = true;
        state.serial_confirmation = "ABC123".to_string();

        let plan = state.build_plan().expect("removable device needs no gate");
        assert_eq!(plan.options.confirmed_serial, None);
        assert!(state.confirmed_serial.is_none());
        assert!(plan.options.show_all);
        // And with show-all off the choice is simply absent.
        state.show_all = false;
        let plan = state.build_plan().expect("the default plan");
        assert_eq!(plan.options.confirmed_serial, None);
        assert!(!plan.options.show_all);
    }

    /// The typed confirmation belongs to one device: the same device
    /// re-selected by a hotplug refresh keeps it, a different identity
    /// starts clean.
    #[test]
    fn selecting_a_different_device_resets_the_typed_confirmation() {
        let mut state = GuiState::default();
        state.select_device(&sample_device(), "not mounted");
        state.serial_confirmation = "ABC123".to_string();
        state.confirmed_serial = Some("ABC123".to_string());

        // Same identity (hotplug refresh): the typed serial survives.
        state.select_device(&sample_device(), "mounted now");
        assert_eq!(state.serial_confirmation, "ABC123");
        assert_eq!(state.confirmed_serial.as_deref(), Some("ABC123"));

        // A different device: clean confirmation, fail-closed again.
        let mut other = sample_device();
        other.name = "sdy".to_string();
        other.dev_path = "/dev/sdy".to_string();
        other.serial = Some("ZZZ9".to_string());
        state.select_device(&other, "not mounted");
        assert!(state.serial_confirmation.is_empty());
        assert!(state.confirmed_serial.is_none());
    }

    #[test]
    fn serial_confirmation_required_tracks_the_gate() {
        let mut state = GuiState::default();
        state.select_device(&sample_device(), "not mounted");
        assert!(
            !state.serial_confirmation_required(),
            "a removable device never needs confirmation"
        );
        state.show_all = true;
        assert!(!state.serial_confirmation_required());

        let mut fixed = GuiState::default();
        fixed.select_device(&fixed_sample_device(), "not mounted");
        assert!(
            fixed.serial_confirmation_required(),
            "a fixed device with nothing typed needs the modal"
        );
        fixed.serial_confirmation = "ABC123".to_string();
        assert!(
            fixed.serial_confirmation_required(),
            "show-all is still off: the gate is unsatisfiable"
        );
        fixed.show_all = true;
        assert!(
            !fixed.serial_confirmation_required(),
            "the typed serial satisfies the gate"
        );
        fixed.serial_confirmation = "ABC12".to_string();
        assert!(fixed.serial_confirmation_required(), "a mismatch does not");
    }

    /// START must be able to open the serial modal while the gate is
    /// unsatisfied, but planning itself stays fail-closed; a fixed
    /// device that reports no serial can never be enabled.
    #[test]
    fn start_enabled_stays_actionable_only_while_the_modal_can_supply_the_serial() {
        let image = ImageFile::raw();
        let mut state = selected_state_with_device(&image, &fixed_sample_device());
        state.show_all = true;
        assert!(
            state.start_enabled(),
            "START opens the serial confirmation modal"
        );
        assert!(
            matches!(state.build_plan(), Err(GuiError::SerialConfirmation(_))),
            "planning itself stays fail-closed"
        );

        let mut no_serial = fixed_sample_device();
        no_serial.serial = None;
        let mut state = selected_state_with_device(&image, &no_serial);
        state.show_all = true;
        assert!(
            !state.start_enabled(),
            "a fixed device without a serial can never be confirmed"
        );
    }

    #[test]
    fn windows_iso_enables_the_image_option_defaults_and_builds_the_windows_plan() {
        let image = ImageFile::iso();
        let mut state = selected_state(&image, true);
        assert_eq!(
            state.image.as_ref().expect("image").image.kind,
            ImageKind::Iso
        );

        assert!(state.image_option_enabled());
        assert_eq!(state.image_option, WindowsImageOption::Standard);
        assert!(
            state.set_image_option(WindowsImageOption::WindowsToGo),
            "Windows To Go must be selectable on a Windows image"
        );
        assert_eq!(state.image_option, WindowsImageOption::WindowsToGo);
        assert!(state.set_image_option(WindowsImageOption::Standard));
        assert_eq!(state.scheme, Scheme::Gpt);
        assert_eq!(state.target, Target::Uefi);
        assert_eq!(state.filesystem, Filesystem::Ntfs);

        // The standard install flow copies the image tree and pairs the
        // installer with it.
        state.iso_mode = true;
        let plan = state.build_plan().expect("standard Windows plan");
        assert_eq!(plan.options.scheme, Scheme::Gpt);
        assert_eq!(plan.options.target, Target::Uefi);
        assert_eq!(plan.options.filesystem, Filesystem::Ntfs);
        assert_eq!(write_mode(&plan), Some(&WriteMode::Copy));
        assert!(
            bootloader(&plan).is_some(),
            "the plan carries the Windows bootloader step"
        );

        // The Windows bootloader path itself: the WIM-applying installer.
        state.set_image_option(WindowsImageOption::WindowsToGo);
        let plan = state.build_plan().expect("Windows bootloader plan");
        assert_eq!(bootloader(&plan), Some(&BootloaderMode::Windows));
    }

    #[test]
    fn windows_iso_applies_rufus_aligned_wue_defaults_and_reanalysis_resets_them() {
        let image = ImageFile::iso();
        let mut state = selected_state(&image, true);

        assert_eq!(state.windows_customization, windows_defaults());
        assert!(state.windows_customization.bypass_tpm_secure_boot_ram);
        assert!(state.windows_customization.bypass_microsoft_account);
        assert!(state.windows_customization.local_account_username.is_none());
        assert_eq!(
            state.windows_customization.regional_locale,
            host_locale_to_windows_tag(),
            "the host tag is reused verbatim, never invented from the checkbox"
        );
        assert_eq!(state.host_locale_tag, host_locale_to_windows_tag());
        assert_eq!(
            state.host_time_zone,
            host_timezone_to_windows_name(),
            "the host zone is captured verbatim, never invented from the checkbox"
        );
        let host_tag = state.host_locale_tag.clone();
        // Unchecking "match locale" changes only the plan value; the
        // captured host tag must survive so re-checking restores it.
        state.windows_customization.regional_locale = None;
        assert_eq!(state.host_locale_tag, host_tag);
        state.windows_customization.regional_locale = host_tag.clone();
        assert!(state.windows_customization.disable_data_collection);
        assert!(state.windows_customization.disable_bitlocker);
        assert!(!state.windows_customization.use_ca_2023_bootloaders);
        let summary = state.windows_options_summary().expect("windows summary");
        assert!(summary.contains("bypass-tpm"), "{summary}");
        assert!(summary.contains("disable-bitlocker"), "{summary}");

        state.iso_mode = true;
        let plan = state.build_plan().expect("windows plan");
        assert_eq!(plan.options.windows_customization, Some(windows_defaults()));

        // A fresh analysis drops the choices before the new image is known.
        state.begin_image_analysis(&image.0);
        assert_eq!(state.windows_customization, WindowsCustomization::default());
        assert_eq!(state.host_locale_tag, None);
        assert_eq!(state.host_time_zone, None);
        assert!(state.windows_options_summary().is_none());

        // A non-Windows image keeps the empty default and the old plan hash.
        let info = image::inspect(&image.0).expect("inspect test image");
        state.apply_image_analysis(
            info,
            ImageReport {
                is_windows: false,
                ..ImageReport::default()
            },
        );
        assert_eq!(state.windows_customization, WindowsCustomization::default());
        assert_eq!(state.host_locale_tag, None);
        assert_eq!(state.host_time_zone, None);
        assert!(state.windows_options_summary().is_none());
        let plan = state.build_plan().expect("linux plan");
        assert_eq!(plan.options.windows_customization, None);
    }

    #[test]
    fn clearing_every_wue_tweak_keeps_the_windows_plan_without_the_optional_field() {
        let image = ImageFile::iso();
        let mut state = selected_state(&image, true);
        // The user unchecked every default in the S37 modal.
        state.windows_customization = WindowsCustomization::default();
        assert!(state.windows_options_summary().is_none());

        let plan = state.build_plan().expect("stock windows plan");
        assert_eq!(plan.options.windows_customization, None);
    }

    #[test]
    fn wue_summary_lists_every_enabled_tweak_and_needs_a_windows_image() {
        let image = ImageFile::iso();
        let mut state = selected_state(&image, true);
        let all = WindowsCustomization {
            bypass_tpm_secure_boot_ram: true,
            bypass_microsoft_account: true,
            local_account_username: Some("alice".to_string()),
            regional_locale: Some("en-US".to_string()),
            disable_data_collection: true,
            disable_bitlocker: true,
            use_ca_2023_bootloaders: true,
            time_zone: Some("UTC".to_string()),
            qol_tweaks: true,
            apply_sku_si_policy: true,
        };
        state.windows_customization = all.clone();
        assert_eq!(
            state.windows_options_summary().as_deref(),
            Some(
                "bypass-tpm, bypass-nro, local-user=alice, locale=en-US, time-zone=UTC, \
                 disable-privacy, disable-bitlocker, ca-2023, qol-tweaks, sku-si-policy"
            )
        );

        // Even a fully populated customization is hidden on a Linux image.
        let info = image::inspect(&image.0).expect("inspect test image");
        state.apply_image_analysis(
            info,
            ImageReport {
                is_windows: false,
                ..ImageReport::default()
            },
        );
        state.windows_customization = all;
        assert!(state.windows_options_summary().is_none());
    }

    #[test]
    fn windows_to_go_uses_the_windows_to_go_layout_pins_ntfs_and_refuses_mbr() {
        let image = ImageFile::iso();
        let mut state = selected_state(&image, true);
        state.set_image_option(WindowsImageOption::WindowsToGo);
        assert!(
            !state.filesystem_enabled(),
            "Windows To Go pins the filesystem"
        );

        let plan = state.build_plan().expect("Windows To Go plan");
        assert!(plan.steps.iter().any(|step| matches!(
            step,
            Step::Mkpart {
                layout: Layout::WindowsToGo,
                ..
            }
        )));
        assert_eq!(bootloader(&plan), Some(&BootloaderMode::Windows));
        assert_eq!(plan.options.filesystem, Filesystem::Ntfs);
        assert_eq!(mkfs(&plan), Some(&Filesystem::Ntfs));

        // The pin is the shared planner's, not a GUI copy: even a
        // tampered form value records NTFS (`planner::build` overrides
        // the filesystem for `BootloaderOpt::Windows`).
        state.filesystem = Filesystem::Ext4;
        let plan = state.build_plan().expect("NTFS-pinned plan");
        assert_eq!(plan.options.filesystem, Filesystem::Ntfs);
        assert_eq!(mkfs(&plan), Some(&Filesystem::Ntfs));

        // MBR is refused by `furus_core::part::plan` (the layout is
        // GPT-only) and that refusal is surfaced verbatim.
        let device = sample_device();
        let request = plan::request(
            LayoutKind::WindowsToGo,
            TableKind::Mbr,
            device.sector_size,
            device.size_bytes,
            DataType::MicrosoftBasicData,
        )
        .expect("geometry is plannable");
        let expected = plan::plan(&request)
            .expect_err("windows-to-go refuses MBR in the shared layout planner")
            .to_string();
        assert!(
            expected.contains("render this layout on gpt"),
            "shared refusal names the fix: {expected}"
        );

        state.scheme = Scheme::Mbr;
        let error = state.build_plan().expect_err("Windows To Go requires GPT");
        assert!(matches!(error, GuiError::Layout(_)), "got {error:?}");
        assert_eq!(error.to_string(), expected);
        assert_eq!(state.status_text(), expected);
        assert!(
            state.plan_result().is_err(),
            "a refused state never yields a Plan"
        );
    }

    #[test]
    fn wim_edition_selection_records_the_index_and_reseals_the_confirm() {
        let image = ImageFile::iso();
        let mut state = analyzed_windows_state_with_editions(&image);
        state.set_image_option(WindowsImageOption::WindowsToGo);
        assert!(
            state.wim_selection_visible(),
            "a Windows To Go plan with editions shows the picker"
        );
        assert_eq!(
            state.wim_image_labels(),
            vec!["1: Windows 11 Home", "2: Windows 11 Pro"]
        );

        assert!(state.select_wim_image("2: Windows 11 Pro"));
        let plan = state.build_plan().expect("plan with the chosen edition");
        assert_eq!(plan.options.wim_image_index, Some(2));
        assert_eq!(
            plan.confirm,
            plan.confirm().expect("the sealed plan serialises"),
            "the planner re-sealed the confirm over the chosen index"
        );

        // The selection maps back to the combo's current label.
        assert_eq!(state.wim_edition_current(), "2: Windows 11 Pro");
    }

    #[test]
    fn unselected_wim_edition_keeps_the_plan_field_absent() {
        let image = ImageFile::iso();
        let mut state = analyzed_windows_state_with_editions(&image);
        state.set_image_option(WindowsImageOption::WindowsToGo);
        assert_eq!(state.wim_image_index, None);

        let plan = state.build_plan().expect("plan without a chosen edition");
        assert_eq!(plan.options.wim_image_index, None);
        let serialized = serde_json::to_string(&plan).expect("the plan serialises");
        assert!(
            !serialized.contains("wim_image_index"),
            "an unselected edition keeps the optional field off the wire"
        );
    }

    #[test]
    fn out_of_range_wim_edition_falls_back_to_none() {
        let image = ImageFile::iso();
        let mut state = analyzed_windows_state_with_editions(&image);
        state.set_image_option(WindowsImageOption::WindowsToGo);

        // A stale or impossible index (the only way `Some(99)` can arise)
        // never reaches the plan: the builder clamps it to the boot-index
        // fallback instead of producing an invalid plan.
        state.wim_image_index = Some(99);
        let plan = state
            .build_plan()
            .expect("an out-of-range index still plans");
        assert_eq!(plan.options.wim_image_index, None);

        // The combo entry point refuses unknown labels the same way and
        // leaves no current selection behind.
        assert!(!state.select_wim_image("99: Windows 11 Server"));
        assert_eq!(state.wim_edition_current(), "");
    }

    #[test]
    fn a_fresh_image_analysis_clears_the_wim_edition_selection() {
        let image = ImageFile::iso();
        let mut state = analyzed_windows_state_with_editions(&image);
        state.set_image_option(WindowsImageOption::WindowsToGo);
        assert!(state.select_wim_image("2: Windows 11 Pro"));
        assert_eq!(state.wim_image_index, Some(2));

        // Re-analysing (even the same file) repopulates the form from a
        // fresh report and drops the previous selection with it: the old
        // edition list can never describe the new one.
        state
            .select_image(&image.0, true)
            .expect("re-analyse the image");
        assert_eq!(state.wim_image_index, None);
    }

    /// S40 slice 6 part b: toggling the extended-label checkbox on
    /// reaches the sealed plan (`options.extended_label`, serialized in
    /// the JSON), off keeps the pre-S40 bytes (the key absent entirely).
    #[test]
    fn extended_label_toggle_reaches_the_plan_and_off_keeps_the_key_absent() {
        let image = ImageFile::iso();

        // Toggled on: the choice rides into the sealed plan.
        let mut state = analyzed_state_with_label(&image, false, "LINUX");
        state.extended_label = true;
        let plan = state.build_plan().expect("plan with the flag");
        assert!(plan.options.extended_label);
        let serialized = serde_json::to_string(&plan).expect("the plan serialises");
        assert!(
            serialized.contains(r#""extended_label":true"#),
            "the toggled-on plan serialises the flag: {serialized}"
        );

        // Off (the default): the key is absent entirely.
        let mut state = analyzed_state_with_label(&image, false, "LINUX");
        assert!(!state.extended_label);
        let plan = state.build_plan().expect("plan without the flag");
        assert!(!plan.options.extended_label);
        let serialized = serde_json::to_string(&plan).expect("the plan serialises");
        assert!(
            !serialized.contains("extended_label"),
            "the off plan keeps the pre-S40 bytes: {serialized}"
        );
    }

    /// Slice 7/9 part a: toggling read-back verification on reaches the
    /// sealed plan (`options.verify` is a required proto field, so the
    /// key is always serialised — only its value changes); the default
    /// keeps it `false`.
    #[test]
    fn verify_toggle_reaches_the_plan_and_defaults_to_false() {
        let image = ImageFile::iso();

        let mut state = analyzed_state_with_label(&image, false, "LINUX");
        assert!(!state.verify, "the headless default keeps verify off");
        let plan = state.build_plan().expect("the default plan");
        assert!(!plan.options.verify);
        let serialized = serde_json::to_string(&plan).expect("the plan serialises");
        assert!(
            serialized.contains(r#""verify":false"#),
            "verify is a required field and serialises false by default: {serialized}"
        );

        state.verify = true;
        let plan = state.build_plan().expect("the verify plan");
        assert!(plan.options.verify);
        let serialized = serde_json::to_string(&plan).expect("the plan serialises");
        assert!(
            serialized.contains(r#""verify":true"#),
            "the toggled-on plan serialises the flag: {serialized}"
        );
    }

    /// Slice 7/9 part a: a persistence-capable image (its report fills
    /// `persistence`) plans the ext4 tail when the toggle is on, and a
    /// report without the label forces the plan value `false` whatever
    /// the state field said. Re-analysis resets the selection.
    #[test]
    fn persistence_rides_into_the_plan_only_when_the_image_supports_it() {
        let image = ImageFile::iso();

        // A Linux ISO whose report declares a persistence mode: the
        // toggle reaches the sealed plan and the mkpart stamps the
        // two-partition persistence layout.
        let mut state = analyzed_state_with_label(&image, false, "LINUX");
        state.image.as_mut().expect("image").report.persistence = Some("persistence".to_string());
        state.persistence = true;
        let plan = state.build_plan().expect("the persistence plan");
        assert!(plan.options.persistence);
        assert!(
            plan.steps.iter().any(
                |step| matches!(step, Step::Mkpart { layout, .. } if layout == &Layout::Persistence)
            ),
            "the plan stamps the persistence layout: {plan:?}"
        );

        // The same image without the label: the state field stays set
        // but the plan value is forced back off.
        let mut state = analyzed_state_with_label(&image, false, "LINUX");
        state.persistence = true;
        assert!(!state.persistence_available());
        let plan = state.build_plan().expect("the plan without the tail");
        assert!(!plan.options.persistence);

        // Re-analysis resets the persisted selection with the rest of
        // the image-dependent form.
        let mut state = analyzed_state_with_label(&image, false, "LINUX");
        state.image.as_mut().expect("image").report.persistence = Some("persistence".to_string());
        state.persistence = true;
        state
            .select_image(&image.0, false)
            .expect("re-analyse the image");
        assert!(!state.persistence, "re-analysis resets the selection");
    }

    /// Slice 7/9 part a: the format-toggle summary for the confirmation
    /// dialog names the CLI's `options:` labels and stays `None` for
    /// stock plans.
    #[test]
    fn format_options_summary_lists_only_the_enabled_toggles() {
        let image = ImageFile::iso();
        let mut state = analyzed_state_with_label(&image, false, "LINUX");
        assert_eq!(state.format_options_summary(), None);

        state.verify = true;
        assert_eq!(state.format_options_summary().as_deref(), Some("verify"));

        state.image.as_mut().expect("image").report.persistence = Some("persistence".to_string());
        state.persistence = true;
        assert_eq!(
            state.format_options_summary().as_deref(),
            Some("verify, persistence")
        );

        // An image without persistence support keeps the toggle out of
        // the summary (the plan value is forced off as well).
        state.image.as_mut().expect("image").report.persistence = None;
        assert_eq!(state.format_options_summary().as_deref(), Some("verify"));
    }

    #[test]
    fn linux_iso_hides_the_image_option_and_supports_dd_and_copy_modes() {
        let image = ImageFile::iso();
        let mut state = selected_state(&image, false);
        assert_eq!(
            state.image.as_ref().expect("image").image.kind,
            ImageKind::Iso
        );

        assert!(!state.image_option_enabled());
        assert!(
            !state.set_image_option(WindowsImageOption::WindowsToGo),
            "no selector means no Windows To Go"
        );
        assert_eq!(state.image_option, WindowsImageOption::Standard);
        assert_eq!(state.scheme, Scheme::Gpt);
        assert_eq!(state.target, Target::Uefi);
        assert_eq!(state.filesystem, Filesystem::Fat32);

        let dd_plan = state.build_plan().expect("dd plan");
        assert_eq!(write_mode(&dd_plan), Some(&WriteMode::Dd));

        state.iso_mode = true;
        let copy_plan = state.build_plan().expect("ISO/copy plan");
        assert_eq!(write_mode(&copy_plan), Some(&WriteMode::Copy));
    }

    #[test]
    fn raw_and_unknown_images_stay_selectable_and_plan_no_bootloader_install() {
        for fixture in [ImageFile::raw(), ImageFile::unknown()] {
            let mut state = selected_state(&fixture, false);
            assert!(
                matches!(
                    state.image.as_ref().expect("image").image.kind,
                    ImageKind::Raw | ImageKind::Unknown
                ),
                "raw/unknown kinds only"
            );

            state.scheme = Scheme::Mbr;
            state.filesystem = Filesystem::Ext4;
            let plan = state.build_plan().expect("raw image plan");
            assert_eq!(plan.options.scheme, Scheme::Mbr);
            assert_eq!(plan.options.filesystem, Filesystem::Ext4);
            assert_eq!(write_mode(&plan), Some(&WriteMode::Dd));
            assert_eq!(
                bootloader(&plan),
                Some(&BootloaderMode::None),
                "no bootloader install is planned for raw media"
            );
        }
    }

    #[test]
    fn unreadable_or_non_regular_images_are_named_and_never_planned() {
        let mut state = GuiState::default();
        state.select_device(&sample_device(), "not mounted");

        let missing = ImageFile::at("iso");
        let error = state
            .select_image(&missing, false)
            .expect_err("missing image must fail inspection");
        assert!(
            matches!(error, GuiError::ImageInspection(_)),
            "got {error:?}"
        );
        assert!(error.to_string().contains(&missing.display().to_string()));
        assert!(state.image.is_none(), "a refused image never enters state");
        assert!(state.plan_result().is_err(), "no Plan without an image");

        let directory = std::env::temp_dir();
        let error = state
            .select_image(&directory, false)
            .expect_err("directory is not an image file");
        assert!(
            matches!(error, GuiError::ImageInspection(_)),
            "got {error:?}"
        );
        assert!(error.to_string().contains(&directory.display().to_string()));
        assert!(state.image.is_none());

        // A regular but unreadable file. The root user can read anything,
        // so the case is only observable unprivileged.
        let locked = ImageFile::raw();
        fs::set_permissions(&locked.0, fs::Permissions::from_mode(0o000))
            .expect("drop fixture permissions");
        if fs::File::open(&locked.0).is_err() {
            let error = state
                .select_image(&locked.0, false)
                .expect_err("unreadable image must fail inspection");
            assert!(
                matches!(error, GuiError::ImageInspection(_)),
                "got {error:?}"
            );
            assert!(error.to_string().contains(&locked.0.display().to_string()));
            assert!(state.image.is_none());
        }
    }

    #[test]
    fn planner_usage_disagreements_are_surfaced_verbatim_in_the_state() {
        let image = ImageFile::raw();
        let mut state = selected_state(&image, false);

        for (bootloader_opt, filesystem, message) in [
            (
                BootloaderOpt::UefiNtfs,
                Filesystem::Fat32,
                "UEFI:NTFS needs an NTFS or exFAT data partition; choose --filesystem ntfs or exfat",
            ),
            (
                BootloaderOpt::Freedos,
                Filesystem::Ntfs,
                "FreeDOS needs a FAT32 data partition; choose --filesystem fat32",
            ),
            (
                BootloaderOpt::Kolibri,
                Filesystem::Ext4,
                "KolibriOS needs a FAT32 data partition; choose --filesystem fat32",
            ),
        ] {
            state.filesystem = filesystem;
            let error = state
                .build_plan_with_bootloader(bootloader_opt)
                .expect_err("planner must refuse the incompatible pair");
            assert!(
                matches!(error, GuiError::Plan(PlanError::Usage(_))),
                "got {error:?}"
            );
            assert_eq!(error.to_string(), message);
            assert_eq!(state.status_text(), message);
        }
        // MS-DOS plans standalone from the GUI (slice 7c): with a valid
        // folder seeded, the filesystem disagreement is still surfaced
        // verbatim from the planner. Without a folder the GUI refuses
        // earlier with its own MsDosDir error (see
        // `standalone_msdos_refuses_each_missing_file_by_name`).
        let dir = DosDir::complete();
        state.select_boot_mode(BootloaderOpt::MsDos);
        state.set_msdos_dir(&dir.0);
        state.filesystem = Filesystem::Exfat;
        let error = state
            .build_plan_with_bootloader(BootloaderOpt::MsDos)
            .expect_err("planner must refuse the incompatible pair");
        assert!(
            matches!(error, GuiError::Plan(PlanError::Usage(_))),
            "got {error:?}"
        );
        assert_eq!(
            error.to_string(),
            "MS-DOS needs a FAT32 data partition; choose --filesystem fat32"
        );
        assert_eq!(state.status_text(), error.to_string());
    }

    #[test]
    fn discovered_device_maps_real_facts_and_missing_or_non_block_paths_are_refused() {
        let device = sample_device();
        let probe = device_probe_from_device(&device);
        assert_eq!(probe.path, "/dev/sdz");
        assert!(probe.exists);
        assert!(probe.block_device);
        let facts = probe.facts.as_ref().expect("discovery facts");
        assert_eq!(facts.size_bytes, 32_010_928_128);
        assert_eq!(facts.serial.as_deref(), Some("ABC123"));
        assert_eq!(facts.model.as_deref(), Some("Test Stick"));
        assert_eq!(facts.sysfs, "/sys/class/block/sdz");

        let reference = furus_core::planner::device_ref(&probe, false)
            .expect("planner accepts the discovered block device");
        assert!(reference.block_device);
        assert_eq!(reference.size_bytes, Some(32_010_928_128));
        assert_eq!(reference.serial.as_deref(), Some("ABC123"));
        assert_eq!(reference.model.as_deref(), Some("Test Stick"));
        assert_eq!(reference.sysfs.as_deref(), Some("/sys/class/block/sdz"));
        // The GUI mapping agrees field-for-field with the shared
        // furus-linux `Device` to `DeviceRef` mapping.
        assert_eq!(reference, furus_linux::plan_device_ref(&device));

        // The selected-device display facts carry the same fields.
        let mut state = GuiState::default();
        state.select_device(&device, "mounted at /media/stick");
        let selection = state.device.as_ref().expect("selected device");
        assert_eq!(selection.identity, device.identity());
        assert_eq!(selection.path, "/dev/sdz");
        assert_eq!(selection.size_bytes, 32_010_928_128);
        assert_eq!(selection.model.as_deref(), Some("Test Stick"));
        assert_eq!(selection.serial.as_deref(), Some("ABC123"));
        assert_eq!(selection.sysfs, "/sys/class/block/sdz");
        assert_eq!(selection.sector_size, 512);
        assert_eq!(selection.mount_summary, "mounted at /media/stick");

        let missing = furus_core::planner::DeviceProbe {
            path: "/dev/missing-furus-test".to_string(),
            exists: false,
            block_device: false,
            error: Some("No such file or directory".to_string()),
            facts: None,
        };
        assert!(matches!(
            furus_core::planner::device_ref(&missing, false),
            Err(PlanError::Device(_))
        ));

        let non_block = furus_core::planner::DeviceProbe {
            path: "/tmp/not-a-block-device".to_string(),
            exists: true,
            block_device: false,
            error: None,
            facts: None,
        };
        assert!(matches!(
            furus_core::planner::device_ref(&non_block, false),
            Err(PlanError::Safety(_))
        ));
    }

    #[test]
    fn iso_volume_label_is_sanitized_for_fat32_when_analysis_finishes() {
        let image = ImageFile::iso();
        let mut state = analyzed_state_with_label(&image, false, "Fedora-KDE-Live-45");

        assert_eq!(state.filesystem, Filesystem::Fat32);
        assert_eq!(state.raw_image_label.as_deref(), Some("Fedora-KDE-Live-45"));
        assert_eq!(state.volume_label.as_deref(), Some("FEDORA-KDE-"));
        assert!(state.label_is_auto, "the analyzer filled the label");
        validate_label(
            state.volume_label.as_deref().unwrap_or(""),
            Filesystem::Fat32,
        )
        .expect("auto label is storable on fat32");

        state.build_plan().expect("plan with the sanitized label");
    }

    #[test]
    fn switching_from_ntfs_to_fat32_re_sanitizes_the_auto_label() {
        let image = ImageFile::iso();
        let mut state = analyzed_state_with_label(&image, true, "Fedora-KDE-Live-45");

        assert_eq!(state.filesystem, Filesystem::Ntfs);
        assert_eq!(state.volume_label.as_deref(), Some("Fedora-KDE-Live-45"));
        state.build_plan().expect("18-byte ntfs label plans");

        state.select_filesystem(Filesystem::Fat32);
        assert_eq!(state.volume_label.as_deref(), Some("FEDORA-KDE-"));
        assert!(
            state.label_is_auto,
            "a filesystem switch keeps auto tracking"
        );
        state
            .build_plan()
            .expect("plan after the ntfs-to-fat32 clamp");
    }

    #[test]
    fn switching_filesystem_re_sanitizes_only_an_invalid_manual_label() {
        let image = ImageFile::iso();
        let mut state = analyzed_state_with_label(&image, false, "FEDORA");

        state.set_volume_label("Fedora-KDE-Live-45");
        assert!(!state.label_is_auto);

        // Still valid on NTFS: a manual label is never shortened for fun.
        state.select_filesystem(Filesystem::Ntfs);
        assert_eq!(state.volume_label.as_deref(), Some("Fedora-KDE-Live-45"));

        // Invalid on FAT32: clamp the current text, not the ISO original.
        state.select_filesystem(Filesystem::Fat32);
        assert_eq!(state.volume_label.as_deref(), Some("FEDORA-KDE-"));
        assert!(
            !state.label_is_auto,
            "re-sanitizing a manual label keeps it manual"
        );
        state
            .build_plan()
            .expect("plan after clamping a manual label");
    }

    #[test]
    fn manual_label_too_long_for_fat32_is_refused_before_planning() {
        let image = ImageFile::iso();
        let mut state = analyzed_state_with_label(&image, false, "FEDORA");

        state.set_volume_label("FEDORA-KDE-LIVE-2026"); // 20 ascii bytes
        assert_eq!(state.volume_label.as_deref().map(str::len), Some(20));
        assert!(!state.label_is_auto);

        let error = state
            .build_plan()
            .expect_err("fat32 refuses a 20-byte label");
        assert!(
            matches!(error, GuiError::Plan(PlanError::Usage(_))),
            "got {error:?}"
        );
        assert!(error.to_string().contains("fat32"), "got {error}");
        assert_eq!(state.status_text(), error.to_string());
        assert!(
            !state.start_enabled(),
            "START stays disabled while the label is unstorable"
        );
    }

    #[test]
    fn manual_edit_clears_auto_tracking_and_reanalysis_restores_it() {
        let image = ImageFile::iso();
        let mut state = analyzed_state_with_label(&image, false, "Fedora-KDE-Live-45");
        assert!(state.label_is_auto);

        state.set_volume_label("MY-LABEL");
        assert_eq!(state.volume_label.as_deref(), Some("MY-LABEL"));
        assert!(!state.label_is_auto);

        state.set_volume_label("");
        assert_eq!(state.volume_label, None, "empty entry still means no label");

        // A fresh selection drops the stale ISO label before analysis.
        state.begin_image_analysis(&image.0);
        assert!(!state.label_is_auto);
        assert!(state.raw_image_label.is_none());
        assert!(state.volume_label.is_none());

        let info = image::inspect(&image.0).expect("inspect test image");
        state.apply_image_analysis(
            info,
            ImageReport {
                labels: Labels {
                    primary: Some("Fedora-KDE-Live-45".to_string()),
                    ..Labels::default()
                },
                ..ImageReport::default()
            },
        );
        assert!(state.label_is_auto);
        assert_eq!(state.volume_label.as_deref(), Some("FEDORA-KDE-"));
    }

    /// One S40 audit finding with the given archive path and detail.
    fn finding(path: &str, detail: &str) -> SecureBootFinding {
        SecureBootFinding {
            code: "sbat-below-minimum".to_string(),
            path: path.to_string(),
            detail: detail.to_string(),
        }
    }

    /// An image report carrying exactly the given S40 findings.
    fn report_with(warnings: Vec<SecureBootFinding>) -> ImageReport {
        ImageReport {
            kind: "iso".to_string(),
            is_windows: false,
            secure_boot_warnings: warnings,
            ..ImageReport::default()
        }
    }

    /// A state with a device and a fully analysed image whose report
    /// carries the given S40 findings.
    fn analyzed_state_with_warnings(
        image: &ImageFile,
        warnings: Vec<SecureBootFinding>,
    ) -> GuiState {
        let info = image::inspect(&image.0).expect("inspect test image");
        let mut state = GuiState::default();
        state.select_device(&sample_device(), "not mounted");
        state.apply_image_analysis(info, report_with(warnings));
        state
    }

    #[test]
    fn a_clean_audit_yields_no_notice_and_no_status_marker() {
        let image = ImageFile::raw();
        let state = analyzed_state_with_warnings(&image, vec![]);
        assert_eq!(
            secure_boot_notice(&state.image.as_ref().expect("image").report),
            None
        );
        assert!(
            !state.status_text().contains("Secure Boot:"),
            "{}",
            state.status_text()
        );
    }

    #[test]
    fn a_fresh_analysis_without_findings_clears_the_notice() {
        let image = ImageFile::raw();
        let mut state = analyzed_state_with_warnings(
            &image,
            vec![finding("/efi/boot/bootx64.efi", "shim 3 below 4")],
        );
        assert!(state.status_text().contains("Secure Boot:"));

        let info = image::inspect(&image.0).expect("inspect test image");
        state.apply_image_analysis(info, report_with(vec![]));
        assert!(
            !state.status_text().contains("Secure Boot:"),
            "{}",
            state.status_text()
        );
    }

    #[test]
    fn a_single_finding_names_its_path_and_detail() {
        let notice = secure_boot_notice(&report_with(vec![finding(
            "/efi/boot/bootx64.efi",
            "shim 3 below 4",
        )]))
        .expect("notice for one finding");
        assert_eq!(
            notice,
            "Secure Boot: 1 warning\n  /efi/boot/bootx64.efi: shim 3 below 4"
        );
    }

    #[test]
    fn five_findings_show_three_and_a_more_line() {
        let findings: Vec<_> = (0..5)
            .map(|index| finding(&format!("/efi/boot/f{index}.efi"), "unparsable"))
            .collect();
        let notice = secure_boot_notice(&report_with(findings)).expect("notice for five findings");
        assert!(notice.starts_with("Secure Boot: 5 warnings\n"), "{notice}");
        assert!(
            notice.contains("  /efi/boot/f0.efi: unparsable"),
            "{notice}"
        );
        assert!(
            notice.contains("  /efi/boot/f2.efi: unparsable"),
            "{notice}"
        );
        assert!(!notice.contains("f3.efi"), "{notice}");
        assert!(notice.ends_with("  ... and 2 more"), "{notice}");
    }

    /// The truncation boundary: exactly three findings stay uncapped
    /// with no `... and` line; the fourth collapses into the
    /// `... and 1 more` tail.
    #[test]
    fn three_findings_stay_whole_and_four_get_a_more_line() {
        let three: Vec<_> = (0..3)
            .map(|index| finding(&format!("/efi/boot/f{index}.efi"), "unparsable"))
            .collect();
        let notice = secure_boot_notice(&report_with(three)).expect("notice for three findings");
        assert_eq!(notice.split('\n').count(), 4, "{notice}");
        assert!(!notice.contains("more"), "{notice}");

        let four: Vec<_> = (0..4)
            .map(|index| finding(&format!("/efi/boot/f{index}.efi"), "unparsable"))
            .collect();
        let notice = secure_boot_notice(&report_with(four)).expect("notice for four findings");
        assert_eq!(notice.split('\n').count(), 5, "{notice}");
        assert!(notice.ends_with("  ... and 1 more"), "{notice}");
    }

    /// Image-derived text never reaches the status block raw: the path
    /// (from the ISO/UDF tree index) and the detail (`.sbat` component
    /// text) route through the shared sanitiser, so an ESC sequence or
    /// an embedded newline cannot break the block's line structure.
    #[test]
    fn the_notice_sanitises_the_image_derived_path_and_detail() {
        let notice = secure_boot_notice(&report_with(vec![finding(
            "/efi/boot/\u{1b}[2Jevil.efi",
            "shim 3 below 4\ninjected line",
        )]))
        .expect("notice");
        assert!(!notice.contains('\u{1b}'), "{notice:?}");
        assert_eq!(notice.split('\n').count(), 2, "{notice:?}");
        assert!(
            notice.ends_with("  /efi/boot/?[2Jevil.efi: shim 3 below 4?injected line"),
            "{notice:?}"
        );
    }

    #[test]
    fn the_summary_keeps_the_analyzed_line_first_with_the_notice_after() {
        let image = ImageFile::raw();
        let state = analyzed_state_with_warnings(
            &image,
            vec![finding("/efi/boot/bootx64.efi", "shim 3 below 4")],
        );
        let status = state.status_text();
        assert!(status.starts_with("Analyzed: "), "{status}");
        let notice_at = status.find("Secure Boot:").expect("notice in status");
        assert!(
            status[..notice_at].contains("Analyzed:"),
            "the analyzed line comes first: {status}"
        );
        assert!(
            status.contains("  /efi/boot/bootx64.efi: shim 3 below 4"),
            "{status}"
        );
    }

    // ----------------------------------------------------------------------
    // Slice 7c: standalone boot modes (FreeDOS, MS-DOS, non-bootable)
    // ----------------------------------------------------------------------

    /// A selected device and no image: the exact starting point of a
    /// standalone boot mode.
    fn device_only_state() -> GuiState {
        let mut state = GuiState::default();
        state.select_device(&sample_device(), "not mounted");
        state
    }

    /// An MS-DOS system-files fixture folder, written and removed
    /// entirely in the temp directory.
    struct DosDir(PathBuf);

    impl DosDir {
        fn at() -> PathBuf {
            let serial = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
            std::env::temp_dir().join(format!(
                "furus-gui-state-dos-{}-{serial}",
                std::process::id()
            ))
        }

        /// A complete folder with mixed-case names, so the
        /// ASCII-case-insensitive matching the executor applies is
        /// covered through the GUI path too.
        fn complete() -> Self {
            let path = Self::at();
            fs::create_dir_all(&path).expect("create the dos fixture");
            fs::write(path.join("io.sys"), b"bios").expect("write IO.SYS");
            fs::write(path.join("Msdos.Sys"), b"kernel").expect("write MSDOS.SYS");
            fs::write(path.join("COMMAND.com"), b"shell").expect("write COMMAND.COM");
            Self(path)
        }

        /// A complete folder with the entry named `name` removed
        /// (matched ASCII-case-insensitively, like the executor does).
        fn missing(name: &'static str) -> Self {
            let dir = Self::complete();
            let path = std::fs::read_dir(&dir.0)
                .expect("list the dos fixture")
                .map(|entry| entry.expect("fixture entry"))
                .find(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(name)
                })
                .map(|entry| entry.path())
                .expect("the fixture holds the name");
            fs::remove_file(path).expect("remove the fixture file");
            dir
        }

        /// A complete folder whose `IO.SYS` slot is a symlink to a
        /// regular file: the executor refuses symlinks (it never
        /// resolves a payload link), so the GUI's gate must refuse too.
        fn symlinked_io_sys() -> Self {
            let dir = Self::complete();
            let real = dir.0.join("real-io.bin");
            fs::write(&real, b"bios").expect("write the real file");
            let slot = std::fs::read_dir(&dir.0)
                .expect("list the dos fixture")
                .map(|entry| entry.expect("fixture entry"))
                .find(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .eq_ignore_ascii_case("IO.SYS")
                })
                .map(|entry| entry.path())
                .expect("the fixture holds the slot");
            fs::remove_file(slot).expect("drop the plain file");
            std::os::unix::fs::symlink(&real, dir.0.join("IO.SYS")).expect("the symlink lands");
            dir
        }
    }

    impl Drop for DosDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn standalone_freedos_and_non_bootable_plan_without_an_image() {
        // FreeDOS and non-bootable are standalone modes: `build_plan`
        // succeeds with no image selected at all, seals the empty image
        // placeholder, carries the requested bootloader mode, plans no
        // write step (nothing reads an image that was never supplied)
        // and smuggles no Windows options.
        for (bootloader, expected) in [
            (BootloaderOpt::Freedos, BootloaderMode::Freedos),
            (BootloaderOpt::None, BootloaderMode::None),
        ] {
            let mut state = device_only_state();
            state.select_boot_mode(bootloader);
            let plan = state
                .build_plan()
                .expect("standalone plans without an image");
            assert_eq!(
                plan.image.path, "",
                "the empty placeholder is sealed ({bootloader:?})"
            );
            assert!(
                plan.steps
                    .iter()
                    .all(|step| !matches!(step, Step::Write { .. })),
                "no write step in {bootloader:?}: {:?}",
                plan.steps
            );
            let mode = plan
                .steps
                .iter()
                .find_map(|step| match step {
                    Step::Bootloader { mode } => Some(mode.clone()),
                    _ => None,
                })
                .expect("the plan carries a bootloader step");
            assert_eq!(mode, expected, "the requested mode is sealed");
            assert!(
                plan.options.windows_customization.is_none(),
                "standalone plans carry no Windows customization"
            );
            assert!(!plan.options.persistence, "standalone plans never persist");
        }
    }

    #[test]
    fn standalone_msdos_plans_with_a_complete_folder() {
        let mut state = device_only_state();
        state.select_boot_mode(BootloaderOpt::MsDos);
        let dir = DosDir::complete();
        state.set_msdos_dir(&dir.0);
        let plan = state.build_plan().expect("a complete folder plans");
        assert!(
            plan.image.path.is_empty(),
            "the empty placeholder is sealed"
        );
        assert!(
            plan.steps
                .iter()
                .all(|step| !matches!(step, Step::Write { .. })),
            "an msdos plan carries no write step: {:?}",
            plan.steps
        );
        let mode = plan
            .steps
            .iter()
            .find_map(|step| match step {
                Step::Bootloader { mode } => Some(mode.clone()),
                _ => None,
            })
            .expect("the plan carries a bootloader step");
        assert_eq!(mode, BootloaderMode::MsDos);
        assert_eq!(
            plan.options.msdos_dir.as_deref(),
            Some(dir.0.to_string_lossy().as_ref()),
            "the picked folder rides into the plan"
        );
    }

    #[test]
    fn standalone_msdos_refuses_each_missing_file_by_name() {
        // Missing/incomplete folder → clear fail-closed error naming
        // the missing file, never a plan. The GUI delegates to
        // `furus_core::boot::msdos::check` — the executor's own
        // metadata gate — whose refusal messages are pinned byte-equal
        // to `MsDosFiles::load`'s (the CLI's install-time gate) by
        // `boot::msdos::tests::check_refusals_match_the_load_contract_
        // exactly`; this test pins the GUI surfacing of it.
        for (name, seeded) in [
            ("IO.SYS", DosDir::missing("IO.SYS")),
            ("MSDOS.SYS", DosDir::missing("MSDOS.SYS")),
            ("COMMAND.COM", DosDir::missing("COMMAND.COM")),
            ("IO.SYS (symlink)", DosDir::symlinked_io_sys()),
        ] {
            let mut state = device_only_state();
            state.select_boot_mode(BootloaderOpt::MsDos);
            state.set_msdos_dir(&seeded.0);
            let error = state
                .build_plan()
                .expect_err("an incomplete folder refuses");
            match &error {
                GuiError::MsDosDir(message) => {
                    assert!(
                        message.contains("IO.SYS")
                            || message.contains("MSDOS.SYS")
                            || message.contains("COMMAND.COM"),
                        "{name}: the refusal names a file: {message}"
                    );
                    assert!(
                        message.contains("refusing"),
                        "{name}: the refusal is fail-closed: {message}"
                    );
                }
                other => panic!("{name}: expected MsDosDir, got {other:?}"),
            }
            // The exact missing file is named (the first refusal wins,
            // in executor order: IO.SYS, MSDOS.SYS, COMMAND.COM).
            let expected = if name.starts_with("IO.SYS") {
                "IO.SYS"
            } else if name.starts_with("MSDOS.SYS") {
                "MSDOS.SYS"
            } else {
                "COMMAND.COM"
            };
            match &error {
                GuiError::MsDosDir(message) => {
                    assert!(
                        message.contains(expected),
                        "{name}: the refusal names {expected}: {message}"
                    );
                }
                other => panic!("{name}: expected MsDosDir, got {other:?}"),
            }
        }
        // Without any folder at all the plan refuses naming the need.
        let mut state = device_only_state();
        state.select_boot_mode(BootloaderOpt::MsDos);
        let error = state.build_plan().expect_err("no folder refuses");
        assert!(
            matches!(error, GuiError::MsDosDir(_)),
            "the refusal is the GUI's MsDosDir: {error}"
        );
    }

    #[test]
    fn switching_modes_clears_msdos_dir_and_stale_errors() {
        let mut state = device_only_state();
        let dir = DosDir::complete();
        state.select_boot_mode(BootloaderOpt::MsDos);
        state.set_msdos_dir(&dir.0);
        assert!(state.msdos_dir.is_some(), "the folder is stored");

        // An image selection (any image-bound boot mode) clears the
        // folder and any standalone state.
        state.select_boot_mode(BootloaderOpt::Auto);
        assert!(state.msdos_dir.is_none(), "the folder never survives");
        assert_eq!(
            state.bootloader,
            BootloaderOpt::Auto,
            "the image-bound mode is selected"
        );

        // Switching between standalone modes clears stale errors (a
        // bad folder from the previous mode cannot outlive its mode)
        // and drops the MS-DOS folder when MS-DOS is left.
        state.select_boot_mode(BootloaderOpt::MsDos);
        let broken = DosDir::missing("COMMAND.COM");
        state.set_msdos_dir(&broken.0);
        assert!(
            state.build_plan().is_err(),
            "the broken folder refuses (the setup sanity check)"
        );
        state.select_boot_mode(BootloaderOpt::Freedos);
        assert!(state.last_error.is_none(), "stale errors clear");
        assert!(state.msdos_dir.is_none(), "the folder never survives");

        // A fresh image analysis is an image selection too.
        state.select_boot_mode(BootloaderOpt::MsDos);
        let dir = DosDir::complete();
        state.set_msdos_dir(&dir.0);
        let image = ImageFile::raw();
        state.begin_image_analysis(&image.0);
        assert!(state.msdos_dir.is_none(), "the analysis clears the folder");
        assert_eq!(
            state.bootloader,
            BootloaderOpt::Auto,
            "the analysis resets to the image-bound default mode"
        );
    }

    #[test]
    fn standalone_plans_never_smuggle_windows_options() {
        // A Windows image is analysed first (the WTG image option, the
        // S37 customization and the persistence checkbox all set), and
        // *then* a standalone mode is picked: the sealed plan keeps the
        // requested standalone bootloader (no Windows To Go override),
        // carries no Windows customization and never persists.
        let image = ImageFile::raw();
        let mut state = selected_state(&image, true);
        state.image_option = WindowsImageOption::WindowsToGo;
        state.bootloader = BootloaderOpt::Windows;
        state.windows_customization = windows_defaults();
        assert!(!state.windows_customization.is_empty(), "the tweak is set");
        state.persistence = true;
        // The analysed Windows image left NTFS selected; the user picks
        // FAT32 in the form before START (the planner refuses
        // freedos on anything else, exactly as it does for the CLI).
        state.select_filesystem(Filesystem::Fat32);

        state.select_boot_mode(BootloaderOpt::Freedos);
        let plan = state
            .build_plan()
            .expect("standalone plans without options");
        let mode = plan
            .steps
            .iter()
            .find_map(|step| match step {
                Step::Bootloader { mode } => Some(mode.clone()),
                _ => None,
            })
            .expect("the plan carries a bootloader step");
        assert_eq!(
            mode,
            BootloaderMode::Freedos,
            "the standalone mode is planned verbatim, no WTG override"
        );
        assert!(
            plan.options.windows_customization.is_none(),
            "no Windows customization on a standalone plan"
        );
        assert!(
            !plan.options.persistence,
            "no persistence on a standalone plan"
        );
    }
}
