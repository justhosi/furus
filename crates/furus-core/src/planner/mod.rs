//! Shared provisional plan construction (S23).
//!
//! The steps describe *what* happens in order — wipe, table, partition,
//! format, write, bootloader, finalise — against the options the user
//! picked. They are deliberately high-level: exact LBA placement,
//! alignment, gaps, engine arguments and progress mapping are computed by
//! the S17 executor against the real device geometry. Nothing here touches
//! a device; this module only *constructs* a plan object.
//!
//! The builder lives in `furus-core` so the CLI and the S24 GUI call the
//! exact same partition/filesystem/bootloader selection rules. Platform
//! probing stays outside: callers supply a [`DeviceProbe`] (filled by
//! `furus-linux` from sysfs, or by the CLI from the command line) and an
//! already-inspected [`furus_proto::ImageRef`], so this crate never
//! depends on `furus-linux` and never touches `/sys`.
//!
//! Device grading rules (PLAN §6 preview semantics):
//!
//! * `--dry-run` — a missing or non-block device is allowed, reported in
//!   the plan with `block_device: false`, so plans can be produced
//!   anywhere. Never a reason to fail.
//! * otherwise — a missing device is a device error (CLI exit 2) and an
//!   existing non-block device is refused outright (CLI exit 3, safety).
//!
//! After grading, the mapper fields are filled from the discovery facts
//! when the target was found on the given sysfs root: `size_bytes`,
//! `serial`, `model`, `sysfs`, and `block_device`. The enrichment is
//! deliberately non-fatal — a missing root, a vanished class directory or
//! an unmatched path (e.g. `/dev/null`, which is what the plan golden
//! uses) keeps the fields `None`, exactly the S03 plan shape.

use std::fmt;
use std::path::Path;

use crate::fs::label;

use furus_proto::BootloaderMode;
use furus_proto::DeviceRef;
use furus_proto::Filesystem;
use furus_proto::ImageKind;
use furus_proto::ImageRef;
use furus_proto::Layout;
use furus_proto::PLAN_VERSION;
use furus_proto::Plan;
use furus_proto::Step;
use furus_proto::WriteMode;

/// The `--bootloader` selector: which installer the plan's bootloader
/// step carries. `Auto` keeps the write-mode pairing (a `Dd` write
/// already laid the image's own boot code, so no installer; a `Copy`
/// write needs one); any explicit mode is emitted verbatim, except
/// that `Windows` additionally selects the Windows To Go layout with
/// an NTFS data partition and plans no write step (the bootloader
/// step applies the WIM onto the mounted data partition).
/// `UefiNtfs` additionally selects the two-partition UEFI:NTFS layout
/// and forces `Copy` (the shim boots an NTFS or exFAT data partition
/// the image tree populates); every other mode stays on the single layout.
///
/// This is the platform-agnostic selector. The CLI wraps it in a
/// `clap::ValueEnum` of the same shape and converts at the boundary, so
/// no UI dependency leaks into core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootloaderOpt {
    /// Pair with the write mode (`Dd` → none, `Copy` → auto).
    Auto,
    /// Syslinux 4.x/6.x.
    Syslinux,
    /// GNU GRUB 2 (BIOS, MBR only: the install preserves the MBR
    /// partition table at bytes 446..510).
    Grub2,
    /// GRUB4DOS (BIOS, MBR only: the install preserves the MBR
    /// partition table at bytes 446..510).
    Grub4dos,
    /// UEFI:NTFS helper partition (NTFS or exFAT data partition, copy mode).
    UefiNtfs,
    /// FreeDOS.
    Freedos,
    /// KolibriOS.
    Kolibri,
    /// MS-DOS from the user's own system files (`--msdos-dir`): no
    /// write step is planned, since `IO.SYS` must be the first root
    /// entry of the fresh volume.
    MsDos,
    /// Windows To Go: the GPT `WindowsToGo` layout and an NTFS data
    /// partition with no write step (`--filesystem` is overridden; a
    /// `--scheme mbr` plan is refused later by the layout, which is
    /// GPT-only). The bootloader step applies the WIM itself.
    Windows,
    /// No bootloader (plain data media).
    None,
}

impl BootloaderOpt {
    /// The bootloader mode the plan's bootloader step carries.
    #[must_use]
    pub fn mode(self) -> BootloaderMode {
        match self {
            BootloaderOpt::Auto => BootloaderMode::Auto,
            BootloaderOpt::Syslinux => BootloaderMode::Syslinux,
            BootloaderOpt::Grub2 => BootloaderMode::Grub2,
            BootloaderOpt::Grub4dos => BootloaderMode::Grub4dos,
            BootloaderOpt::UefiNtfs => BootloaderMode::UefiNtfs,
            BootloaderOpt::Freedos => BootloaderMode::Freedos,
            BootloaderOpt::Kolibri => BootloaderMode::Kolibri,
            BootloaderOpt::MsDos => BootloaderMode::MsDos,
            BootloaderOpt::Windows => BootloaderMode::Windows,
            BootloaderOpt::None => BootloaderMode::None,
        }
    }

    /// The partition layout the plan's mkpart step stamps, before the
    /// persistence option is considered. `UefiNtfs` and `Windows` carry
    /// their own ESP/MSR tails and cannot also hold a persistence tail;
    /// `build` refuses the combination instead of silently dropping it.
    #[must_use]
    pub fn layout(self) -> Layout {
        match self {
            BootloaderOpt::UefiNtfs => Layout::UefiNtfs,
            BootloaderOpt::Windows => Layout::WindowsToGo,
            _ => Layout::Single,
        }
    }

    /// The partition layout the plan's mkpart step actually stamps:
    /// [`Layout::Persistence`] when the user asked for persistence and
    /// the bootloader has no specialised layout, otherwise
    /// [`layout`](BootloaderOpt::layout). The executor derives the
    /// data window and the partition node from this same layout, so the
    /// 256 MiB persistence tail is reserved on the disk itself — not
    /// merely recorded in the plan's `options` for the UI.
    #[must_use]
    pub(crate) fn layout_with_persistence(self, persistence: bool) -> Layout {
        if persistence && self.layout() == Layout::Single {
            Layout::Persistence
        } else {
            self.layout()
        }
    }
}

/// The CLI flag spelling of one selector, for refusal texts: the same
/// names `furus-cli`'s `--bootloader` value enum prints.
fn bootloader_flag_name(mode: BootloaderOpt) -> &'static str {
    match mode {
        BootloaderOpt::Auto => "auto",
        BootloaderOpt::Syslinux => "syslinux",
        BootloaderOpt::Grub2 => "grub2",
        BootloaderOpt::Grub4dos => "grub4dos",
        BootloaderOpt::UefiNtfs => "uefi-ntfs",
        BootloaderOpt::Freedos => "freedos",
        BootloaderOpt::Kolibri => "kolibri",
        BootloaderOpt::MsDos => "msdos",
        BootloaderOpt::Windows => "windows",
        BootloaderOpt::None => "none",
    }
}

/// Options as accepted from a front end (the CLI flags or the GUI form).
#[derive(Debug)]
pub struct Options {
    /// Partition table scheme.
    pub scheme: furus_proto::Scheme,
    /// Firmware target.
    pub target: furus_proto::Target,
    /// Data filesystem.
    pub filesystem: furus_proto::Filesystem,
    /// Volume label (`None` = executor-chosen default later).
    pub label: Option<String>,
    /// Cluster size in bytes (`None` = executor-chosen default later).
    pub cluster_bytes: Option<u32>,
    /// Quick (metadata-only) format; the surface case is documented in the
    /// `--help` text.
    pub quick_format: bool,
    /// Copy an ISO/UDF image's file tree instead of writing the image
    /// byte-for-byte (`--iso-mode`): the recommended mode for bootable
    /// sticks, whose bootloader step then installs from the tree.
    pub iso_mode: bool,
    /// Bootloader selector (`--bootloader`): `auto` pairs with the
    /// write mode, an explicit mode is emitted verbatim, and
    /// `uefi-ntfs` additionally selects the UEFI:NTFS layout and
    /// forces copy mode (refused without an NTFS or exFAT filesystem
    /// in [`build`]; `freedos` and `kolibri` are refused without a
    /// FAT32 filesystem there). `windows` selects the Windows To Go
    /// layout with an NTFS data partition and plans no write step:
    /// the `--filesystem` flag is overridden (the plan records NTFS)
    /// and a `--scheme mbr` plan is refused later by the layout,
    /// which is GPT-only. `msdos` plans no write step at all
    /// (see [`steps`]) and is refused without a FAT32 filesystem and
    /// without a non-empty [`Options::msdos_dir`] there.
    pub bootloader: BootloaderOpt,
    /// Directory holding the user-supplied MS-DOS system files
    /// (`--msdos-dir`); only meaningful with the `msdos` bootloader,
    /// refused with any other mode in [`build`]. An empty string
    /// counts as absent, so only a non-empty path rides into the
    /// plan's `msdos_dir`.
    pub msdos_dir: Option<String>,
    /// Standalone media (Rufus 4.16 slice 7/9 part c): the plan
    /// describes a freshly formatted medium with no image content at
    /// all — FreeDOS (embedded payloads), MS-DOS (the user's
    /// [`Options::msdos_dir`] files) or plain non-bootable data.
    /// [`build`] refuses it with any other bootloader and with
    /// persistence (a Linux live-medium tail needs a live image), and
    /// [`steps`] plans no write step for the accepted modes: nothing
    /// reads an image that was never supplied. The sealed plan's image
    /// reference is whatever the front end passed — the proto carries
    /// no "no image" shape, so the GUI seals an empty placeholder —
    /// and no step touches it. The CLI never sets this flag.
    pub no_image: bool,
    /// Bad-block scan.
    pub bad_blocks: bool,
    /// Read-back verification.
    pub verify: bool,
    /// Persistence partition. A true value makes [`steps`] stamp a
    /// [`Layout::Persistence`] table (data partition plus a 256 MiB
    /// ext4 tail) instead of a single data partition; the ESP/MSR
    /// layouts of `uefi-ntfs` and `windows` cannot carry it and are
    /// refused by [`build`].
    pub persistence: bool,
    /// "Show all devices" was on.
    pub show_all: bool,
    /// Serial the user typed to confirm a non-removable device (`None` =
    /// no confirmation); accepted only together with `show_all` and
    /// trimmed once at CLI acceptance. Rides into the plan JSON so the
    /// S06 helper can tell show-all with a typed serial apart from
    /// show-all alone (PLAN §6 rule 4).
    pub confirmed_serial: Option<String>,
    /// Windows User Experience tweaks for a `windows` bootloader plan.
    /// Rides unchanged into the built plan's `Options` (the last,
    /// optionally serialized member, so an absent value keeps the old
    /// confirm hash). The front end — CLI or GUI — validates the
    /// username and locale before handing the value here; the helper
    /// and the XML generator re-check it before any write.
    pub windows_customization: Option<furus_proto::WindowsCustomization>,
    /// 1-based WIM edition index for a `windows` (Windows To Go) plan
    /// (`None` = the WIM's boot index, the pre-S40 behavior). Applied in
    /// [`build`] through the same [`set_wim_image_index`] re-seal the
    /// CLI uses, so validation and the confirm re-hash live in one
    /// place. An index here on a non-Windows plan is refused by
    /// [`build`] with the same usage error.
    pub wim_image_index: Option<u32>,
    /// Verify the copied Windows media at boot with the pinned
    /// uefi-md5sum EFI loader (Rufus 4.16's runtime media validation).
    /// Rides unchanged into the built plan's `Options`; `false`
    /// serializes to nothing there, so a plan built without it keeps
    /// the pre-S40 confirm hash. The front ends opt in per run: the
    /// CLI's `--runtime-validation` flag, the GUI's advanced checkbox
    /// (seeded from `Config.advanced.enable_runtime_validation`).
    pub runtime_validation: bool,
    /// Show an extended volume label on the written media (Rufus 4.16's
    /// "extended label" option): the write step drops `autorun.inf`
    /// (label and icon directives) plus the application icon beside it
    /// at the media root, unless the image already ships the file.
    /// Rides unchanged into the built plan's `Options`; `false`
    /// serializes to nothing there, so a plan built without it keeps
    /// the pre-S40 confirm hash. The front ends opt in per run: the
    /// CLI's `--extended-label` flag, the GUI's extended-label
    /// checkbox (never persisted back by the GUI).
    pub extended_label: bool,
}

/// Whether a sealed plan describes standalone media (Rufus 4.16
/// slice 7/9 part c). The signal is a triple, deliberately: the image
/// reference is the empty placeholder the front ends seal for
/// [`Options::no_image`] plans — an empty path — AND the plan's
/// bootloader step carries one of the image-less modes (`freedos`,
/// `msdos`, `none`) AND the plan holds no [`Step::Write`]. The
/// write-time gates key on this: the helper's
/// `validate`/`verify_image_digest` and the CLI preflight's image
/// stat/hash checks skip such a plan, and an empty path with any
/// other bootloader stays refused. The write-step condition keeps a
/// hand-built plan that smuggles a `Step::Write` behind the
/// image-less bootloader out of the gate: with it, the plan
/// classifies as not standalone and the pinned empty-path refusal
/// fires before the wipe. A plan with a real image path is never
/// standalone here, whatever its bootloader — an `msdos` plan
/// built by the CLI still carries (and re-verifies) its
/// detection-record image.
#[must_use]
pub fn standalone_plan(plan: &Plan) -> bool {
    plan.image.path.is_empty()
        && !plan
            .steps
            .iter()
            .any(|step| matches!(step, Step::Write { .. }))
        && matches!(
            plan.steps.iter().find_map(|step| match step {
                Step::Bootloader { mode } => Some(mode.clone()),
                _ => None,
            }),
            Some(BootloaderMode::Freedos | BootloaderMode::MsDos | BootloaderMode::None,)
        )
}

/// The platform-supplied facts about the selected target path.
///
/// `furus-linux` fills this from `std::fs::metadata` plus sysfs discovery;
/// the GUI can fill it straight from a selected `Device` model and the
/// CLI from the command line. `furus-core` only grades the facts, so the
/// crate keeps its platform boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProbe {
    /// Device path as presented, e.g. `/dev/sdb`.
    pub path: String,
    /// Whether the path exists at all (`metadata` succeeded).
    pub exists: bool,
    /// Whether an existing path is a block device.
    pub block_device: bool,
    /// `metadata`'s error text when [`DeviceProbe::exists`] is false.
    pub error: Option<String>,
    /// Discovery facts when the path matched a discovered device.
    pub facts: Option<DeviceFacts>,
}

/// The mapper fields discovery can honestly fill for a target device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceFacts {
    /// Device capacity in bytes.
    pub size_bytes: u64,
    /// Stable serial, when the device reports one.
    pub serial: Option<String>,
    /// Human-readable model, when the device reports one.
    pub model: Option<String>,
    /// `/sys/class/block/<name>` path.
    pub sysfs: String,
}

impl DeviceProbe {
    /// Probe facts for a path the front end has only just resolved: no
    /// metadata check and no discovery, exactly the dry-run fixture shape.
    #[must_use]
    pub fn unknown(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            exists: false,
            block_device: false,
            error: None,
            facts: None,
        }
    }
}

/// A plan-construction refusal, classified for a front end's exit table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The target device is missing or unusable (CLI exit 2).
    Device(String),
    /// The target exists but is not a block device (CLI exit 3, safety).
    Safety(String),
    /// The options or bootloader/filesystem pairing are unusable
    /// (CLI exit 1).
    Usage(String),
    /// The confirm hash could not be recomputed (CLI exit 4, I/O class;
    /// practically unreachable for this JSON-native schema).
    Confirm(String),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanError::Device(message)
            | PlanError::Safety(message)
            | PlanError::Usage(message)
            | PlanError::Confirm(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for PlanError {}

/// Grade the target device path into a [`DeviceRef`], enriched with the
/// discovery facts the probe carries.
///
/// `dry_run` relaxes the existence and block-device checks (PLAN §6): a
/// missing or non-block path is planned with `block_device: false`.
/// Without it a missing path is a [`PlanError::Device`] and an existing
/// non-block path a [`PlanError::Safety`] refusal.
pub fn device_ref(probe: &DeviceProbe, dry_run: bool) -> Result<DeviceRef, PlanError> {
    if !probe.exists && !dry_run {
        let detail = probe.error.as_deref().unwrap_or("the path does not exist");
        return Err(PlanError::Device(format!(
            "device '{}': {detail} (does the path exist? use --dry-run to plan anyway)",
            probe.path
        )));
    }
    if probe.exists && !probe.block_device && !dry_run {
        return Err(PlanError::Safety(format!(
            "'{}' is not a block device; refusing (safety). Use --dry-run to build a plan for it without touching anything.",
            probe.path
        )));
    }
    let mut device = DeviceRef {
        path: probe.path.clone(),
        block_device: probe.exists && probe.block_device,
        size_bytes: None,
        serial: None,
        model: None,
        sysfs: None,
    };

    // Discovery is best-effort. An unmatched path keeps the all-`None`
    // mapper fields and the CLI/golden tests stay deterministic.
    if let Some(found) = &probe.facts {
        // A discoverable device *is* a block device on its root, so the
        // fact rides into the plan (S06's helper re-checks it anyway).
        device.block_device = true;
        device.size_bytes = Some(found.size_bytes);
        device.serial = found.serial.clone();
        device.model = found.model.clone();
        device.sysfs = Some(found.sysfs.clone());
    }
    Ok(device)
}

/// How the image transfers: sniffed ISO, raw and compressed streams go
/// by dd (the pipeline streams the compressed kinds through their host
/// tool), structured containers by copy. Detection is authoritative: a
/// sniffed ISO or raw stream is dd-ed whatever the name, and a sniffed
/// container (WIM, ...) is *copied* even when named `.iso` — a Windows
/// `.iso` whose bytes sniff as WIM must not go to the raw writer. The
/// extension is only a tiebreaker when the content could not be
/// identified at all ([`ImageKind::Unknown`]): `iso`/`img`/`raw` names
/// conventionally mean sector images worth dd-ing, anything else is a
/// job for a later-slice reader (WIM: wimlib in S21). The plan's mode
/// is final: the executor runs whatever mode lands here.
/// `iso_mode` (the `--iso-mode` flag) flips tree-walkable images to
/// copy: `Iso`/`Raw` kinds, and `Unknown` kinds with a ddable
/// extension, become `Copy` so the file tree (and the bootloader step
/// after it) serves the stick. Compressed and container kinds are
/// unchanged by the flag — a compressed ISO cannot be walked without
/// decoding, and the write arm refuses that combination with a clear
/// message.
#[must_use]
pub fn write_mode(image: &Path, kind: &ImageKind, iso_mode: bool) -> WriteMode {
    if iso_mode {
        match kind {
            ImageKind::Iso | ImageKind::Raw => return WriteMode::Copy,
            ImageKind::Unknown => {
                let ddable = image
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("iso")
                            || ext.eq_ignore_ascii_case("img")
                            || ext.eq_ignore_ascii_case("raw")
                    });
                if ddable {
                    return WriteMode::Copy;
                }
            }
            _ => {}
        }
    }
    match kind {
        // Content is authoritative for the streamable kinds: sector
        // images raw, archives through the pipeline's host-tool
        // streaming (S17 slice 5).
        ImageKind::Iso
        | ImageKind::Raw
        | ImageKind::Gzip
        | ImageKind::Xz
        | ImageKind::Bzip2
        | ImageKind::Zstd => WriteMode::Dd,
        // Unidentified content: fall back to the extension as the
        // user-declared hint about the byte layout.
        ImageKind::Unknown => {
            let ddable = image
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("iso")
                        || ext.eq_ignore_ascii_case("img")
                        || ext.eq_ignore_ascii_case("raw")
                });
            if ddable {
                WriteMode::Dd
            } else {
                WriteMode::Copy
            }
        }
        // Every other sniffed container needs its reader/copier (WIM
        // through wimlib in S21, VHD/VHDX/FFU through their parsers, qcow2
        // through its reader in S15, PE files as
        // payload parts).
        ImageKind::Wim
        | ImageKind::Vhd
        | ImageKind::Vhdx
        | ImageKind::Ffu
        | ImageKind::Qcow2
        | ImageKind::Pe => WriteMode::Copy,
    }
}

/// The ordered provisional steps for one image/device combination.
///
/// With `Auto` the bootloader step follows the write mode: a `Dd`
/// write already laid the image's own boot code, so the plan emits
/// [`BootloaderMode::None`]; a `Copy` write needs the installer, so it
/// emits [`BootloaderMode::Auto`]. An explicit selector is emitted
/// verbatim instead, except that `UefiNtfs` forces [`WriteMode::Copy`]
/// (the shim boots a populated NTFS or exFAT data partition).
/// `Windows` plans no `Write` step: the bootloader step applies the
/// WIM onto the mounted NTFS data partition itself, and no tree
/// reader takes a WIM (so a copy step could only refuse).
/// The mkpart step carries the selector's layout (`UefiNtfs` for
/// `uefi-ntfs`, `WindowsToGo` for `windows`, `Persistence` when
/// `persistence` is set on a plain data layout, `Single` otherwise),
/// and a `windows` plan formats the data partition NTFS whatever
/// `--filesystem` says: the `--filesystem` flag is overridden for
/// this mode (the ESP is separate and is not this step). A `windows`
/// plan with `--scheme mbr` still plans here and is refused later by
/// the layout, which is GPT-only.
///
/// `MsDos` plans no `Write` step: MS-DOS reads `IO.SYS` from the
/// front of the root directory over one contiguous cluster chain, so
/// the installer must place it as the first root entry of the fresh
/// volume — a byte-for-byte image write would own the volume instead
/// and leave no honest first slot. The `--image` reference stays
/// required (detection still runs) but is unused by such a plan; the
/// installer reads the user's `--msdos-dir` files, never the image.
#[must_use]
pub fn steps(image: &Path, kind: &ImageKind, options: &Options) -> Vec<Step> {
    let (write, bootloader) = match options.bootloader {
        BootloaderOpt::MsDos => (None, BootloaderMode::MsDos),
        // A Windows To Go plan carries no write step: the bootloader
        // step applies the WIM onto the mounted NTFS data partition,
        // and no tree reader takes a WIM (so a copy step could only refuse).
        BootloaderOpt::Windows => (None, BootloaderMode::Windows),
        BootloaderOpt::Auto => {
            let write = write_mode(image, kind, options.iso_mode);
            let needs_installer = write == WriteMode::Copy;
            (
                Some(write),
                if needs_installer {
                    BootloaderMode::Auto
                } else {
                    BootloaderMode::None
                },
            )
        }
        selected => {
            // Standalone media plans no transfer step: `build` accepts
            // `no_image` only for the freedos/none selectors here (the
            // `msdos` arm above already carries none), and both
            // installers read embedded payloads over the freshly
            // formatted volume — nothing reads an image that was
            // never supplied.
            let write = if options.no_image {
                None
            } else if selected == BootloaderOpt::UefiNtfs {
                Some(WriteMode::Copy)
            } else {
                Some(write_mode(image, kind, options.iso_mode))
            };
            (write, selected.mode())
        }
    };
    // A Windows To Go plan formats the data partition NTFS whatever
    // `--filesystem` says (the flag is overridden for this mode; the
    // ESP is separate and is not this step).
    let filesystem = if options.bootloader == BootloaderOpt::Windows {
        Filesystem::Ntfs
    } else {
        options.filesystem.clone()
    };
    let mut planned = vec![
        Step::Wipe,
        Step::Mklabel {
            scheme: options.scheme.clone(),
        },
        Step::Mkpart {
            scheme: options.scheme.clone(),
            layout: options
                .bootloader
                .layout_with_persistence(options.persistence),
        },
        Step::Mkfs {
            filesystem,
            label: options.label.clone(),
            cluster_bytes: options.cluster_bytes,
            quick: options.quick_format,
        },
    ];
    // Only the MS-DOS and Windows To Go plans skip the transfer: the
    // former must place IO.SYS first on the fresh volume, the latter
    // applies the WIM in the bootloader step (see above).
    if let Some(mode) = write {
        planned.push(Step::Write { mode });
    }
    planned.push(Step::Bootloader { mode: bootloader });
    planned.push(Step::Finalize);
    planned
}

/// Build and seal the provisional [`Plan`] for `image`/`device`.
///
/// The device must already have been graded with [`device_ref`]. The plan
/// carries no write instructions beyond the step list and is approved
/// neither by the user nor by the helper; safety decisions per PLAN §6
/// happen in S05/S06. The confirm hash is recomputed here and a
/// serialisation failure (practically impossible for this JSON-native
/// schema) is surfaced as [`PlanError::Confirm`], fail closed (PLAN §2).
/// A `uefi-ntfs` bootloader without an NTFS or exFAT data filesystem
/// is refused here, before any step is built: the shim boots an NTFS
/// or exFAT partition the image tree populates, so any other
/// filesystem is a usage error. A `windows` bootloader overrides the
/// `--filesystem` flag instead: the plan records NTFS in both the
/// options and the mkfs step, whatever was asked. A `windows` plan
/// with `--scheme mbr` still seals here and is refused later by the
/// layout, which is GPT-only. A `freedos` or `kolibri` bootloader
/// without a FAT32 data filesystem is refused the same way: both
/// installers write a FAT32 volume, so any other filesystem is a
/// usage error naming the mode and the filesystem. An `msdos`
/// bootloader is refused without a FAT32 data filesystem the same
/// way, and without a non-empty `msdos_dir` (the user's `IO.SYS`,
/// `MSDOS.SYS` and `COMMAND.COM`, which licensing keeps out of the
/// bundle); an `msdos_dir` with any other bootloader mode is
/// refused, since no other installer reads it. A `grub2` or `grub4dos`
/// bootloader with `--scheme gpt` is refused here too: both write BIOS
/// boot code into the post-MBR gap and preserve the MBR partition table
/// bytes a GPT disk uses for its protective MBR, so the plan would
/// otherwise corrupt the layout at write time. Persistence is refused
/// on `uefi-ntfs`/`windows` (they own their tail) and on the FAT32-only
/// `freedos`/`kolibri`/`msdos` bootloaders (they cannot use an ext4
/// persistence tail).
pub fn build(device: DeviceRef, image: ImageRef, options: &Options) -> Result<Plan, PlanError> {
    if options.bootloader == BootloaderOpt::UefiNtfs
        && options.filesystem != Filesystem::Ntfs
        && options.filesystem != Filesystem::Exfat
    {
        return Err(PlanError::Usage(
            "UEFI:NTFS needs an NTFS or exFAT data partition; choose --filesystem ntfs or exfat"
                .to_owned(),
        ));
    }
    if options.bootloader == BootloaderOpt::Freedos && options.filesystem != Filesystem::Fat32 {
        return Err(PlanError::Usage(
            "FreeDOS needs a FAT32 data partition; choose --filesystem fat32".to_owned(),
        ));
    }
    if options.bootloader == BootloaderOpt::Kolibri && options.filesystem != Filesystem::Fat32 {
        return Err(PlanError::Usage(
            "KolibriOS needs a FAT32 data partition; choose --filesystem fat32".to_owned(),
        ));
    }
    if options.bootloader == BootloaderOpt::MsDos && options.filesystem != Filesystem::Fat32 {
        return Err(PlanError::Usage(
            "MS-DOS needs a FAT32 data partition; choose --filesystem fat32".to_owned(),
        ));
    }
    // An empty directory string counts as absent (see
    // `Options::msdos_dir`), so only a non-empty path rides into the
    // plan.
    let msdos_dir = options.msdos_dir.clone().filter(|dir| !dir.is_empty());
    if options.bootloader == BootloaderOpt::MsDos && msdos_dir.is_none() {
        return Err(PlanError::Usage(
            "MS-DOS needs --msdos-dir with the user's IO.SYS, MSDOS.SYS and COMMAND.COM".to_owned(),
        ));
    }
    if options.bootloader != BootloaderOpt::MsDos && msdos_dir.is_some() {
        return Err(PlanError::Usage(
            "--msdos-dir only applies to --bootloader msdos".to_owned(),
        ));
    }
    // Standalone media (no image) exists only for the bootloaders whose
    // installers never read one; any other mode would seal a plan whose
    // transfer step could only stop on the absent image, so refuse the
    // combination here, before any step is built.
    if options.no_image
        && !matches!(
            options.bootloader,
            BootloaderOpt::Freedos | BootloaderOpt::MsDos | BootloaderOpt::None
        )
    {
        let name = bootloader_flag_name(options.bootloader);
        return Err(PlanError::Usage(format!(
            "planning without an image needs the freedos, msdos or none \
             bootloader; {name} transfers an image"
        )));
    }
    // The persistence tail feeds Linux live media: without an image
    // there is no live system to persist onto it, so refuse rather than
    // sealing a formatted stick with an unused ext4 partition.
    if options.persistence && options.no_image {
        return Err(PlanError::Usage(
            "persistence is a Linux live-medium tail and needs an image; \
             plan standalone media without --persistence"
                .to_owned(),
        ));
    }
    if matches!(
        options.bootloader,
        BootloaderOpt::Grub2 | BootloaderOpt::Grub4dos
    ) && options.scheme == furus_proto::Scheme::Gpt
    {
        let name = if options.bootloader == BootloaderOpt::Grub2 {
            "grub2"
        } else {
            "grub4dos"
        };
        return Err(PlanError::Usage(format!(
            "{name} writes BIOS boot code into the post-MBR gap and preserves the MBR partition table at bytes 446..510, which a GPT disk holds as its protective MBR; choose --scheme mbr or the UEFI path instead"
        )));
    }
    // Persistence reserves a tail partition behind the data partition.
    // The two specialised layouts already own that tail (an ESP for
    // uefi-ntfs, ESP + MSR for Windows To Go), so a persistence request
    // there cannot be honoured: refuse rather than quietly planning a
    // table with no persistence partition while options says true.
    if options.persistence
        && matches!(
            options.bootloader.layout(),
            Layout::UefiNtfs | Layout::WindowsToGo
        )
    {
        return Err(PlanError::Usage(
            "persistence needs a single data partition; uefi-ntfs and windows reserve their own esp/msr partitions instead"
                .to_owned(),
        ));
    }
    // The persistence tail is an ext4 volume for Linux live media.
    // The DOS-family installers are FAT32-only and cannot use that
    // tail, so a combined request cannot be honoured honestly — fail
    // closed with a usage error rather than stamping a table with an
    // unused Linux partition or mislabelling their FAT32 data volume.
    if options.persistence
        && matches!(
            options.bootloader,
            BootloaderOpt::Freedos | BootloaderOpt::Kolibri | BootloaderOpt::MsDos
        )
    {
        return Err(PlanError::Usage(
            "persistence is a Linux ext4 tail and cannot be combined with freedos, kolibri or msdos; choose a Linux bootloader or drop --persistence"
                .to_owned(),
        ));
    }
    let steps = steps(Path::new(&image.path), &image.kind, options);
    // Pre-flight label validation: the builders' output is the single
    // input to the helper, so refuse an unstorable label here — before
    // a sealed plan can authorise wipe/mkpart and leave mkfs as the
    // first step to notice. Iterating the built steps (not the raw
    // options) also covers the Windows-bootloader -> Ntfs override.
    for step in &steps {
        if let Step::Mkfs {
            filesystem,
            label: Some(label),
            ..
        } = step
            && let Err(err) = label::validate_label(label, filesystem.clone())
        {
            return Err(PlanError::Usage(err.to_string()));
        }
    }
    // A Windows To Go plan records NTFS whatever `--filesystem` said
    // (see `steps`): options and the mkfs step agree.
    let filesystem = if options.bootloader == BootloaderOpt::Windows {
        Filesystem::Ntfs
    } else {
        options.filesystem.clone()
    };
    let mut plan = Plan {
        version: PLAN_VERSION,
        created_by: crate::user_agent(),
        device,
        image,
        options: furus_proto::Options {
            scheme: options.scheme.clone(),
            target: options.target.clone(),
            filesystem,
            label: options.label.clone(),
            cluster_bytes: options.cluster_bytes,
            quick_format: options.quick_format,
            bad_blocks: options.bad_blocks,
            verify: options.verify,
            persistence: options.persistence,
            show_all: options.show_all,
            confirmed_serial: options.confirmed_serial.clone(),
            msdos_dir,
            windows_customization: options.windows_customization.clone(),
            wim_image_index: options.wim_image_index,
            // S40 part b: the flag is threaded from the front ends
            // (planner::Options); `false` keeps the pre-S40 bytes.
            runtime_validation: options.runtime_validation,
            // S40 slice 6 part a: same shape as runtime_validation.
            extended_label: options.extended_label,
        },
        steps,
        confirm: String::new(),
    };
    // S40: one validation/re-seal path for the edition index — the same
    // `set_wim_image_index` call a front end uses on an already-built
    // plan. A `None` keeps the boot-index fallback and the pre-S40
    // confirm hash; a `Some` is validated (Windows plan, index >= 1)
    // and the confirm re-hash happens exactly once, inside the helper.
    if let Some(index) = options.wim_image_index {
        set_wim_image_index(&mut plan, index)?;
    } else {
        plan.confirm = plan.confirm().map_err(|err| {
            PlanError::Confirm(format!("failed to compute plan confirm hash: {err}"))
        })?;
    }
    Ok(plan)
}

/// Re-seal a built plan with a 1-based WIM edition index (S40): the
/// front end collects the choice outside [`build`] (the CLI's
/// `--win-image-index` flag) and hands the finished plan here, the same
/// re-seal call [`build`] uses. The index only applies to a `windows`
/// (Windows To Go) plan — the bootloader step is the authority, exactly
/// the check `furus_helper::validate` mirrors — and must be 1 or
/// higher, because image indices start at 1 (see `furus analyze`).
pub fn set_wim_image_index(plan: &mut Plan, index: u32) -> Result<(), PlanError> {
    if index == 0 {
        return Err(PlanError::Usage("image indices start at 1".to_owned()));
    }
    let windows_plan = plan
        .steps
        .iter()
        .any(|step| matches!(step, Step::Bootloader { mode } if *mode == BootloaderMode::Windows));
    if !windows_plan {
        return Err(PlanError::Usage(
            "--win-image-index only applies to --bootloader windows".to_owned(),
        ));
    }
    plan.options.wim_image_index = Some(index);
    plan.confirm = plan
        .confirm()
        .map_err(|err| PlanError::Confirm(format!("failed to compute plan confirm hash: {err}")))?;
    Ok(())
}

/// Re-seal a built plan with the runtime media validation choice (S40
/// part b): the CLI's `write --runtime-validation` overrides a saved
/// plan after its own confirm hash was verified, sealing it the same
/// way [`build`] does. There is nothing to validate (a plan's
/// `runtime_validation` is legal in any shape); the re-seal is the
/// whole job, because the boolean rides into the plan's canonical
/// options JSON when set and therefore changes the confirm hash.
pub fn set_runtime_validation(plan: &mut Plan, enabled: bool) -> Result<(), PlanError> {
    plan.options.runtime_validation = enabled;
    plan.confirm = plan
        .confirm()
        .map_err(|err| PlanError::Confirm(format!("failed to compute plan confirm hash: {err}")))?;
    Ok(())
}

/// Re-seal a built plan with the extended volume label choice (S40
/// slice 6 part b): the CLI's `write --extended-label` overrides a
/// saved plan after its own confirm hash was verified, sealing it the
/// same way [`build`] does. There is nothing to validate (a plan's
/// `extended_label` is legal in any shape — upstream gates the pass on
/// the checkbox alone); the re-seal is the whole job, because the
/// boolean rides into the plan's canonical options JSON when set and
/// therefore changes the confirm hash.
pub fn set_extended_label(plan: &mut Plan, enabled: bool) -> Result<(), PlanError> {
    plan.options.extended_label = enabled;
    plan.confirm = plan
        .confirm()
        .map_err(|err| PlanError::Confirm(format!("failed to compute plan confirm hash: {err}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use furus_proto::BootloaderMode;
    use furus_proto::DeviceRef;
    use furus_proto::Filesystem;
    use furus_proto::ImageKind;
    use furus_proto::ImageRef;
    use furus_proto::Layout;
    use furus_proto::PLAN_VERSION;
    use furus_proto::Plan;
    use furus_proto::Scheme;
    use furus_proto::Step;
    use furus_proto::Target;
    use furus_proto::WriteMode;

    use super::BootloaderOpt;
    use super::Options;
    use super::PlanError;
    use super::bootloader_flag_name;
    use super::build;
    use super::device_ref;
    use super::set_extended_label;
    use super::set_runtime_validation;
    use super::set_wim_image_index;
    use super::steps;
    use super::write_mode;

    #[test]
    fn write_mode_lets_content_win_with_extension_as_tiebreaker() {
        for (name, kind, want) in [
            // Content wins regardless of the name…
            ("image.iso", ImageKind::Iso, WriteMode::Dd),
            ("image", ImageKind::Iso, WriteMode::Dd),
            ("image.bin", ImageKind::Raw, WriteMode::Dd),
            // …even when a .iso name would have said dd.
            ("image.iso", ImageKind::Wim, WriteMode::Copy),
            ("image.iso", ImageKind::Pe, WriteMode::Copy),
            ("image.iso", ImageKind::Xz, WriteMode::Dd),
            ("archive.gz", ImageKind::Gzip, WriteMode::Dd),
            ("disk.vhd", ImageKind::Vhd, WriteMode::Copy),
            ("disk.qcow2", ImageKind::Qcow2, WriteMode::Copy),
            // Unknown content: the extension is the only hint.
            ("FIXED.ISO", ImageKind::Unknown, WriteMode::Dd),
            ("image.img", ImageKind::Unknown, WriteMode::Dd),
            ("image.raw", ImageKind::Unknown, WriteMode::Dd),
            ("image.bin", ImageKind::Unknown, WriteMode::Copy),
            ("image", ImageKind::Unknown, WriteMode::Copy),
        ] {
            let got = write_mode(Path::new(name), &kind, false);
            assert_eq!(
                got, want,
                "'{name}' sniffed as {kind:?} must transfer with {want:?}"
            );
        }
    }

    #[test]
    fn write_mode_iso_flag_flips_walkable_images_to_copy() {
        // With the flag set, tree-walkable images copy whatever the
        // sniff said; compressed and container kinds do not move.
        for (name, kind, want) in [
            ("image.iso", ImageKind::Iso, WriteMode::Copy),
            ("image.bin", ImageKind::Raw, WriteMode::Copy),
            ("image.img", ImageKind::Unknown, WriteMode::Copy),
            ("image.bin", ImageKind::Unknown, WriteMode::Copy),
            ("archive.gz", ImageKind::Gzip, WriteMode::Dd),
            ("image.iso", ImageKind::Wim, WriteMode::Copy),
            ("disk.vhd", ImageKind::Vhd, WriteMode::Copy),
        ] {
            let got = write_mode(Path::new(name), &kind, true);
            assert_eq!(
                got, want,
                "'{name}' sniffed as {kind:?} with --iso-mode must transfer with {want:?}"
            );
        }
    }

    fn test_options(iso_mode: bool) -> Options {
        Options {
            scheme: Scheme::Mbr,
            target: Target::Dual,
            filesystem: Filesystem::Fat32,
            label: None,
            cluster_bytes: None,
            quick_format: true,
            bad_blocks: false,
            verify: false,
            persistence: false,
            show_all: false,
            confirmed_serial: None,
            msdos_dir: None,
            no_image: false,
            iso_mode,
            bootloader: BootloaderOpt::Auto,
            windows_customization: None,
            wim_image_index: None,
            runtime_validation: false,
            extended_label: false,
        }
    }

    /// The `Write` and `Bootloader` modes of one planned step list.
    fn planned_modes(image: &str, kind: &ImageKind, iso_mode: bool) -> (WriteMode, BootloaderMode) {
        let mut write = None;
        let mut bootloader = None;
        for step in steps(Path::new(image), kind, &test_options(iso_mode)) {
            match step {
                Step::Write { mode } => write = Some(mode),
                Step::Bootloader { mode } => bootloader = Some(mode),
                _ => {}
            }
        }
        (
            write.expect("the plan carries a write step"),
            bootloader.expect("the plan carries a bootloader step"),
        )
    }

    #[test]
    fn steps_pairs_bootloader_with_write_mode() {
        // A dd write already laid the image's boot code: no installer.
        assert_eq!(
            planned_modes("image.iso", &ImageKind::Iso, false),
            (WriteMode::Dd, BootloaderMode::None),
            "a plain iso plans dd plus no bootloader"
        );
        // An iso-mode write needs the installer from the tree.
        assert_eq!(
            planned_modes("image.iso", &ImageKind::Iso, true),
            (WriteMode::Copy, BootloaderMode::Auto),
            "an iso-mode iso plans copy plus auto bootloader"
        );
        // Copy stays paired however it was reached.
        assert_eq!(
            planned_modes("image.iso", &ImageKind::Wim, false),
            (WriteMode::Copy, BootloaderMode::Auto),
            "a wim plans copy plus auto bootloader"
        );
    }

    /// The `Layout` of one planned step list.
    fn planned_layout(image: &str, kind: &ImageKind, bootloader: BootloaderOpt) -> Layout {
        let mut options = test_options(false);
        options.bootloader = bootloader;
        for step in steps(Path::new(image), kind, &options) {
            if let Step::Mkpart { layout, .. } = step {
                return layout;
            }
        }
        panic!("the plan carries an mkpart step");
    }

    #[test]
    fn explicit_bootloader_modes_are_emitted_verbatim_on_single() {
        // Any explicit selector but `uefi-ntfs` is emitted as-is and
        // stays on the single layout; the write mode still follows the
        // image (a dd image stays dd).
        for (selected, want) in [
            (BootloaderOpt::Syslinux, BootloaderMode::Syslinux),
            (BootloaderOpt::Grub2, BootloaderMode::Grub2),
            (BootloaderOpt::Grub4dos, BootloaderMode::Grub4dos),
            (BootloaderOpt::Freedos, BootloaderMode::Freedos),
            (BootloaderOpt::Kolibri, BootloaderMode::Kolibri),
            (BootloaderOpt::None, BootloaderMode::None),
        ] {
            let mut options = test_options(false);
            options.bootloader = selected;
            let mut write = None;
            let mut bootloader = None;
            for step in steps(Path::new("image.iso"), &ImageKind::Iso, &options) {
                match step {
                    Step::Write { mode } => write = Some(mode),
                    Step::Bootloader { mode } => bootloader = Some(mode),
                    _ => {}
                }
            }
            assert_eq!(
                bootloader.expect("the plan carries a bootloader step"),
                want,
                "{selected:?} is emitted verbatim"
            );
            assert_eq!(
                write.expect("the plan carries a write step"),
                WriteMode::Dd,
                "{selected:?} keeps the image write mode"
            );
            assert_eq!(
                planned_layout("image.iso", &ImageKind::Iso, selected),
                Layout::Single,
                "{selected:?} stays on the single layout"
            );
        }
    }

    #[test]
    fn uefi_ntfs_selects_two_partition_layout_and_forces_copy() {
        // The shim boots a populated NTFS data partition: even a dd
        // image is forced to copy, and the mkpart step stamps the
        // two-partition layout.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::UefiNtfs;
        options.filesystem = Filesystem::Ntfs;
        let mut write = None;
        let mut bootloader = None;
        for step in steps(Path::new("image.iso"), &ImageKind::Iso, &options) {
            match step {
                Step::Write { mode } => write = Some(mode),
                Step::Bootloader { mode } => bootloader = Some(mode),
                _ => {}
            }
        }
        assert_eq!(
            write.expect("the plan carries a write step"),
            WriteMode::Copy,
            "uefi-ntfs forces copy even for a dd image"
        );
        assert_eq!(
            bootloader.expect("the plan carries a bootloader step"),
            BootloaderMode::UefiNtfs,
            "uefi-ntfs is emitted verbatim"
        );
        assert_eq!(
            planned_layout("image.iso", &ImageKind::Iso, BootloaderOpt::UefiNtfs),
            Layout::UefiNtfs,
            "uefi-ntfs stamps the two-partition layout"
        );
    }

    fn test_device() -> DeviceRef {
        DeviceRef {
            path: "/dev/null".to_string(),
            block_device: false,
            size_bytes: None,
            serial: None,
            model: None,
            sysfs: None,
        }
    }

    fn test_image(kind: ImageKind) -> ImageRef {
        ImageRef {
            path: "image.iso".to_string(),
            size_bytes: 32_780,
            sha256: "0".repeat(64),
            kind,
        }
    }

    #[test]
    fn build_refuses_uefi_ntfs_without_ntfs_or_exfat() {
        // The shim boots an NTFS or exFAT data partition: any other
        // filesystem is a usage refusal with the exact message, before
        // any hash is sealed.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::UefiNtfs;
        options.filesystem = Filesystem::Fat32;
        let refused =
            build(test_device(), test_image(ImageKind::Iso), &options).expect_err("fat32 refuses");
        assert_eq!(
            refused.to_string(),
            "UEFI:NTFS needs an NTFS or exFAT data partition; choose --filesystem ntfs or exfat",
            "the refusal carries the exact message"
        );
        // The NTFS and exFAT siblings seal fine and stamp the
        // uefi-ntfs layout.
        for filesystem in [Filesystem::Ntfs, Filesystem::Exfat] {
            options.filesystem = filesystem.clone();
            let plan = match build(test_device(), test_image(ImageKind::Iso), &options) {
                Ok(plan) => plan,
                Err(fail) => panic!("{filesystem:?} seals: {fail}"),
            };
            let layout = plan
                .steps
                .iter()
                .find_map(|step| match step {
                    Step::Mkpart { layout, .. } => Some(layout.clone()),
                    _ => None,
                })
                .expect("the plan carries an mkpart step");
            assert_eq!(layout, Layout::UefiNtfs);
        }
    }

    #[test]
    fn build_refuses_freedos_without_fat32() {
        // The FreeDOS installer writes a FAT32 volume: any other
        // filesystem is a usage refusal with the exact message, before
        // any hash is sealed, so a plan cannot be built that is
        // guaranteed to stop at the last step.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::Freedos;
        for (filesystem, accepted) in [
            (Filesystem::Fat32, true),
            (Filesystem::Exfat, false),
            (Filesystem::Ntfs, false),
            (Filesystem::Ext4, false),
        ] {
            options.filesystem = filesystem.clone();
            if accepted {
                let plan = match build(test_device(), test_image(ImageKind::Iso), &options) {
                    Ok(plan) => plan,
                    Err(fail) => panic!("{filesystem:?} seals: {fail}"),
                };
                let mode = plan
                    .steps
                    .iter()
                    .find_map(|step| match step {
                        Step::Bootloader { mode } => Some(mode.clone()),
                        _ => None,
                    })
                    .expect("the plan carries a bootloader step");
                assert_eq!(mode, BootloaderMode::Freedos);
            } else {
                let refused = build(test_device(), test_image(ImageKind::Iso), &options)
                    .expect_err("non-fat32 refuses");
                assert_eq!(
                    refused.to_string(),
                    "FreeDOS needs a FAT32 data partition; choose --filesystem fat32",
                    "the refusal carries the exact message"
                );
                assert!(refused.to_string().is_ascii(), "the refusal stays ASCII");
            }
        }
    }

    #[test]
    fn build_refuses_kolibri_without_fat32() {
        // The KolibriOS installer writes a FAT32 volume: any other
        // filesystem is a usage refusal with the exact message, before
        // any hash is sealed, so a plan cannot be built that is
        // guaranteed to stop at the last step.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::Kolibri;
        for (filesystem, accepted) in [
            (Filesystem::Fat32, true),
            (Filesystem::Exfat, false),
            (Filesystem::Ntfs, false),
            (Filesystem::Ext4, false),
        ] {
            options.filesystem = filesystem.clone();
            if accepted {
                let plan = match build(test_device(), test_image(ImageKind::Iso), &options) {
                    Ok(plan) => plan,
                    Err(fail) => panic!("{filesystem:?} seals: {fail}"),
                };
                let mode = plan
                    .steps
                    .iter()
                    .find_map(|step| match step {
                        Step::Bootloader { mode } => Some(mode.clone()),
                        _ => None,
                    })
                    .expect("the plan carries a bootloader step");
                assert_eq!(mode, BootloaderMode::Kolibri);
            } else {
                let refused = build(test_device(), test_image(ImageKind::Iso), &options)
                    .expect_err("non-fat32 refuses");
                assert_eq!(
                    refused.to_string(),
                    "KolibriOS needs a FAT32 data partition; choose --filesystem fat32",
                    "the refusal carries the exact message"
                );
                assert!(refused.to_string().is_ascii(), "the refusal stays ASCII");
            }
        }
    }

    #[test]
    fn build_refuses_bios_grub_on_gpt() {
        // Both BIOS installers preserve bytes 446..510 as an MBR
        // table; on GPT those bytes are the protective MBR. The
        // refusal is a usage error from `build`, before a plan can
        // authorise any step, and names the MBR remedy.
        for (bootloader, name) in [
            (BootloaderOpt::Grub2, "grub2"),
            (BootloaderOpt::Grub4dos, "grub4dos"),
        ] {
            let mut options = test_options(false);
            options.bootloader = bootloader;
            options.scheme = Scheme::Gpt;
            let refused = build(test_device(), test_image(ImageKind::Iso), &options)
                .expect_err("a gpt plan refuses");
            assert!(
                matches!(refused, PlanError::Usage(_)),
                "a bad pairing is a usage error: {refused:?}"
            );
            let text = refused.to_string();
            assert!(text.contains(name), "names the mode: {text}");
            assert!(
                text.contains("protective MBR"),
                "names what would be lost: {text}"
            );
            assert!(text.contains("--scheme mbr"), "names the fix: {text}");
            assert!(text.is_ascii(), "the refusal stays ASCII: {text}");
        }
        // MBR still seals for both; Auto + GPT is unaffected (a dd
        // plan carries no BIOS installer at all).
        for bootloader in [BootloaderOpt::Grub2, BootloaderOpt::Grub4dos] {
            let mut options = test_options(false);
            options.bootloader = bootloader;
            build(test_device(), test_image(ImageKind::Iso), &options)
                .unwrap_or_else(|error| panic!("{bootloader:?} over mbr seals: {error}"));
        }
        let mut options = test_options(false);
        options.scheme = Scheme::Gpt;
        build(test_device(), test_image(ImageKind::Iso), &options)
            .expect("auto over gpt still seals");
    }

    #[test]
    fn build_carries_the_wim_index_through_the_shared_reseal() {
        // `build` routes a requested edition index through the same
        // `set_wim_image_index` re-seal an already-built plan uses: the
        // index lands in the plan options and the confirm hash is the
        // recomputed one, while an absent index keeps the old hash.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::Windows;
        options.wim_image_index = Some(2);
        let plan = build(test_device(), test_image(ImageKind::Iso), &options)
            .expect("a windows plan seals with the index");
        assert_eq!(plan.options.wim_image_index, Some(2));
        assert_eq!(
            plan.confirm,
            plan.confirm().expect("the sealed plan serialises"),
            "build re-sealed through set_wim_image_index"
        );

        // The same request on a non-Windows plan is refused with the
        // helper's usage error, never silently dropped.
        let mut options = test_options(false);
        options.wim_image_index = Some(2);
        let refused = build(test_device(), test_image(ImageKind::Iso), &options)
            .expect_err("a non-windows plan refuses the index");
        assert!(matches!(refused, PlanError::Usage(_)), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "--win-image-index only applies to --bootloader windows"
        );
    }

    #[test]
    fn set_wim_image_index_reseals_and_refuses_non_windows_plans() {
        // A `windows` plan takes the index and re-seals with the same
        // call `build` uses: the recomputed confirm hash matches the
        // stored one, so the plan stays verifiable after the edit.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::Windows;
        let mut plan = build(test_device(), test_image(ImageKind::Iso), &options)
            .expect("a windows plan seals");
        assert_eq!(plan.options.wim_image_index, None);
        set_wim_image_index(&mut plan, 3).expect("a windows plan takes the index");
        assert_eq!(plan.options.wim_image_index, Some(3));
        assert_eq!(
            plan.confirm,
            plan.confirm().expect("the resealed plan serialises"),
            "the re-seal recomputed the confirm hash"
        );

        // Index 0 is refused everywhere: image indices start at 1.
        let refused = set_wim_image_index(&mut plan, 0).expect_err("0 refuses");
        assert!(matches!(refused, PlanError::Usage(_)), "{refused:?}");
        assert_eq!(refused.to_string(), "image indices start at 1");

        // Any other bootloader step refuses: the index only applies to
        // a Windows To Go plan (auto over a dd ISO resolves to no
        // installer at all).
        let mut plan = build(
            test_device(),
            test_image(ImageKind::Iso),
            &test_options(false),
        )
        .expect("an auto plan seals");
        let refused = set_wim_image_index(&mut plan, 3).expect_err("non-windows refuses");
        assert!(matches!(refused, PlanError::Usage(_)), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "--win-image-index only applies to --bootloader windows"
        );
    }

    #[test]
    fn build_carries_extended_label_into_the_sealed_plan() {
        // Slice 6 part a: `planner::Options.extended_label` rides into
        // the plan the same way `runtime_validation` does; the front
        // ends wire the flag in part b.
        let mut options = test_options(false);
        options.extended_label = true;
        let plan = build(test_device(), test_image(ImageKind::Iso), &options)
            .expect("the plan seals with the flag on");
        assert!(plan.options.extended_label);
        let sealed = plan.to_json().expect("the sealed plan serialises");
        assert!(
            sealed.contains(r#""extended_label":true"#),
            "the sealed JSON carries the key: {sealed}"
        );
        assert_eq!(
            plan.confirm,
            plan.confirm().expect("the sealed plan serialises"),
            "build sealed the hash over the flag-bearing options"
        );

        // The default keeps the pre-S40 bytes: `false` serialises to
        // nothing, so no plan built without the flag carries the key.
        let plain = build(
            test_device(),
            test_image(ImageKind::Iso),
            &test_options(false),
        )
        .expect("the plain plan seals");
        assert!(!plain.options.extended_label);
        let text = plain.to_json().expect("the plain plan serialises");
        assert!(
            !text.contains("extended_label"),
            "the flag off means no key: {text}"
        );
    }

    #[test]
    fn build_carries_runtime_validation_into_the_sealed_plan() {
        // S40 part b: a front end opting in (`--runtime-validation`, the
        // GUI checkbox) rides the flag through `build` into the plan
        // options, where it joins the canonical JSON the confirm hash
        // seals — the sealed bytes carry the key when set.
        let mut options = test_options(false);
        options.runtime_validation = true;
        let plan = build(test_device(), test_image(ImageKind::Iso), &options)
            .expect("the plan seals with the flag on");
        assert!(plan.options.runtime_validation);
        let sealed = plan.to_json().expect("the sealed plan serialises");
        assert!(
            sealed.contains(r#""runtime_validation":true"#),
            "the sealed JSON carries the key: {sealed}"
        );
        assert_eq!(
            plan.confirm,
            plan.confirm().expect("the sealed plan serialises"),
            "build sealed the hash over the flag-bearing options"
        );

        // The default keeps the pre-S40 bytes: `false` serialises to
        // nothing, so no plan built without the flag carries the key.
        let plain = build(
            test_device(),
            test_image(ImageKind::Iso),
            &test_options(false),
        )
        .expect("the plain plan seals");
        assert!(!plain.options.runtime_validation);
        let text = plain.to_json().expect("the plain plan serialises");
        assert!(
            !text.contains("runtime_validation"),
            "the flag off means no key: {text}"
        );
    }

    #[test]
    fn set_runtime_validation_flips_a_built_plan_and_reseals() {
        // The write-side override (`write --runtime-validation`) flips
        // the choice on an already-built plan and re-seals exactly the
        // way `build` does: the recomputed confirm hash matches the
        // stored one, so the plan stays verifiable after the edit.
        let mut plan = build(
            test_device(),
            test_image(ImageKind::Iso),
            &test_options(false),
        )
        .expect("the plan seals");
        assert!(!plan.options.runtime_validation);
        let before = plan.confirm.clone();
        set_runtime_validation(&mut plan, true).expect("the plan takes the flag");
        assert!(plan.options.runtime_validation);
        assert_ne!(
            plan.confirm, before,
            "the flag joins the canonical options, so the hash moves"
        );
        assert_eq!(
            plan.confirm,
            plan.confirm().expect("the resealed plan serialises"),
            "the re-seal recomputed the confirm hash"
        );

        // Flipping back off restores the pre-S40 shape (and its hash):
        // `false` serialises to nothing again.
        let plain = build(
            test_device(),
            test_image(ImageKind::Iso),
            &test_options(false),
        )
        .expect("the plain plan seals");
        set_runtime_validation(&mut plan, false).expect("the plan takes the flag off");
        assert!(!plan.options.runtime_validation);
        assert_eq!(
            plan.confirm, plain.confirm,
            "off again means the pre-S40 confirm hash"
        );
    }

    #[test]
    fn set_extended_label_flips_a_built_plan_and_reseals() {
        // Slice 6 part b: the write-side override (`write
        // --extended-label`) flips the choice on an already-built plan
        // and re-seals exactly the way `build` does: the recomputed
        // confirm hash matches the stored one, so the plan stays
        // verifiable after the edit.
        let mut plan = build(
            test_device(),
            test_image(ImageKind::Iso),
            &test_options(false),
        )
        .expect("the plan seals");
        assert!(!plan.options.extended_label);
        let before = plan.confirm.clone();
        set_extended_label(&mut plan, true).expect("the plan takes the flag");
        assert!(plan.options.extended_label);
        assert_ne!(
            plan.confirm, before,
            "the flag joins the canonical options, so the hash moves"
        );
        assert_eq!(
            plan.confirm,
            plan.confirm().expect("the resealed plan serialises"),
            "the re-seal recomputed the confirm hash"
        );

        // Flipping back off restores the pre-S40 shape (and its hash):
        // `false` serialises to nothing again.
        let plain = build(
            test_device(),
            test_image(ImageKind::Iso),
            &test_options(false),
        )
        .expect("the plain plan seals");
        set_extended_label(&mut plan, false).expect("the plan takes the flag off");
        assert!(!plan.options.extended_label);
        assert_eq!(
            plan.confirm, plain.confirm,
            "off again means the pre-S40 confirm hash"
        );
    }

    #[test]
    fn windows_plans_the_to_go_layout_without_a_write_step() {
        // A Windows To Go plan carries no write step: the bootloader
        // step applies the WIM onto the mounted NTFS data partition,
        // and no tree reader takes a WIM — a copy step would only
        // refuse with "copy of a wim image". The mkfs filesystem and
        // the layout ignore the image kind and the `--filesystem`
        // flag alike (a `--scheme mbr` plan still seals here and is
        // refused later by the layout).
        for (name, kind) in [("image.iso", ImageKind::Iso), ("image.iso", ImageKind::Wim)] {
            let mut options = test_options(false);
            options.bootloader = BootloaderOpt::Windows;
            options.filesystem = Filesystem::Fat32;
            let planned = steps(Path::new(name), &kind, &options);
            assert!(
                planned
                    .iter()
                    .all(|step| !matches!(step, Step::Write { .. })),
                "no write step in {planned:?}"
            );
            let mut bootloader = None;
            let mut mkfs = None;
            for step in &planned {
                match step {
                    Step::Bootloader { mode } => bootloader = Some(mode.clone()),
                    Step::Mkfs { filesystem, .. } => mkfs = Some(filesystem.clone()),
                    _ => {}
                }
            }
            assert_eq!(
                bootloader.expect("the plan carries a bootloader step"),
                BootloaderMode::Windows,
                "windows is emitted verbatim"
            );
            assert_eq!(
                mkfs.expect("the plan carries a mkfs step"),
                Filesystem::Ntfs,
                "the data partition is NTFS whatever --filesystem says"
            );
            assert_eq!(
                planned_layout(name, &kind, BootloaderOpt::Windows),
                Layout::WindowsToGo,
                "windows stamps the Windows To Go layout"
            );
        }
        // The sealed plan records the overridden NTFS in its options
        // too, so options and the mkfs step agree — while an mbr
        // scheme still seals here (the layout refuses it later).
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::Windows;
        options.filesystem = Filesystem::Fat32;
        let plan = match build(test_device(), test_image(ImageKind::Wim), &options) {
            Ok(plan) => plan,
            Err(fail) => panic!("the windows plan seals: {fail}"),
        };
        assert_eq!(plan.options.filesystem, Filesystem::Ntfs);
        assert!(
            plan.steps
                .iter()
                .all(|step| !matches!(step, Step::Write { .. })),
            "no write step in {:?}",
            plan.steps
        );
        let mkfs = plan
            .steps
            .iter()
            .find_map(|step| match step {
                Step::Mkfs { filesystem, .. } => Some(filesystem.clone()),
                _ => None,
            })
            .expect("the plan carries a mkfs step");
        assert_eq!(mkfs, Filesystem::Ntfs);
    }

    #[test]
    fn build_refuses_an_overlong_fat32_label_before_sealing() {
        // The 18-byte `Fedora-KDE-Live-45` cannot fit FAT32's 11-byte
        // field. `build` must refuse it before returning a Plan, so no
        // plan can authorise wipe/mkpart and only fail later at mkfs.
        let mut options = test_options(false);
        options.filesystem = Filesystem::Fat32;
        options.label = Some("Fedora-KDE-Live-45".to_string());
        let refused = build(test_device(), test_image(ImageKind::Iso), &options)
            .expect_err("an 18-byte FAT32 label refuses before a plan is sealed");
        assert!(
            matches!(refused, PlanError::Usage(_)),
            "a bad label is a usage error: {refused:?}"
        );
        let message = refused.to_string();
        assert!(message.contains("11"), "the ceiling is named: {message}");
        assert!(
            message.contains("18"),
            "the actual length is named: {message}"
        );
        assert!(
            message.contains("fat32"),
            "the filesystem is named: {message}"
        );
    }

    #[test]
    fn build_refuses_a_label_the_overridden_filesystem_cannot_store() {
        // A Windows To Go plan formats NTFS whatever `--filesystem`
        // said. A 40-byte label is legal for UDF (126 bytes) but not
        // for NTFS (32 units), so this refusal proves the *built*
        // step's filesystem is validated, not the raw options.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::Windows;
        options.filesystem = Filesystem::Udf;
        options.label = Some("R".repeat(40));
        let refused = build(test_device(), test_image(ImageKind::Wim), &options)
            .expect_err("the ntfs override still enforces its own 32-unit ceiling");
        assert!(matches!(refused, PlanError::Usage(_)));
        assert!(
            refused.to_string().contains("ntfs"),
            "the overridden filesystem is the one validated: {refused}"
        );
    }

    #[test]
    fn build_refuses_msdos_without_fat32() {
        // The MS-DOS installer writes a FAT32 volume: any other
        // filesystem is a usage refusal with the exact message, before
        // any hash is sealed, so a plan cannot be built that is
        // guaranteed to stop at the last step.
        for (filesystem, accepted) in [
            (Filesystem::Fat32, true),
            (Filesystem::Exfat, false),
            (Filesystem::Ntfs, false),
            (Filesystem::Ext4, false),
        ] {
            let mut options = test_options(false);
            options.bootloader = BootloaderOpt::MsDos;
            options.msdos_dir = Some("/tmp/dos".to_string());
            options.filesystem = filesystem.clone();
            if accepted {
                let plan = match build(test_device(), test_image(ImageKind::Iso), &options) {
                    Ok(plan) => plan,
                    Err(fail) => panic!("{filesystem:?} seals: {fail}"),
                };
                let mode = plan
                    .steps
                    .iter()
                    .find_map(|step| match step {
                        Step::Bootloader { mode } => Some(mode.clone()),
                        _ => None,
                    })
                    .expect("the plan carries a bootloader step");
                assert_eq!(mode, BootloaderMode::MsDos);
            } else {
                let refused = build(test_device(), test_image(ImageKind::Iso), &options)
                    .expect_err("non-fat32 refuses");
                assert_eq!(
                    refused.to_string(),
                    "MS-DOS needs a FAT32 data partition; choose --filesystem fat32",
                    "the refusal carries the exact message"
                );
                assert!(refused.to_string().is_ascii(), "the refusal stays ASCII");
            }
        }
    }

    #[test]
    fn build_refuses_msdos_without_its_directory() {
        // The three system files are user-supplied for licensing
        // reasons: without `--msdos-dir` the plan refuses with the
        // exact message, before any hash is sealed. An empty string
        // counts as absent, so it refuses the same way.
        for dir in [None, Some(String::new())] {
            let mut options = test_options(false);
            options.bootloader = BootloaderOpt::MsDos;
            options.msdos_dir = dir;
            let refused = build(test_device(), test_image(ImageKind::Iso), &options)
                .expect_err("no dir refuses");
            assert_eq!(
                refused.to_string(),
                "MS-DOS needs --msdos-dir with the user's IO.SYS, MSDOS.SYS and COMMAND.COM",
                "the refusal carries the exact message"
            );
            assert!(refused.to_string().is_ascii(), "the refusal stays ASCII");
        }
    }

    #[test]
    fn build_refuses_msdos_dir_with_other_modes() {
        // No other installer reads the directory: pairing it with any
        // other bootloader mode refuses with the exact message, before
        // any hash is sealed.
        for bootloader in [
            BootloaderOpt::Auto,
            BootloaderOpt::Syslinux,
            BootloaderOpt::Windows,
            BootloaderOpt::Freedos,
            BootloaderOpt::None,
        ] {
            let mut options = test_options(false);
            options.bootloader = bootloader;
            options.msdos_dir = Some("/tmp/dos".to_string());
            let refused = build(test_device(), test_image(ImageKind::Iso), &options)
                .expect_err("a misplaced dir refuses");
            assert_eq!(
                refused.to_string(),
                "--msdos-dir only applies to --bootloader msdos",
                "the refusal carries the exact message for {bootloader:?}"
            );
            assert!(refused.to_string().is_ascii(), "the refusal stays ASCII");
        }
    }

    #[test]
    fn msdos_plans_no_write_step_but_keeps_bootloader_msdos() {
        // MS-DOS needs `IO.SYS` as the first root entry of the fresh
        // volume, so the plan carries no transfer step: wipe, table,
        // partition, format, bootloader, finalize. The directory rides
        // into the sealed options for the installer.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::MsDos;
        options.msdos_dir = Some("/tmp/dos".to_string());
        let plan = match build(test_device(), test_image(ImageKind::Iso), &options) {
            Ok(plan) => plan,
            Err(fail) => panic!("the msdos plan seals: {fail}"),
        };
        assert!(
            plan.steps
                .iter()
                .all(|step| !matches!(step, Step::Write { .. })),
            "no write step in {:?}",
            plan.steps
        );
        let bootloader = plan
            .steps
            .iter()
            .find_map(|step| match step {
                Step::Bootloader { mode } => Some(mode.clone()),
                _ => None,
            })
            .expect("the plan carries a bootloader step");
        assert_eq!(bootloader, BootloaderMode::MsDos);
        assert_eq!(
            plan.steps.len(),
            6,
            "wipe, mklabel, mkpart, mkfs, bootloader, finalize"
        );
        assert_eq!(plan.options.msdos_dir.as_deref(), Some("/tmp/dos"));
        // `freedos` still plans its transfer step; `windows`
        // plans none either (its bootloader step applies the WIM).
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::Freedos;
        let plan = match build(test_device(), test_image(ImageKind::Iso), &options) {
            Ok(plan) => plan,
            Err(fail) => panic!("the freedos plan seals: {fail}"),
        };
        assert!(
            plan.steps
                .iter()
                .any(|step| matches!(step, Step::Write { .. })),
            "other modes keep their write step"
        );
    }

    #[test]
    fn build_plans_standalone_media_without_a_write_step() {
        // Slice 7/9 part c: `no_image` frees the freedos and none
        // selectors from the image requirement entirely — no transfer
        // step exists (nothing reads an image that was never
        // supplied), the bootloader step keeps the requested mode, and
        // the empty image placeholder the front end passed rides into
        // the sealed plan untouched. Image-bound plans keep their
        // write step (pinned by
        // `build_refuses_msdos_without_its_directory`), and an
        // image-bound `msdos` plan keeps its no-write shape.
        let placeholder = ImageRef {
            path: String::new(),
            size_bytes: 0,
            sha256: String::new(),
            kind: ImageKind::Unknown,
        };
        for bootloader in [BootloaderOpt::Freedos, BootloaderOpt::None] {
            let mut options = test_options(false);
            options.bootloader = bootloader;
            options.no_image = true;
            let plan = match build(test_device(), placeholder.clone(), &options) {
                Ok(plan) => plan,
                Err(fail) => panic!("{bootloader:?} seals standalone: {fail}"),
            };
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
            assert_eq!(mode, bootloader.mode());
            assert_eq!(
                plan.steps.len(),
                6,
                "{bootloader:?}: wipe, mklabel, mkpart, mkfs, bootloader, finalize"
            );
            assert_eq!(
                plan.image, placeholder,
                "the placeholder is sealed verbatim"
            );
        }
        // A standalone `msdos` plan keeps the exact shape the CLI's
        // image-carrying `msdos` plan has: no write step, the user's
        // directory in the options.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::MsDos;
        options.msdos_dir = Some("/tmp/dos".to_string());
        options.no_image = true;
        let plan = build(test_device(), placeholder, &options).expect("msdos seals standalone");
        assert!(
            plan.steps
                .iter()
                .all(|step| !matches!(step, Step::Write { .. })),
            "no write step in {:?}",
            plan.steps
        );
        assert_eq!(plan.options.msdos_dir.as_deref(), Some("/tmp/dos"));
    }

    #[test]
    fn build_refuses_no_image_with_an_image_bound_bootloader() {
        // An image-less plan whose bootloader transfers an image would
        // stop at its write step on the absent file, so the
        // combination refuses with the exact message, naming the mode.
        for bootloader in [
            BootloaderOpt::Auto,
            BootloaderOpt::Syslinux,
            BootloaderOpt::Grub2,
            BootloaderOpt::UefiNtfs,
            BootloaderOpt::Windows,
        ] {
            let mut options = test_options(false);
            options.bootloader = bootloader;
            options.no_image = true;
            // The uefi-ntfs filesystem gate runs first in `build`; give
            // it its own legal filesystem so this loop proves the
            // no-image refusal itself, not an earlier one.
            if bootloader == BootloaderOpt::UefiNtfs {
                options.filesystem = Filesystem::Ntfs;
            }
            let refused = build(test_device(), test_image(ImageKind::Iso), &options)
                .expect_err("no-image refuses");
            assert_eq!(
                refused.to_string(),
                format!(
                    "planning without an image needs the freedos, msdos or none \
                     bootloader; {} transfers an image",
                    bootloader_flag_name(bootloader)
                ),
                "the refusal carries the exact message for {bootloader:?}"
            );
            assert!(refused.to_string().is_ascii(), "the refusal stays ASCII");
        }
    }

    #[test]
    fn build_refuses_persistence_without_an_image() {
        // The persistence tail feeds Linux live media: without an image
        // there is nothing to persist, so the combination refuses
        // rather than sealing a formatted stick with an unused ext4
        // partition.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::None;
        options.no_image = true;
        options.persistence = true;
        let refused =
            build(test_device(), test_image(ImageKind::Unknown), &options).expect_err("refuses");
        assert_eq!(
            refused.to_string(),
            "persistence is a Linux live-medium tail and needs an image; \
             plan standalone media without --persistence",
            "the refusal carries the exact message"
        );
    }

    #[test]
    fn standalone_plan_keys_on_the_empty_path_and_the_imageless_modes() {
        // The write-time gates' signal, pinned exactly: only the triple
        // (empty image path, freedos/msdos/none bootloader step, no
        // write step) is standalone. A real image path is never
        // standalone, whatever the bootloader (the CLI's `msdos` plans
        // carry and re-verify their detection-record image), an empty
        // path with an image-bound bootloader is not either, and a
        // plan that smuggles a write step behind an image-less
        // bootloader is refused through the pinned empty-path gate
        // instead of skipping the image checks.
        let plan = |image_path: &str, mode: BootloaderMode| Plan {
            version: PLAN_VERSION,
            created_by: "test".to_string(),
            device: DeviceRef {
                path: "/dev/sdz".to_string(),
                block_device: true,
                size_bytes: Some(1),
                serial: None,
                model: None,
                sysfs: None,
            },
            image: ImageRef {
                path: image_path.to_string(),
                size_bytes: 1,
                sha256: "0".repeat(64),
                kind: ImageKind::Unknown,
            },
            options: furus_proto::Options {
                scheme: Scheme::Gpt,
                target: Target::Uefi,
                filesystem: Filesystem::Fat32,
                label: None,
                cluster_bytes: None,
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
            steps: vec![Step::Bootloader { mode }],
            confirm: String::new(),
        };
        for mode in [
            BootloaderMode::Freedos,
            BootloaderMode::MsDos,
            BootloaderMode::None,
        ] {
            assert!(
                super::standalone_plan(&plan("", mode.clone())),
                "empty path + {mode:?} is standalone"
            );
            assert!(
                !super::standalone_plan(&plan("image.iso", mode.clone())),
                "a real image path is never standalone ({mode:?})"
            );
            // A write step behind the image-less bootloader makes the
            // plan not standalone: the empty-path gate then refuses it
            // before any wipe (slice 7c review fix).
            let mut with_write = plan("", mode.clone());
            with_write.steps.insert(
                0,
                Step::Write {
                    mode: WriteMode::Copy,
                },
            );
            assert!(
                !super::standalone_plan(&with_write),
                "empty path + {mode:?} + a write step is not standalone"
            );
        }
        for mode in [
            BootloaderMode::Auto,
            BootloaderMode::Syslinux,
            BootloaderMode::Grub2,
            BootloaderMode::Windows,
        ] {
            assert!(
                !super::standalone_plan(&plan("", mode.clone())),
                "empty path + {mode:?} is not standalone"
            );
        }
    }

    #[test]
    fn device_ref_grades_missing_and_non_block_paths() {
        // Dry-run relaxes both checks and keeps the mapper fields empty.
        let probe = super::DeviceProbe::unknown("/dev/null");
        let device = device_ref(&probe, true).expect("dry-run grades");
        assert!(!device.block_device);
        assert_eq!(device.size_bytes, None);

        // Without dry-run a missing path is a device refusal…
        let missing = super::DeviceProbe {
            path: "/no/such/device".to_string(),
            exists: false,
            block_device: false,
            error: Some("No such file or directory (os error 2)".to_string()),
            facts: None,
        };
        let error = device_ref(&missing, false).expect_err("missing refuses");
        assert!(matches!(error, super::PlanError::Device(_)));
        assert!(error.to_string().contains("--dry-run"));

        // …and an existing non-block path is a safety refusal.
        let char_device = super::DeviceProbe {
            path: "/dev/null".to_string(),
            exists: true,
            block_device: false,
            error: None,
            facts: None,
        };
        let error = device_ref(&char_device, false).expect_err("non-block refuses");
        assert!(matches!(error, super::PlanError::Safety(_)));
    }

    #[test]
    fn device_ref_enriches_from_discovery_facts() {
        let probe = super::DeviceProbe {
            path: "/dev/sdb".to_string(),
            exists: true,
            block_device: true,
            error: None,
            facts: Some(super::DeviceFacts {
                size_bytes: 32_010_928_128,
                serial: Some("ABC123".to_string()),
                model: Some("Furus Test Stick".to_string()),
                sysfs: "/sys/class/block/sdb".to_string(),
            }),
        };
        let device = device_ref(&probe, false).expect("the device grades");
        assert!(device.block_device);
        assert_eq!(device.size_bytes, Some(32_010_928_128));
        assert_eq!(device.serial.as_deref(), Some("ABC123"));
        assert_eq!(device.model.as_deref(), Some("Furus Test Stick"));
        assert_eq!(device.sysfs.as_deref(), Some("/sys/class/block/sdb"));
    }

    #[test]
    fn persistence_reserves_a_tail_partition_and_the_default_does_not() {
        // The option must reach the table `mkpart` stamps, not just the
        // plan's options record: `Persistence` plans a data partition
        // plus a 256 MiB ext4 tail, the default plans one data
        // partition. Pin both through the same `PlanRequest` the
        // executor derives from the step's layout.
        const SIZE: u64 = 512 * 1024 * 1024;
        let table = |persistence: bool| {
            let mut options = test_options(false);
            options.persistence = persistence;
            let plan =
                build(test_device(), test_image(ImageKind::Iso), &options).expect("the plan seals");
            assert_eq!(plan.options.persistence, persistence);
            let layout = plan
                .steps
                .iter()
                .find_map(|step| match step {
                    Step::Mkpart { layout, .. } => Some(layout.clone()),
                    _ => None,
                })
                .expect("the plan carries an mkpart step");
            let request = crate::part::plan::request(
                crate::pipeline::steps::layout_kind_of(&layout),
                crate::part::TableKind::Mbr,
                512,
                SIZE,
                crate::part::plan::DataType::Fat32,
            )
            .expect("the request plans");
            crate::part::plan::plan(&request).expect("the table plans")
        };
        let plain = table(false);
        let with = table(true);
        assert_eq!(plain.partitions.len(), 1, "the default plans one partition");
        assert_eq!(plain.partitions[0].role, "data");
        assert!(
            plain
                .partitions
                .iter()
                .all(|part| part.role != "persistence"),
            "no tail without the option: {:?}",
            plain.partitions
        );
        assert_eq!(with.partitions.len(), 2, "persistence plans two partitions");
        assert_eq!(with.partitions[0].role, "data");
        let tail = &with.partitions[1];
        assert_eq!(tail.role, "persistence");
        let tail_bytes = (tail.last_lba - tail.start_lba + 1) * 512;
        assert!(
            tail_bytes >= 256 * 1024 * 1024,
            "the reserved tail is at least 256 MiB: {tail_bytes}"
        );
        let plain_data = (plain.partitions[0].last_lba - plain.partitions[0].start_lba + 1) * 512;
        let with_data = (with.partitions[0].last_lba - with.partitions[0].start_lba + 1) * 512;
        assert!(
            with_data + tail_bytes <= plain_data,
            "the data partition pays for the tail: {with_data} + {tail_bytes} <= {plain_data}"
        );
    }

    #[test]
    fn build_refuses_persistence_on_layouts_that_own_the_tail() {
        // uefi-ntfs and windows already stamp an ESP (and an MSR); a
        // persistence tail cannot be added there, so the option must be
        // refused rather than silently dropped from the mkpart layout.
        for (bootloader, filesystem) in [
            (BootloaderOpt::UefiNtfs, Filesystem::Ntfs),
            (BootloaderOpt::Windows, Filesystem::Fat32),
        ] {
            let mut options = test_options(false);
            options.bootloader = bootloader;
            options.filesystem = filesystem;
            options.persistence = true;
            let error = build(test_device(), test_image(ImageKind::Iso), &options)
                .expect_err("the specialised layout refuses persistence");
            assert!(
                matches!(error, PlanError::Usage(_)),
                "a usage refusal: {error:?}"
            );
            let text = error.to_string();
            assert!(text.contains("persistence"), "{text}");
            assert!(text.contains("esp/msr"), "{text}");
        }
    }

    #[test]
    fn build_refuses_persistence_with_dos_family_bootloaders() {
        // The persistence tail is an ext4 Linux volume; FreeDOS,
        // KolibriOS and MS-DOS are FAT32-only and cannot use it. A
        // combined request must fail closed with a usage error instead
        // of stamping an unusable 0x83 tail beside their FAT32 data
        // volume (or silently dropping the option).
        for bootloader in [
            BootloaderOpt::Freedos,
            BootloaderOpt::Kolibri,
            BootloaderOpt::MsDos,
        ] {
            let mut options = test_options(false);
            options.bootloader = bootloader;
            options.filesystem = Filesystem::Fat32;
            if bootloader == BootloaderOpt::MsDos {
                options.msdos_dir = Some("/tmp/furus-msdos".to_owned());
            }
            options.persistence = true;
            let error = build(test_device(), test_image(ImageKind::Iso), &options)
                .expect_err("the DOS-family layout refuses persistence");
            assert!(
                matches!(error, PlanError::Usage(_)),
                "a usage refusal for {bootloader:?}: {error:?}"
            );
            let text = error.to_string();
            assert!(text.contains("persistence"), "{text}");
            assert!(text.contains("ext4"), "{text}");
        }
        // The same installers without persistence still seal, so the
        // refusal is specific to the combination, not to the mode.
        let mut options = test_options(false);
        options.bootloader = BootloaderOpt::Freedos;
        options.filesystem = Filesystem::Fat32;
        build(test_device(), test_image(ImageKind::Iso), &options)
            .expect("FreeDOS alone still plans");
    }
}
