//! The device facts S04 harvests from sysfs and the udev data records.
//!
//! [`Device`] mirrors what Furus shows in its device combo box plus what
//! later slices need: S05 recomputes the safety verdict from the sysfs
//! paths, the S06 plan carries the serial/sysfs identity and the S24a GUI
//! renders the human fields. The field names are fixed by PLAN §9-S04 —
//! keep them when adding anything, so plan devices, configs and the
//! parity ledger stay comparable across slices.

use furus_core::text::device_text;
use serde::Serialize;

/// Bus transport, classified from the resolved sysfs path (never probed).
///
/// Discovery only needs to answer two questions reliably: "is this a USB
/// stick?" ([`usb`](Device::usb)) and "what should the label say?".
/// The transport chain is visible in the kernel device tree path, e.g.
/// `.../usb1/1-2/1-2:1.0/host1/target1:0:0/6:0:0:0/block/sdb`, so the
/// classification is best-effort by design and exotic buses land in
/// [`Transport::Other`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// USB mass storage — the media Furus exists for.
    Usb,
    /// SATA/SCSI-attached disk (device path through `ataN`/`hostM`).
    Sata,
    /// NVMe namespace on a controller device.
    Nvme,
    /// MMC/SD storage (`mmcblk*` under an `mmc` controller path).
    Mmc,
    /// Virtual disk (virtio and friends); never a candidate, even with
    /// show-all — [`filter`](crate::sysfs::filter) drops it
    /// unconditionally (PLAN §9) — but still enumerated so `--sysfs-root`
    /// fixtures and container plateaus stay truthful.
    Virtual,
    /// A real block device whose transport matches no known marker.
    Other,
    /// No `device` link: nothing to classify from.
    Unknown,
}

impl Transport {
    /// Lowercase tag, identical to the serialized JSON tag above
    /// (`"usb"`, `"sata"`, ...), so human CLI output never drifts from
    /// the machine-readable form.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Usb => "usb",
            Transport::Sata => "sata",
            Transport::Nvme => "nvme",
            Transport::Mmc => "mmc",
            Transport::Virtual => "virtual",
            Transport::Other => "other",
            Transport::Unknown => "unknown",
        }
    }
}

/// One partition directory of an enumerated disk.
///
/// S04 lists these straight from sysfs; S05 re-derives the authoritative
/// table (start, type, flags) from the device itself. Keeping the S04
/// view distinct keeps discovery pure read-only sysfs work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Partition {
    /// Kernel name (== sysfs directory name), e.g. `sdb1`.
    pub name: String,
    /// Partition number parsed from a plain-digit suffix (`sdb1` → 1).
    /// `None` for `p`-separated suffixes (`nvme0n1p1`) where the base/
    /// partition split is ambiguous; the entry is still published because
    /// S05 reads the table itself anyway.
    pub number: Option<u32>,
    /// Capacity in bytes (sysfs `size` is in 512-byte units).
    pub size_bytes: u64,
    /// `ID_FS_TYPE` from the udev data record (`"vfat"`, `"iso9660"`,
    /// ...), `None` when udev has no record or no filesystem.
    pub fstype: Option<String>,
}

/// A block device as discovered from sysfs + udev data (S04).
///
/// Field order is publish-facing: the CLI `--json` output serialises this
/// structure verbatim, so any reorder is a JSON-visible change and must
/// be deliberate. The fields S05 needs that discovery cannot honestly
/// fill in this slice (`partition_table` from the helper, mount state)
/// stay out of this type on purpose — [`sysfs`](crate::sysfs) does not
/// read block devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Device {
    /// Canonical sysfs path of the device directory, e.g.
    /// `<root>/class/block/sdb`. Stable within one root; *not* the stable
    /// config key — see [`Device::identity`].
    pub sysfs: String,
    /// Kernel name, e.g. `sdb` (the sysfs directory name).
    pub name: String,
    /// Device node path, e.g. `/dev/sdb`.
    ///
    /// `/dev/<name>` is used instead of the udev `DEVNAME` link: for
    /// whole disks the kernel names match 1:1, and reading udev
    /// `S:` symlinks would need a second record pass for no benefit in
    /// S04.
    pub dev_path: String,
    /// Capacity in bytes; `0` when sysfs has no readable `size`.
    pub size_bytes: u64,
    /// Logical block size; `512` when `queue/logical_block_size` is
    /// missing or unreadable (the kernel default for rotational media).
    pub sector_size: u32,
    /// Physical block size; falls back to [`sector_size`](Device::sector_size)
    /// when the attribute is missing, because none of the S04 consumers
    /// do offset math with it.
    pub physical_sector_size: u32,
    /// Card-removable flag from sysfs (`removable` attribute).
    pub removable: bool,
    /// Write-protected flag from sysfs (`ro` attribute).
    pub read_only: bool,
    /// `true` only when the transport chain is USB — the core
    /// "show USB sticks" filter depends on this.
    pub usb: bool,
    /// `device/vendor` text, `None` when absent (common on cheap sticks).
    pub vendor: Option<String>,
    /// `device/model` text, `None` when absent.
    pub model: Option<String>,
    /// Stable serial from sysfs or udev (`ID_SERIAL_SHORT`), `None` when
    /// the device has none.
    pub serial: Option<String>,
    /// Best-effort transport classification (see [`Transport`]).
    pub transport: Transport,
    /// `ID_PART_TABLE_TYPE` (e.g. `"dos"`, `"gpt"`), `None` when udev
    /// gives no answer; S05 re-reads the table itself.
    pub partition_table: Option<String>,
    /// USB `vid:pid`, e.g. `"0781:5583"`, from the sysfs USB device node
    /// or the udev `ID_VENDOR_ID`/`ID_MODEL_ID` pair.
    pub vid_pid: Option<String>,
    /// `ID_PATH` (udev's port chain, e.g.
    /// `pci-0000:00:14.0-usb-0:2:1.0`); distinguishes identical sticks in
    /// different sockets, but changes when the user plugs elsewhere.
    pub port_path: Option<String>,
    /// Partition directories of this disk, ordered by number then name.
    pub partitions: Vec<Partition>,
    /// USB protocol version, e.g. `"2.00"`, `"3.20"`, from the `version`
    /// attribute of the USB device node discovery walks up to (see
    /// [`crate::sysfs`]); `None` when the device is not USB or no node in
    /// its transport chain carries the attribute. Human spelling per
    /// [`usb_generation_text`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usb_version: Option<String>,
    /// Negotiated USB link speed in Mbps, from the `speed` attribute of
    /// the same node (`12`, `480`, `5000`, ...). The fractional low-speed
    /// value `1.5` cannot be carried in an integer field and reads as
    /// `None` — [`usb_speed_text`] still knows the Rufus wording for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usb_speed_mbps: Option<u32>,
}

impl Device {
    /// The stable configuration key for this device (PLAN §9-S04).
    ///
    /// Anchors are hardware facts that survive being moved between
    /// sockets and machines: the serial and USB `vid:pid`. The port path
    /// is only joined when an anchor exists — it disambiguates identical
    /// sticks, but never anchors on it, because a port path changes when
    /// the stick moves.
    ///
    /// A device with neither serial nor `vid:pid` is *not* stably
    /// identifiable; the key degrades to `sysfs=<path>` (its position in
    /// the current enumeration) and the S24a GUI must warn that the
    /// user's per-device settings will not follow it around.
    #[must_use]
    pub fn identity(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(serial) = &self.serial {
            parts.push(format!("serial={serial}"));
        }
        if let Some(vid_pid) = &self.vid_pid {
            parts.push(format!("vidpid={vid_pid}"));
        }
        // The port path is a disambiguator, never an anchor: only join it
        // when at least one stable anchor exists.
        if (self.serial.is_some() || self.vid_pid.is_some())
            && let Some(port_path) = &self.port_path
        {
            parts.push(format!("path={port_path}"));
        }
        if parts.is_empty() {
            format!("sysfs={}", self.sysfs)
        } else {
            parts.join("|")
        }
    }
}

// ---------------------------------------------------------------------------
// USB link diagnostics (S40.8 part b): pure formatting over the facts
// [`crate::sysfs`] walked off the USB device node, so the CLI and the GUI
// share one wording and one downgrade rule.
// ---------------------------------------------------------------------------

/// The Rufus 4.16 speed wording for a sysfs `speed` value.
///
/// The sysfs attribute spells integral speeds as plain Mbps integers
/// (`480`, `5000`) and the low speed as the fraction `1.5`; this table
/// therefore keys on that decimal spelling, which is also the spelling
/// of [`Device::usb_speed_mbps`]. Table copied from Rufus 4.16
/// `src/dev.c` (`usb_speed[]`):
/// `"???", "1.5 Mbps", "12 Mbps", "480 Mbps", "5 Gbps", "10 Gbps",
/// "20 Gbps", "40 Gbps", "80 Gbps"` — the `"???"` unknown rung maps to
/// `None` here, because an absent label prints nothing rather than a
/// placeholder.
#[must_use]
pub fn usb_speed_text(speed: &str) -> Option<&'static str> {
    Some(match speed {
        "1.5" => "1.5 Mbps",
        "12" => "12 Mbps",
        "480" => "480 Mbps",
        "5000" => "5 Gbps",
        "10000" => "10 Gbps",
        "20000" => "20 Gbps",
        "40000" => "40 Gbps",
        "80000" => "80 Gbps",
        _ => return None,
    })
}

/// The USB generation label for a sysfs `version` attribute value (the
/// device's `bcdUSB`, e.g. `"2.00"`, `"3.20"`), in Rufus 4.16's wording.
///
/// # Evidence and the `USB 2.1` ambiguity
///
/// Rufus 4.16 (`src/dev.c`) labels a device with
/// `usb_version[props.current_speed]` — the generation table is keyed on
/// the negotiated **speed**, and its 480 Mbps rung is spelled
/// `"USB 2.1"` (with the comment `See, USB Forum, it *REALLY* isn't that
/// hard!!!`, a jab at the Forum's 2.x naming). Rufus's own `dev.h`
/// comments, however, name that same speed rung `USB 2.0`
/// (`USB_SPEED_HIGH_480M // USB 2.0`), and `version_to_speed` folds
/// `bcdUSB` `0x0200`, `0x0201` and `0x0210` into that one speed rung —
/// so in Rufus a device reporting version `2.00` would *display* as
/// `USB 2.1`, which contradicts the `dev.h` comment and the version the
/// device itself reports. The evidence for a `USB 2.0` versus `USB 2.1`
/// display label is therefore genuinely ambiguous **inside Rufus**.
///
/// Furus resolves this by deriving the label from the version the device
/// reports (`2.00` → `USB 2.0`, `2.10` → `USB 2.1`) and never from the
/// speed; the `2.10` rung is the one mapping Rufus's display table does
/// pin evidence for (its `USB 2.1` spelling), while `2.00` → `USB 2.0`
/// is the `dev.h`/bcdUSB reading. Every other rung below is speed-index
/// evidence from the same table.
#[must_use]
pub fn usb_generation_text(version: &str) -> Option<&'static str> {
    let (major, minor) = parse_usb_version(version)?;
    Some(match (major, minor) {
        (1, 0) => "USB 1.0",
        (1, 1) => "USB 1.1",
        (2, 0) => "USB 2.0",
        (2, 1) => "USB 2.1",
        (3, 0) => "USB 3.0",
        (3, 1) => "USB 3.1",
        (3, 2) => "USB 3.2",
        (4, 0) => "USB 4.0",
        (4, 1) => "USB 4.1",
        _ => return None,
    })
}

/// Split a sysfs `version` value into its `(major, generation-minor)`
/// numbers. The attribute is `bcdUSB`, where the minor is decimal digits
/// and the **tens** digit carries the generation step (`3.20` = USB 3.2,
/// `2.10` = USB 2.1, `2.01` folds into USB 2.0 — the same folding Rufus
/// 4.16's `version_to_speed` applies), so the minor value here is the
/// first digit; a one-digit spelling (`4.1`) already carries it. A
/// version with junk in either part (`2.0x`, no dot at all) is not a
/// version.
fn parse_usb_version(version: &str) -> Option<(u32, u32)> {
    let (major, minor) = version.split_once('.')?;
    if minor.is_empty() || !minor.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((major.parse().ok()?, u32::from(minor.as_bytes()[0] - b'0')))
}

/// The link label as Rufus 4.16 shows it in the device list, e.g.
/// `USB 3.2 (10 Gbps)`: the generation from the device's `version`
/// attribute with the negotiated speed text in parentheses. Whatever
/// part is known is shown alone (`USB 3.2`, or just `10 Gbps` when only
/// the speed was readable); `None` when the device carries no link
/// facts. The `version` string is device-derived, so it passes through
/// [`furus_core::text::device_text`] before it is rendered.
#[must_use]
pub fn usb_link_text(version: Option<&str>, speed_mbps: Option<u32>) -> Option<String> {
    let generation = version
        .map(device_text)
        .as_deref()
        .and_then(usb_generation_text);
    let speed = speed_mbps.and_then(|mbps| usb_speed_text(&mbps.to_string()));
    match (generation, speed) {
        (Some(generation), Some(speed)) => Some(format!("{generation} ({speed})")),
        (Some(generation), None) => Some(generation.to_string()),
        (None, Some(speed)) => Some(speed.to_string()),
        (None, None) => None,
    }
}

/// The non-fatal downgrade warning for a device whose negotiated link is
/// below its own protocol generation: a `version` of 3.0 or higher
/// running at 480 Mbps or less. `None` when the link is healthy, the
/// facts are unread, or the version is not a known 3.x/4.x spelling —
/// the warning needs *both* facts, never a guess. Shape follows Rufus
/// 4.16's own note (`dev.c`: `NOTE: This a %s (%s) device operating at
/// %s speed (%s)...`), reduced to one sentence; the speed text is the
/// same wording [`usb_speed_text`] uses.
#[must_use]
pub fn usb_speed_warning(version: Option<&str>, speed_mbps: Option<u32>) -> Option<String> {
    let version = version.map(device_text);
    let generation = match version.as_deref().and_then(parse_usb_version) {
        // `usb_generation_text` is total over every `(major, minor)`
        // pair `parse_usb_version` can produce for major ≥ 1, so a
        // known 3.x/4.x spelling always yields a label here; an
        // unknown future major (no label) stays silent.
        Some((major, minor)) if major >= 3 => {
            let label = format!("{major}.{minor}");
            usb_generation_text(&label)?
        }
        _ => return None,
    };
    let speed = speed_mbps?;
    if speed > 480 {
        return None;
    }
    let speed_text =
        usb_speed_text(&speed.to_string()).map_or_else(|| format!("{speed} Mbps"), str::to_string);
    Some(format!(
        "{generation} device running at USB 2.0 speed ({speed_text}); check the cable/port"
    ))
}

#[cfg(test)]
mod tests {
    use super::Device;
    use super::Partition;
    use super::Transport;

    /// Bare device with all interesting variants in place.
    fn sample() -> Device {
        Device {
            sysfs: "/sys/class/block/sdb".to_string(),
            name: "sdb".to_string(),
            dev_path: "/dev/sdb".to_string(),
            size_bytes: 31_103_926_272,
            sector_size: 512,
            physical_sector_size: 512,
            removable: true,
            read_only: false,
            usb: true,
            vendor: Some("SanDisk".to_string()),
            model: Some("Extreme".to_string()),
            serial: Some("4C530001120202116584".to_string()),
            transport: Transport::Usb,
            partition_table: Some("dos".to_string()),
            vid_pid: Some("0781:5583".to_string()),
            port_path: Some("pci-0000:00:14.0-usb-0:2:1.0".to_string()),
            partitions: vec![Partition {
                name: "sdb1".to_string(),
                number: Some(1),
                size_bytes: 23_750_025_472,
                fstype: Some("vfat".to_string()),
            }],
            usb_version: Some("3.20".to_string()),
            usb_speed_mbps: Some(5000),
        }
    }

    #[test]
    fn identity_anchors_and_joins_disambiguators() {
        let device = sample();
        assert_eq!(
            device.identity(),
            "serial=4C530001120202116584|vidpid=0781:5583|path=pci-0000:00:14.0-usb-0:2:1.0",
        );

        // A serial alone is a valid anchor; the port path still rides along.
        let serial_only = sample();
        let mut device = serial_only;
        device.vid_pid = None;
        assert_eq!(
            device.identity(),
            "serial=4C530001120202116584|path=pci-0000:00:14.0-usb-0:2:1.0",
        );
    }

    #[test]
    fn identity_without_anchors_falls_back_to_sysfs_position() {
        let mut device = sample();
        device.serial = None;
        device.vid_pid = None;
        assert_eq!(device.identity(), "sysfs=/sys/class/block/sdb");
    }

    #[test]
    fn transport_tags_match_json_names() {
        for (transport, tag) in [
            (Transport::Usb, "usb"),
            (Transport::Sata, "sata"),
            (Transport::Nvme, "nvme"),
            (Transport::Mmc, "mmc"),
            (Transport::Virtual, "virtual"),
            (Transport::Other, "other"),
            (Transport::Unknown, "unknown"),
        ] {
            // The human tag and the serde `rename_all = "snake_case"`
            // JSON tag are the same spelling; the actual wire output is
            // pinned by the CLI's `list --json` test
            // `list_json_matches_the_default_filter`.
            assert_eq!(transport.as_str(), tag, "{transport:?} tag");
        }
    }

    // ------------------------------------------------------------------
    // USB link diagnostics (S40.8 part b)
    // ------------------------------------------------------------------

    /// The speed table is the Rufus 4.16 `usb_speed[]` wording keyed on
    /// the sysfs spelling, including the fractional low speed.
    #[test]
    fn usb_speed_text_covers_the_rufus_table() {
        for (speed, want) in [
            ("1.5", "1.5 Mbps"),
            ("12", "12 Mbps"),
            ("480", "480 Mbps"),
            ("5000", "5 Gbps"),
            ("10000", "10 Gbps"),
            ("20000", "20 Gbps"),
            ("40000", "40 Gbps"),
            ("80000", "80 Gbps"),
        ] {
            assert_eq!(super::usb_speed_text(speed), Some(want), "{speed}");
        }
        for unknown in ["4800", "0", "1_5", "", "12.0", "480 ", "1.5\n"] {
            assert_eq!(super::usb_speed_text(unknown), None, "{unknown:?}");
        }
    }

    /// The generation table keyed on the device's own `version` value:
    /// bcdUSB minor tens-digit step (`3.20` = USB 3.2), and the two
    /// 2.x spellings land on different labels.
    #[test]
    fn usb_generation_text_covers_the_rufus_generations() {
        for (version, want) in [
            ("1.00", "USB 1.0"),
            ("1.10", "USB 1.1"),
            ("2.00", "USB 2.0"),
            ("2.01", "USB 2.0"),
            ("2.10", "USB 2.1"),
            ("3.00", "USB 3.0"),
            ("3.10", "USB 3.1"),
            ("3.20", "USB 3.2"),
            ("4.00", "USB 4.0"),
            ("4.10", "USB 4.1"),
            ("4.1", "USB 4.1"),
        ] {
            assert_eq!(super::usb_generation_text(version), Some(want), "{version}");
        }
        for unknown in ["", "2", "2.0x", "x.00", "5.00", "3.3", ".20", "3."] {
            assert_eq!(super::usb_generation_text(unknown), None, "{unknown:?}");
        }
    }

    /// The link label: both parts joined Rufus-style, either part alone,
    /// nothing when nothing is known. The device-derived `version` is
    /// sanitised before rendering.
    #[test]
    fn usb_link_text_joins_generation_and_speed_when_both_are_known() {
        assert_eq!(
            super::usb_link_text(Some("3.20"), Some(10000)).as_deref(),
            Some("USB 3.2 (10 Gbps)"),
        );
        // Version alone, speed alone, neither.
        assert_eq!(
            super::usb_link_text(Some("2.00"), None).as_deref(),
            Some("USB 2.0")
        );
        assert_eq!(
            super::usb_link_text(None, Some(480)).as_deref(),
            Some("480 Mbps")
        );
        assert_eq!(super::usb_link_text(None, None), None);
        // A version the table does not know contributes no generation
        // (no guess); the label degrades to the speed alone.
        assert_eq!(
            super::usb_link_text(Some("5.00"), Some(480)).as_deref(),
            Some("480 Mbps")
        );
        // Hostile bytes cannot ride into the label: the sanitiser
        // neutralises them before the parse, so they can never fake a
        // version — the generation part is simply dropped and the label
        // degrades to the speed alone.
        assert_eq!(
            super::usb_link_text(Some("3.20\u{1b}"), Some(480)).as_deref(),
            Some("480 Mbps"),
            "an ESC byte in `version` must not produce a generation label"
        );
        assert_eq!(
            super::usb_link_text(Some("2\u{7}.00"), Some(480)).as_deref(),
            Some("480 Mbps"),
            "a control byte in `version` must not produce a generation label"
        );
    }

    /// The downgrade warning fires exactly at 3.x/4.x ≤ 480 Mbps —
    /// never at 2.x, never at 3.x on 5 Gbps, never without both facts,
    /// and never for an unknown generation.
    #[test]
    fn usb_speed_warning_fires_only_for_a_downgraded_3x_link() {
        for (version, speed) in [
            ("3.00", 480),
            ("3.10", 480),
            ("3.20", 480),
            ("3.00", 12),
            ("4.00", 480),
        ] {
            let warned = super::usb_speed_warning(Some(version), Some(speed));
            assert!(warned.is_some(), "{version} at {speed} must warn");
            let warned = warned.expect("warned");
            assert!(
                warned.contains("device running at USB 2.0 speed"),
                "{warned}"
            );
            assert!(warned.contains("check the cable/port"), "{warned}");
        }
        assert_eq!(
            super::usb_speed_warning(Some("3.00"), Some(480)).as_deref(),
            Some("USB 3.0 device running at USB 2.0 speed (480 Mbps); check the cable/port"),
        );
        assert_eq!(
            super::usb_speed_warning(Some("3.20"), Some(12)).as_deref(),
            Some("USB 3.2 device running at USB 2.0 speed (12 Mbps); check the cable/port"),
        );
        // Not at 2.x…
        assert_eq!(super::usb_speed_warning(Some("2.00"), Some(480)), None);
        assert_eq!(super::usb_speed_warning(Some("2.10"), Some(480)), None);
        // …nor at 3.x on 5 Gbps…
        assert_eq!(super::usb_speed_warning(Some("3.00"), Some(5000)), None);
        // …nor with only one of the two facts…
        assert_eq!(super::usb_speed_warning(Some("3.00"), None), None);
        assert_eq!(super::usb_speed_warning(None, Some(480)), None);
        // …nor for a version the generation table does not know.
        assert_eq!(super::usb_speed_warning(Some("5.00"), Some(480)), None);
        // A speed value the wording table does not know still warns with
        // a plain Mbps rendering (no invented label).
        assert_eq!(
            super::usb_speed_warning(Some("3.00"), Some(100)).as_deref(),
            Some("USB 3.0 device running at USB 2.0 speed (100 Mbps); check the cable/port"),
        );
    }
}
