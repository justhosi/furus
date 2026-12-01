//! Superblock recognition from raw device bytes (S05).
//!
//! [`probe`] answers one question per area: "what kind of filesystem (or
//! volume manager) lives here?" — the same check Furus makes before it
//! dares to propose an erase. It is deliberately *not* a filesystem
//! reader: the magic checks are just sharp enough that S05 can (a)
//! recognise the volume managers the rewrite cannot create (LVM2,
//! btrfs, XFS, ZFS — PLAN §9-S05 "the last four only to *recognise and
//! refuse*", joined by Linux MD RAID in S40) and (b) tell the user what
//! an erase would destroy.
//!
//! Check order is pinned by tests where it matters: UDF before
//! ISO9660, because a UDF bridge image also contains the `CD001`
//! descriptor and must report as UDF. The remaining families have
//! disjoint magics and windows, so their relative order is conventional
//! (NTFS/exFAT/FAT before ext, then per the S05 deliverable list).
//!
//! Everything works on byte windows the caller supplies — short or
//! empty windows fail their magic check and never panic, matching the
//! `#![forbid(unsafe_code)]` crate rule and the S04 school of "a
//! missing attribute is normal, not an error".
//!
//! S40 (Rufus 4.16 parity) extends both halves of the question. The
//! filesystem side gained the families the decompiled `FUN_14000b810`
//! magic table names that this rewrite had not carried: EROFS, F2FS,
//! CramFS, APFS and Linux MD RAID. Of these only MD RAID is
//! [`refusable`](FsKind::refusable) — an active RAID member is
//! volume-manager metadata exactly like LVM2, while the four filesystem
//! families are erasable data like FAT or ext. The firmware side
//! answers a second, purely informational question — "does the raw
//! leading window carry a bootloader / SoC image tag?"
//! ([`FwKind`], [`probe_firmware`]) — which the report carries as a
//! label only; no write path consults it and nothing is refused on it.

use serde::Deserialize;
use serde::Serialize;

use crate::partition::MBR_SIGNATURE;

/// UDF/ISO volume descriptors are 2048 bytes apart; descriptor `n` sits
/// at byte `n * 2048`, so the probed descriptors 16..=23 span
/// `0x8000..0xC000`. A whole [`Sample::from_prefix`]-style prefix (64
/// KiB per the [`Sample`] contract) covers that window; shorter
/// prefixes just match nothing (graceful degradation).
const OPTICAL_SECTOR: u64 = 2048;
/// The first and last of the descriptors probed for UDF magics.
const OPTICAL_DESCRIPTOR_FIRST: u64 = 16;
const OPTICAL_DESCRIPTOR_LAST: u64 = 23;
/// Offsets of the FAT OEM tags (`FATxx   ` in the boot record's OEM
/// block; `FAT32   ` lives inside the extended boot record).
const FAT_MAGIC_OFFSET: usize = 54;
const FAT32_MAGIC_OFFSET: usize = 82;
/// Where the FAT BPB stores its bytes-per-sector `u16`.
const FAT_BPB_BYTES_PER_SECTOR: usize = 11;
/// Absolute position of the boot-sector signature, shared with MBR
/// disks ([`MBR_SIGNATURE`]).
const BOOT_SIGNATURE_OFFSET: usize = 510;
/// The ext superblock starts at byte 1024 of the volume, independent of
/// block size: the on-disk format fixes it there, so the field offsets
/// below add the superblock-relative positions to this base. All three
/// are absolute positions in the 64 KiB `prefix` window, which always
/// reaches them (even the end of the feature words sits far below the
/// window end).
const EXT_SUPERBLOCK_AT: usize = 0x400;
/// `s_magic` (`u16` 0xEF53): superblock-relative 56.
const EXT_MAGIC_OFFSET: usize = EXT_SUPERBLOCK_AT + 56;
/// `s_feature_compat` (`u32`): superblock-relative 92.
const EXT_COMPAT_OFFSET: usize = EXT_SUPERBLOCK_AT + 92;
/// `s_feature_incompat` (`u32`): superblock-relative 96.
const EXT_INCOMPAT_OFFSET: usize = EXT_SUPERBLOCK_AT + 96;
/// ext feature bits: `has_journal` in `s_feature_compat`, and the
/// ext4-only bits in `s_feature_incompat` (extents, 64bit, flex_bg,
/// ea_inode).
const EXT_FEATURE_JOURNAL: u32 = 0x4;
const EXT_FEATURE_INCOMPAT_EXT4: u32 = 0x40 | 0x80 | 0x200 | 0x400;
/// A swap signature is ten bytes sitting at the end of the first OS
/// page: offset 4086 for 4 KiB pages, 8182 for 8 KiB ones.
const SWAP_MAGIC_OFFSETS: [usize; 2] = [4096 - 10, 8192 - 10];
/// Spellings of the swap signature: the modern `SWAPSPACE2` and the
/// historical `SWAP-SPACE`. Both are accepted at **both** page ends —
/// swap is erasable data, so a generous accept-list costs nothing (a
/// misplaced magic must then be near-end-of-page, which the offsets
/// bound tightly).
const SWAP_MAGIC_SPACE2: &[u8; 10] = b"SWAPSPACE2";
const SWAP_MAGIC_DASH: &[u8; 10] = b"SWAP-SPACE";
/// LVM2 label: `LABELONE` at the start of the second sector plus the
/// `LVM2 001` type/version tag inside the same label record.
const LVM2_LABEL_ID_OFFSET: usize = 512;
const LVM2_TYPE_ID_OFFSET: usize = 536;
/// Cramfs magic, which the format stores in **either** byte order
/// (Rufus 4.16's `FUN_14000b810` compares the little-endian read `u32`
/// `0x28cd3d45`; big-endian images store the same value swapped).
const CRAMFS_MAGIC: u32 = 0x28CD_3D45;
/// The Cramfs superblock sits at the very start of the volume: both
/// the Linux UAPI header (`struct cramfs_super` with no preamble) and
/// the decompile's offset-0 compare agree on 0, and the `0x200`
/// "behind a preamble" placement some SoC images were speculated to
/// carry was considered and dropped for lack of evidence.
const CRAMFS_AT: usize = 0;
/// The Cramfs `signature[16]` field — `CRAMFS_SIGNATURE
/// "Compressed ROMFS"` in the UAPI header — which sits 16 bytes into
/// the superblock. Required alongside the magic so a stray `u32`
/// cannot promote arbitrary data to a filesystem claim; images built
/// with the reserved "wrong signature" flag deliberately fail here (a
/// false negative by design, never a false positive).
const CRAMFS_SIGNATURE: &[u8; 16] = b"Compressed ROMFS";
const CRAMFS_SIGNATURE_OFFSET: usize = CRAMFS_AT + 16;
/// APFS: the container super block `NXSB`, 32 bytes (`0x20`) into the
/// device — where the NX superb block of an APFS container sits.
const APFS_MAGIC_OFFSET: usize = 0x20;
/// The EROFS and F2FS superblocks both sit 1024 bytes (`0x400`) into
/// the volume, the same slot the ext superblock occupies relative to
/// its own base.
const EROFS_F2FS_SUPERBLOCK_AT: usize = 0x400;
/// EROFS superblock magic, a little-endian `u32` at that offset.
const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
/// F2FS superblock magic, a little-endian `u32` at that offset.
const F2FS_MAGIC: u32 = 0xF2F5_2010;
/// Linux MD RAID: the v1.x superblock magic, a little-endian `u32`.
/// The same magic sits at two placements: offset 0 is the v1.1 slot,
/// `0x1000` (4 KiB) the v1.2 one. Both are probed; v1.0 (superblock at
/// the end of the device) remains uncovered. The `fc 4e 2b a9` magic
/// is disjoint from every other offset-0 magic already probed (CramFS
/// `45 3d cd 28`/`28 cd 3d 45` and XFS `58 46 53 42`), so adding the
/// v1.1 slot keeps the answers of everything else byte-identical.
const MDRAID_MAGIC: u32 = 0xA92B_4EFC;
const MDRAID_OFFSETS: [usize; 2] = [0, 0x1000];

/// One recognised filesystem or volume-manager kind.
///
/// [`FsKind::as_str`] spells each variant exactly like the `snake_case`
/// JSON tag above (`"fat12"`, `"lvm2"`, ...), so human CLI output and
/// machine output never drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FsKind {
    /// FAT12 (floppy legacy, still around on tiny boot media).
    Fat12,
    /// FAT16.
    Fat16,
    /// FAT32 — what Furus creates for its FAT targets.
    Fat32,
    /// NTFS.
    Ntfs,
    /// exFAT.
    Exfat,
    /// ext2 (no journal bit).
    Ext2,
    /// ext3 (journal, no ext4-only features).
    Ext3,
    /// ext4 (ext4-only incompatible features).
    Ext4,
    /// UDF (Furus writes it; bridge images report here rather than ISO).
    Udf,
    /// ISO9660 (plain CD descriptor; Joliet variants report the same).
    Iso9660,
    /// Linux swap area.
    Swap,
    /// LVM2 physical volume — recognised only to refuse erasing it.
    Lvm2,
    /// Btrfs — recognised only to refuse erasing it.
    Btrfs,
    /// XFS — recognised only to refuse erasing it.
    Xfs,
    /// ZFS label — recognised only to refuse erasing it.
    Zfs,
    /// APFS container — named so the user knows what an erase would
    /// destroy; erasable data, not refusable.
    Apfs,
    /// EROFS (read-only filesystem, Android system images).
    Erofs,
    /// F2FS (flash-friendly filesystem).
    F2fs,
    /// CramFS (compressed ROM filesystem).
    Cramfs,
    /// Linux MD RAID v1.1/v1.2 member — recognised only to refuse
    /// erasing it: wiping a member destroys the array's metadata,
    /// exactly like wiping an LVM2 physical volume or a btrfs/XFS/ZFS
    /// volume. The v1.0 placement (superblock at the end of the
    /// device) is not probed.
    MdRaid,
}

impl FsKind {
    /// Lowercase ASCII slug, identical to the `snake_case` JSON tag of
    /// the variant above.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fat12 => "fat12",
            Self::Fat16 => "fat16",
            Self::Fat32 => "fat32",
            Self::Ntfs => "ntfs",
            Self::Exfat => "exfat",
            Self::Ext2 => "ext2",
            Self::Ext3 => "ext3",
            Self::Ext4 => "ext4",
            Self::Udf => "udf",
            Self::Iso9660 => "iso9660",
            Self::Swap => "swap",
            Self::Lvm2 => "lvm2",
            Self::Btrfs => "btrfs",
            Self::Xfs => "xfs",
            Self::Zfs => "zfs",
            Self::Apfs => "apfs",
            Self::Erofs => "erofs",
            Self::F2fs => "f2fs",
            Self::Cramfs => "cramfs",
            Self::MdRaid => "md_raid",
        }
    }

    /// True for the systems S05 only recognises in order to refuse
    /// erasing them — the write path (S07/S08) must never wipe a volume
    /// manager's metadata; a dedicated tool has to do that job. S40
    /// adds Linux MD RAID: an active member is the same class of
    /// metadata (the array's identity lives in the superblock), so a
    /// stick that is a RAID member is refused, not reformatted.
    #[must_use]
    pub fn refusable(self) -> bool {
        matches!(
            self,
            Self::Lvm2 | Self::Btrfs | Self::Xfs | Self::Zfs | Self::MdRaid
        )
    }
}

/// The three byte windows of one area the probe looks at.
///
/// `prefix` is the first 64 KiB of the area: it holds MBR/BPB and the
/// boot signature, the ext superblock at `0x438`, swap page 0 (and, for
/// 8 KiB pages, page 1 up to `0x2000`), the LVM2 label at 512, and the
/// whole volume-recognition sequence at `0x8000..0xC000` (descriptors
/// 16..=23 at 2048-byte pitch) that UDF and ISO9660 need. `at_64k` and
/// `at_128k` are the two superblock windows that live beyond what a
/// prefix should want to hold: btrfs at `+0x10000` and the ZFS label at
/// `+0x20000`, both 1 KiB nominally but read as far as the caller got.
///
/// A caller that could not read a window passes an empty slice — the
/// corresponding checks simply never match, they never invent bytes.
/// [`Sample::from_prefix`] supplies exactly the prefix with empty upper
/// windows (a 64-KiB prefix cannot reach `0x10000` anyway); the S05
/// inspection half hand-builds the struct from three direct reads.
#[derive(Debug, Clone, Copy)]
pub struct Sample<'a> {
    /// The first 64 KiB (`0x00000..0x10000`): MBR/BPB, ext superblock
    /// at `0x438`, swap page 0, LVM2 label at 512, and the ISO9660/UDF
    /// volume recognition sequence at `0x8000..0xC000`.
    pub prefix: &'a [u8],
    /// 1 KiB read at `0x10000`; the btrfs superblock magic `_BHRfS_M`
    /// sits at window offset `+0x40`.
    pub at_64k: &'a [u8],
    /// 1 KiB read at `0x20000`; the ZFS label magic `0x00bab10c` (a
    /// little-endian `u64`) sits at window offset `+0`.
    pub at_128k: &'a [u8],
}

impl<'a> Sample<'a> {
    /// A sample that can only probe prefix-relative layouts: the
    /// leading bytes as given, and empty upper windows. A 64-KiB prefix
    /// (the window contract above) does not reach `0x10000`, so there
    /// is nothing honest to carve for btrfs or ZFS from it — callers
    /// that have those windows supply them directly.
    #[must_use]
    pub fn from_prefix(prefix: &'a [u8]) -> Self {
        Self {
            prefix,
            at_64k: &[],
            at_128k: &[],
        }
    }
}

/// Does `buf` hold `magic` starting at `at`? Built on `get`, so a short
/// buffer answers false instead of panicking; the offset arithmetic is
/// checked because offsets are caller-supplied.
fn matches_at(buf: &[u8], at: usize, magic: &[u8]) -> bool {
    magic.iter().enumerate().all(|(index, expected)| {
        at.checked_add(index).and_then(|offset| buf.get(offset)) == Some(expected)
    })
}

/// Read one little-endian `u16` at `at` (no panicking indexing).
fn u16_le(buf: &[u8], at: usize) -> Option<u16> {
    let bytes = buf.get(at..at.checked_add(2)?)?;
    let unit: [u8; 2] = bytes.try_into().ok()?;
    Some(u16::from_le_bytes(unit))
}

/// Read one little-endian `u32` at `at`.
fn u32_le(buf: &[u8], at: usize) -> Option<u32> {
    let bytes = buf.get(at..at.checked_add(4)?)?;
    let unit: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_le_bytes(unit))
}

/// Read one big-endian `u32` at `at` (the Cramfs magic's second byte
/// order).
fn u32_be(buf: &[u8], at: usize) -> Option<u32> {
    let bytes = buf.get(at..at.checked_add(4)?)?;
    let unit: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_be_bytes(unit))
}

/// Read one little-endian `u64` at `at` (the ZFS label magic width).
fn u64_le(buf: &[u8], at: usize) -> Option<u64> {
    let bytes = buf.get(at..at.checked_add(8)?)?;
    let unit: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_le_bytes(unit))
}

/// UDF: `BEA01` or `NSR0` at the start of one of the 2048-byte-aligned
/// volume-recognition descriptors 16..=23.
fn probe_udf(prefix: &[u8]) -> bool {
    (OPTICAL_DESCRIPTOR_FIRST..=OPTICAL_DESCRIPTOR_LAST).any(|descriptor| {
        let at = usize::try_from(descriptor * OPTICAL_SECTOR).unwrap_or(usize::MAX);
        matches_at(prefix, at, b"BEA01") || matches_at(prefix, at, b"NSR0")
    })
}

/// Plain ISO9660: `CD001` one byte into descriptor 16 (offset 0 holds
/// the descriptor-type byte).
fn probe_iso9660(prefix: &[u8]) -> bool {
    matches_at(prefix, 0x8001, b"CD001")
}

/// Microsoft family: NTFS and exFAT by an 8-byte tag at offset 3; FAT
/// by its OEM tag (54: FAT12/FAT16, 82: FAT32) — but only with a sane
/// BPB and the boot signature in place, because the tag alone is a few
/// ASCII letters that random text can carry.
fn probe_microsoft(prefix: &[u8]) -> Option<FsKind> {
    if matches_at(prefix, 3, b"NTFS    ") {
        return Some(FsKind::Ntfs);
    }
    if matches_at(prefix, 3, b"EXFAT   ") {
        return Some(FsKind::Exfat);
    }
    let fat_kind = if matches_at(prefix, FAT_MAGIC_OFFSET, b"FAT12   ") {
        Some(FsKind::Fat12)
    } else if matches_at(prefix, FAT_MAGIC_OFFSET, b"FAT16   ") {
        Some(FsKind::Fat16)
    } else if matches_at(prefix, FAT32_MAGIC_OFFSET, b"FAT32   ") {
        Some(FsKind::Fat32)
    } else {
        None
    };
    let kind = fat_kind?;
    // BPB sanity: sectors must read, be a power of two inside the BIOS
    // range, and the format tools must have set the boot signature.
    let bytes_per_sector = u16_le(prefix, FAT_BPB_BYTES_PER_SECTOR)?;
    if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
        return None;
    }
    if prefix.get(BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 2) != Some(&MBR_SIGNATURE[..]) {
        return None;
    }
    Some(kind)
}

/// ext2/3/4: the `0xEF53` superblock magic, then the feature words —
/// no journal bit in `s_feature_compat` → ext2; otherwise any
/// ext4-only incompatible feature → ext4; else ext3. Unreadable
/// feature words (physically short buffer) count as 0, which makes the
/// answer degrade to plain ext2 instead of an invented ext4 claim.
/// The three reads use the absolute `EXT_*_OFFSET` positions from the
/// 1024 base above, so boot-block bytes never decide the generation.
fn probe_ext(prefix: &[u8]) -> Option<FsKind> {
    if u16_le(prefix, EXT_MAGIC_OFFSET) != Some(0xEF53) {
        return None;
    }
    let compat = u32_le(prefix, EXT_COMPAT_OFFSET).unwrap_or(0);
    if compat & EXT_FEATURE_JOURNAL == 0 {
        return Some(FsKind::Ext2);
    }
    let incompat = u32_le(prefix, EXT_INCOMPAT_OFFSET).unwrap_or(0);
    if incompat & EXT_FEATURE_INCOMPAT_EXT4 != 0 {
        Some(FsKind::Ext4)
    } else {
        Some(FsKind::Ext3)
    }
}

/// Swap area: a ten-byte signature at the end of the first OS page —
/// 4086 for 4 KiB pages, 8182 for 8 KiB ones. Both historical
/// spellings match at either page end (see the constants); a magic at
/// any other offset does not count as an area.
fn probe_swap(prefix: &[u8]) -> bool {
    SWAP_MAGIC_OFFSETS.iter().any(|&at| {
        matches_at(prefix, at, SWAP_MAGIC_SPACE2) || matches_at(prefix, at, SWAP_MAGIC_DASH)
    })
}

/// LVM2 physical volume: both halves of the label must be present, so a
/// stray `LABELONE` fragment alone does not count.
fn probe_lvm2(prefix: &[u8]) -> bool {
    matches_at(prefix, LVM2_LABEL_ID_OFFSET, b"LABELONE")
        && matches_at(prefix, LVM2_TYPE_ID_OFFSET, b"LVM2 001")
}

/// Cramfs: the magic at offset 0 in either byte order, plus the
/// 16-byte `signature` field 16 bytes past the superblock's own start
/// (see [`CRAMFS_SIGNATURE`]) — both windows bounded by [`matches_at`].
fn probe_cramfs(prefix: &[u8]) -> bool {
    (u32_le(prefix, CRAMFS_AT) == Some(CRAMFS_MAGIC)
        || u32_be(prefix, CRAMFS_AT) == Some(CRAMFS_MAGIC))
        && matches_at(prefix, CRAMFS_SIGNATURE_OFFSET, CRAMFS_SIGNATURE)
}

/// APFS: the `NXSB` container super block at 0x20.
fn probe_apfs(prefix: &[u8]) -> bool {
    matches_at(prefix, APFS_MAGIC_OFFSET, b"NXSB")
}

/// EROFS: the little-endian superblock magic at 0x400.
fn probe_erofs(prefix: &[u8]) -> bool {
    u32_le(prefix, EROFS_F2FS_SUPERBLOCK_AT) == Some(EROFS_MAGIC)
}

/// F2FS: the little-endian superblock magic at 0x400.
fn probe_f2fs(prefix: &[u8]) -> bool {
    u32_le(prefix, EROFS_F2FS_SUPERBLOCK_AT) == Some(F2FS_MAGIC)
}

/// Linux MD RAID v1.1/v1.2: the little-endian superblock magic at
/// offset 0 (v1.1) or 0x1000 (v1.2) of the member device. Recognised
/// only to refuse erasing the member; v1.0 (superblock at the end of
/// the device) is not probed.
fn probe_mdraid(prefix: &[u8]) -> bool {
    MDRAID_OFFSETS
        .iter()
        .any(|&at| u32_le(prefix, at) == Some(MDRAID_MAGIC))
}

/// Recognise what the area holds. `None` when nothing recognisable is
/// present — which, for a blank stick, is the expected answer and no
/// failure.
#[must_use]
pub fn probe(sample: &Sample<'_>) -> Option<FsKind> {
    if probe_udf(sample.prefix) {
        return Some(FsKind::Udf);
    }
    if probe_iso9660(sample.prefix) {
        return Some(FsKind::Iso9660);
    }
    if let Some(kind) = probe_microsoft(sample.prefix) {
        return Some(kind);
    }
    if let Some(kind) = probe_ext(sample.prefix) {
        return Some(kind);
    }
    if probe_swap(sample.prefix) {
        return Some(FsKind::Swap);
    }
    if probe_lvm2(sample.prefix) {
        return Some(FsKind::Lvm2);
    }
    // The S40 families: magics and windows disjoint from everything
    // above (cramfs at 0, APFS at 0x20, EROFS/F2FS at 0x400, MD RAID
    // at 0/0x1000), so their position in the chain is conventional;
    // they sit after the established families so every pre-S40 answer
    // stays byte-identical.
    if probe_cramfs(sample.prefix) {
        return Some(FsKind::Cramfs);
    }
    if probe_apfs(sample.prefix) {
        return Some(FsKind::Apfs);
    }
    if probe_erofs(sample.prefix) {
        return Some(FsKind::Erofs);
    }
    if probe_f2fs(sample.prefix) {
        return Some(FsKind::F2fs);
    }
    if probe_mdraid(sample.prefix) {
        return Some(FsKind::MdRaid);
    }
    if matches_at(sample.at_64k, 0x40, b"_BHRfS_M") {
        return Some(FsKind::Btrfs);
    }
    if matches_at(sample.prefix, 0, b"XFSB") {
        return Some(FsKind::Xfs);
    }
    // ZFS labels start with a little-endian `u64` `0x00bab10c`, the
    // BSD-label magic every vdev label carries at its own offset 0.
    if u64_le(sample.at_128k, 0) == Some(0x00BA_B10C) {
        return Some(FsKind::Zfs);
    }
    None
}

/// One recognised firmware/embedded image tag, found at offset 0 of a
/// raw image (S40, Rufus 4.16 parity).
///
/// These label what a raw DD write would *deliver*, not what it would
/// destroy: the write path never consults them and nothing is refused
/// on them — the image report carries the tag as information only.
/// Every tag is exactly four bytes at offset 0, so the kinds are
/// mutually exclusive and a short buffer answers `None`.
///
/// The constants come from the decompiled Rufus 4.16
/// `FUN_14000b810` (`drive.c`) magic table, which compares the
/// little-endian read `u32` at offset 0: the uImage and FDT magics are
/// **big-endian** on disk, the Android sparse and MediaTek tags are
/// little-endian encodings of their constants, and the remaining
/// vendor tags are ASCII.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FwKind {
    /// U-Boot legacy `uImage` header (big-endian `0x27051956` on disk).
    Uimage,
    /// Flattened Device Tree / U-Boot FIT image tree (`d0 0d fe ed`).
    Fdt,
    /// Android sparse image.
    AndroidSparse,
    /// Android Verified Boot image (`AVB0`).
    Avb,
    /// Qualcomm Device Tree blob (`QCDT`).
    Qualcomm,
    /// Rockchip resource image (`RSCE`).
    RockchipResource,
    /// Rockchip kernel image (`KRNL`).
    RockchipKernel,
    /// Rockchip parameter image (`PARM`).
    RockchipParameter,
    /// Rockchip firmware image (`RKFW`).
    RockchipFirmware,
    /// Amlogic image (`@AML`).
    Amlogic,
    /// Allwinner image (`eGON`).
    Allwinner,
    /// MediaTek image (on-disk bytes `88 16 88 58`).
    MediaTek,
    /// MediaTek extension (on-disk bytes `88 16 89 58`).
    MediaTekExtension,
}

impl FwKind {
    /// Lowercase ASCII slug, identical to the `snake_case` JSON tag of
    /// the variant above.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uimage => "uimage",
            Self::Fdt => "fdt",
            Self::AndroidSparse => "android_sparse",
            Self::Avb => "avb",
            Self::Qualcomm => "qualcomm",
            Self::RockchipResource => "rockchip_resource",
            Self::RockchipKernel => "rockchip_kernel",
            Self::RockchipParameter => "rockchip_parameter",
            Self::RockchipFirmware => "rockchip_firmware",
            Self::Amlogic => "amlogic",
            Self::Allwinner => "allwinner",
            Self::MediaTek => "mediatek",
            Self::MediaTekExtension => "mediatek_extension",
        }
    }
}

/// The four-byte tags [`probe_firmware`] matches at offset 0. The
/// byte-shuffled ones (uImage, FDT, Android sparse, MediaTek) carry the
/// on-disk order the decompiled table's little-endian `u32` compare
/// implies; the ASCII ones are the vendor tags verbatim.
const FIRMWARE_UIMAGE: [u8; 4] = [0x27, 0x05, 0x19, 0x56];
const FIRMWARE_FDT: [u8; 4] = [0xD0, 0x0D, 0xFE, 0xED];
const FIRMWARE_ANDROID_SPARSE: [u8; 4] = [0x3A, 0xFF, 0x26, 0xED];
const FIRMWARE_AVB: &[u8; 4] = b"AVB0";
const FIRMWARE_QUALCOMM: &[u8; 4] = b"QCDT";
const FIRMWARE_ROCKCHIP_RESOURCE: &[u8; 4] = b"RSCE";
const FIRMWARE_ROCKCHIP_KERNEL: &[u8; 4] = b"KRNL";
const FIRMWARE_ROCKCHIP_PARAMETER: &[u8; 4] = b"PARM";
const FIRMWARE_ROCKCHIP_FIRMWARE: &[u8; 4] = b"RKFW";
const FIRMWARE_AMLOGIC: &[u8; 4] = b"@AML";
const FIRMWARE_ALLWINNER: &[u8; 4] = b"eGON";
const FIRMWARE_MEDIATEK: [u8; 4] = [0x88, 0x16, 0x88, 0x58];
/// The extension tag `0x58891688` in little-endian on-disk order
/// (`88 16 89 58`) — pinned by the literal-bytes test below.
const FIRMWARE_MEDIATEK_EXTENSION: [u8; 4] = [0x88, 0x16, 0x89, 0x58];

/// Recognise a firmware/embedded image tag at offset 0 of `bytes`:
/// `None` when nothing matches or the buffer is shorter than four
/// bytes — never an error, and never a reason to refuse a write.
#[must_use]
pub fn probe_firmware(bytes: &[u8]) -> Option<FwKind> {
    for (magic, kind) in [
        (&FIRMWARE_UIMAGE, FwKind::Uimage),
        (&FIRMWARE_FDT, FwKind::Fdt),
        (&FIRMWARE_ANDROID_SPARSE, FwKind::AndroidSparse),
        (FIRMWARE_AVB, FwKind::Avb),
        (FIRMWARE_QUALCOMM, FwKind::Qualcomm),
        (FIRMWARE_ROCKCHIP_RESOURCE, FwKind::RockchipResource),
        (FIRMWARE_ROCKCHIP_KERNEL, FwKind::RockchipKernel),
        (FIRMWARE_ROCKCHIP_PARAMETER, FwKind::RockchipParameter),
        (FIRMWARE_ROCKCHIP_FIRMWARE, FwKind::RockchipFirmware),
        (FIRMWARE_AMLOGIC, FwKind::Amlogic),
        (FIRMWARE_ALLWINNER, FwKind::Allwinner),
        (&FIRMWARE_MEDIATEK, FwKind::MediaTek),
        (&FIRMWARE_MEDIATEK_EXTENSION, FwKind::MediaTekExtension),
    ] {
        if matches_at(bytes, 0, magic) {
            return Some(kind);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::FsKind;
    use super::FwKind;
    use super::Sample;
    use super::probe;
    use super::probe_firmware;

    /// A zero-filled buffer of `len` bytes (plus optional splices).
    fn zeros(len: usize) -> Vec<u8> {
        vec![0u8; len]
    }

    /// Expect the probe to name `want`, with a readable failure message.
    fn assert_probe(buffer: &[u8], want: Option<FsKind>) {
        let got = probe(&Sample::from_prefix(buffer));
        assert_eq!(got, want, "buffer len {}", buffer.len());
    }

    // ------------------------------------------------------------------
    // Microsoft family
    // ------------------------------------------------------------------

    #[test]
    fn ntfs_and_exfat_match_by_their_byte3_tags() {
        let mut ntfs = zeros(16);
        ntfs[3..11].copy_from_slice(b"NTFS    ");
        assert_probe(&ntfs, Some(FsKind::Ntfs));

        let mut exfat = zeros(16);
        exfat[3..11].copy_from_slice(b"EXFAT   ");
        assert_probe(&exfat, Some(FsKind::Exfat));

        // Wrong tag a byte off: magic, not a filesystem.
        let mut hostile = zeros(16);
        hostile[3..11].copy_from_slice(b"NTFX    ");
        assert_probe(&hostile, None);
    }

    /// A FAT boot sector with the given OEM tag location, BPB size and
    /// (optional) boot signature.
    fn fat_sector(
        magic_at: usize,
        magic: &[u8; 8],
        bytes_per_sector: u16,
        signed: bool,
    ) -> Vec<u8> {
        let mut buffer = vec![0u8; 512];
        buffer[magic_at..magic_at + 8].copy_from_slice(magic);
        buffer[11..13].copy_from_slice(&bytes_per_sector.to_le_bytes());
        if signed {
            buffer[510..512].copy_from_slice(&super::MBR_SIGNATURE);
        }
        buffer
    }

    #[test]
    fn fat_tags_sort_into_their_kinds() {
        for (magic_at, magic, want) in [
            (54, b"FAT12   ", FsKind::Fat12),
            (54, b"FAT16   ", FsKind::Fat16),
            (82, b"FAT32   ", FsKind::Fat32),
        ] {
            let sector = fat_sector(magic_at, magic, 512, true);
            assert_probe(&sector, Some(want));
        }
    }

    #[test]
    fn fat_needs_a_sane_bpb_and_the_boot_signature() {
        // A plausible tag but a BPB size that is not a power of two.
        let sector = fat_sector(82, b"FAT32   ", 768, true);
        assert_probe(&sector, None);
        // Power of two, but below the BIOS range floor of 512.
        let small = fat_sector(82, b"FAT32   ", 256, true);
        assert_probe(&small, None);
        // Power of two in range, above the range ceiling of 4096.
        let huge = fat_sector(82, b"FAT32   ", 8192, true);
        assert_probe(&huge, None);
        // Everything sane, but the 0x55AA boot signature is missing.
        let unsigned = fat_sector(82, b"FAT32   ", 512, false);
        assert_probe(&unsigned, None);
        // Same three shapes for the FAT16 tag at 54.
        assert_probe(&fat_sector(54, b"FAT16   ", 1024, false), None);
    }

    // ------------------------------------------------------------------
    // ext family
    // ------------------------------------------------------------------

    /// An ext superblock with the two feature words set as given.
    fn ext_superblock(compat: u32, incompat: u32) -> Vec<u8> {
        let mut buffer = vec![0u8; 0x800];
        buffer[super::EXT_MAGIC_OFFSET..super::EXT_MAGIC_OFFSET + 2]
            .copy_from_slice(&0xEF53u16.to_le_bytes());
        buffer[super::EXT_COMPAT_OFFSET..super::EXT_COMPAT_OFFSET + 4]
            .copy_from_slice(&compat.to_le_bytes());
        buffer[super::EXT_INCOMPAT_OFFSET..super::EXT_INCOMPAT_OFFSET + 4]
            .copy_from_slice(&incompat.to_le_bytes());
        buffer
    }

    #[test]
    fn ext_feature_bits_sort_the_three_generations() {
        // No journal bit: ext2, whatever the incompatible bits say.
        assert_probe(&ext_superblock(0x3, 0x400), Some(FsKind::Ext2));
        // Journal, no ext4-only incompatible feature: ext3.
        assert_probe(&ext_superblock(0x2C, 0x2), Some(FsKind::Ext3));
        // Any of the four ext4-only bits promotes to ext4.
        for bit in [0x40u32, 0x80, 0x200, 0x400] {
            assert_probe(&ext_superblock(0x2C, bit), Some(FsKind::Ext4));
        }
    }

    /// Regression pin: the feature words live in the superblock, not the
    /// boot block. A superblock-relative read at 0x5C/0x60 sees only boot
    /// zeros on real volumes and always answers ext2.
    ///
    /// Measured on this host with e2fsprogs 1.47.4, 32 MiB images with
    /// `-b 4096 -I 256`: magic 0xEF53 at 0x438 on all three flavours,
    /// boot words 0x5C = 0x00000000 and 0x60 = 0x00000000 on all three,
    /// ext2 0x45C = 0x00000038 with 0x460 = 0x00000002, ext3 0x45C =
    /// 0x0000003C with 0x460 = 0x00000002, ext4 0x45C = 0x0000103C with
    /// 0x460 = 0x000022C2. The old offsets read the boot zeros, so the
    /// first and third cases below answered ext2 and the second
    /// answered ext4.
    #[test]
    fn ext_feature_words_are_read_at_the_superblock_not_the_boot_block() {
        // Real-shape ext4: boot zeros with journal plus extent bits in
        // the superblock. The old read saw only the boot zeros (ext2).
        let mut real = ext_superblock(0x103C, 0x22C2);
        real[0x5C..0x60].copy_from_slice(&0u32.to_le_bytes());
        real[0x60..0x64].copy_from_slice(&0u32.to_le_bytes());
        assert_probe(&real, Some(FsKind::Ext4));
        // Stale-offset decoy: journal and ext4 bits only where the old
        // code looked, superblock words zero. Must stay ext2, never ext4.
        let mut decoy = ext_superblock(0, 0);
        decoy[0x5C..0x60].copy_from_slice(&0x103Cu32.to_le_bytes());
        decoy[0x60..0x64].copy_from_slice(&0x22C2u32.to_le_bytes());
        assert_probe(&decoy, Some(FsKind::Ext2));
        // Real-shape ext3: journal set with no ext4-only bit in the
        // superblock. The old read saw boot zeros (ext2).
        assert_probe(&ext_superblock(0x3C, 0x2), Some(FsKind::Ext3));
    }

    #[test]
    fn ext_short_or_wrong_magic_buffers_never_match() {
        // Barely-tiny buffer: the magic position is not even reached.
        assert_probe(&zeros(0x20), None);
        // Length enough for the magic words to be read; wrong magic.
        let mut almost = vec![0u8; 0x800];
        almost[0x438..0x43A].copy_from_slice(&0xEF50u16.to_le_bytes());
        assert_probe(&almost, None);
    }

    // ------------------------------------------------------------------
    // Optical family (UDF before ISO9660) and the far windows
    // ------------------------------------------------------------------

    #[test]
    fn udf_recognition_sequence_matching() {
        // `BEA01` in the first probed descriptor (16) — inside a full
        // 64-KiB prefix, the contract the real reader supplies.
        let mut buffer = zeros(0x10000);
        buffer[16 * 2048..16 * 2048 + 5].copy_from_slice(b"BEA01");
        assert_probe(&buffer, Some(FsKind::Udf));

        // `NSR0` (NSR02/NSR03 share the prefix) in a later descriptor.
        let mut nsr = zeros(0x10000);
        nsr[19 * 2048..19 * 2048 + 4].copy_from_slice(b"NSR0");
        assert_probe(&nsr, Some(FsKind::Udf));

        // Nothing at the recognisable descriptors (plain data prefix).
        assert_probe(&zeros(0x10000), None);
    }

    #[test]
    fn udf_wins_over_plain_iso9660_on_bridge_images() {
        let mut bridge = zeros(0x10000);
        bridge[0x8001..0x8006].copy_from_slice(b"CD001"); // ISO descriptor 16
        bridge[0x8800..0x8804].copy_from_slice(b"NSR0"); // UDF descriptor 17
        assert_probe(&bridge, Some(FsKind::Udf));

        // And without any UDF magic, the ISO descriptor counts on its own.
        let mut plain = zeros(0x10000);
        plain[0x8001..0x8006].copy_from_slice(b"CD001");
        assert_probe(&plain, Some(FsKind::Iso9660));
    }

    #[test]
    fn optical_scan_starts_at_descriptor_16_not_earlier() {
        // A bare 16 KiB prefix has not even reached the volume
        // recognition sequence at 0x8000: a `CD001` near the top of it
        // must be ignored, and the probe must answer None, never a
        // fabricated ISO9660.
        let mut short_prefix = zeros(0x4000);
        short_prefix[1..6].copy_from_slice(b"CD001");
        assert_probe(&short_prefix, None);
    }

    // ------------------------------------------------------------------
    // Swap, LVM2 and the far-window filesystems
    // ------------------------------------------------------------------

    /// The full swap contract: **both** magics are accepted at **both**
    /// page ends (4086 and 8182) — the kernel parks the signature at
    /// the end of whatever page size it used, and either spelling can
    /// appear with either page size (the modern `SWAPSPACE2` and the
    /// historical `SWAP-SPACE` are independent of that choice). Swap is
    /// erasable data, so the generous accept-list is safe; a magic at
    /// any *other* offset is not an area.
    #[test]
    fn swap_accepts_both_magics_at_both_page_ends_only() {
        for (page_len, magic_offset) in [(4096usize, 4086usize), (8192, 8182)] {
            for magic in [b"SWAPSPACE2", b"SWAP-SPACE"] {
                let mut page = zeros(page_len);
                let magic_len = magic.len();
                page[magic_offset..magic_offset + magic_len].copy_from_slice(magic);
                assert_probe(&page, Some(FsKind::Swap));
            }
        }

        // Real negatives: ten swap-looking bytes anywhere else are just
        // bytes — past a page end, and before one.
        let mut past_the_4k_page_end = zeros(8192);
        past_the_4k_page_end[4096..4106].copy_from_slice(b"SWAPSPACE2");
        assert_probe(&past_the_4k_page_end, None);

        let mut deep_inside_the_page = zeros(4096);
        deep_inside_the_page[0x400..0x40A].copy_from_slice(b"SWAP-SPACE");
        assert_probe(&deep_inside_the_page, None);
    }

    #[test]
    fn lvm2_needs_both_label_halves() {
        let mut full = zeros(600);
        full[512..520].copy_from_slice(b"LABELONE");
        full[536..544].copy_from_slice(b"LVM2 001");
        assert_probe(&full, Some(FsKind::Lvm2));

        let mut half = zeros(600);
        half[512..520].copy_from_slice(b"LABELONE");
        assert_probe(&half, None);
    }

    /// Hand-built sample: prefix plus explicit windows, the shape the
    /// S05 inspection half constructs from three direct reads.
    fn windows_sample<'a>(prefix: &'a [u8], at_64k: &'a [u8], at_128k: &'a [u8]) -> Sample<'a> {
        Sample {
            prefix,
            at_64k,
            at_128k,
        }
    }

    #[test]
    fn far_window_filesystems() {
        // btrfs superblock magic at window offset 0x40 (absolute
        // 0x10040); the prefix itself stays blank.
        let prefix = zeros(0x10000);
        let empty: Vec<u8> = Vec::new();
        let mut btrfs_window = vec![0u8; 1024];
        btrfs_window[0x40..0x48].copy_from_slice(b"_BHRfS_M");
        let sample = windows_sample(&prefix, &btrfs_window, &empty);
        assert_eq!(probe(&sample), Some(FsKind::Btrfs));

        // XFS magic right at 0 in the prefix (needs no window at all).
        assert_probe(b"XFSB", Some(FsKind::Xfs));

        // ZFS label magic: the LE u64 0x00bab10c at window offset 0
        // (absolute 0x20000).
        let mut zfs_window = vec![0u8; 1024];
        zfs_window[0..8].copy_from_slice(&0x00BA_B10Cu64.to_le_bytes());
        let sample = windows_sample(&prefix, &empty, &zfs_window);
        assert_eq!(probe(&sample), Some(FsKind::Zfs));

        // A near-miss label magic one bit off must not classify as ZFS.
        let mut decoy_window = vec![0u8; 1024];
        decoy_window[0..8].copy_from_slice(&0x00BA_B10Du64.to_le_bytes());
        let sample = windows_sample(&prefix, &empty, &decoy_window);
        assert_eq!(probe(&sample), None);
    }

    #[test]
    fn from_prefix_supplies_only_the_prefix_and_empty_windows() {
        assert_probe(&zeros(512), None);
        let prefix = zeros(0x10000);
        let sample = Sample::from_prefix(&prefix);
        assert_eq!(sample.prefix.len(), 0x10000);
        // from_prefix never fabricates windows; the caller opts in.
        assert_eq!(sample.at_64k.len(), 0);
        assert_eq!(sample.at_128k.len(), 0);
        assert!(
            probe(&sample).is_none(),
            "a bare prefix reaches nothing at 0x10000/0x20000"
        );
    }

    // ------------------------------------------------------------------
    // Negative set, kind tags, refusable
    // ------------------------------------------------------------------

    // ------------------------------------------------------------------
    // S40 filesystem families (CramFS, APFS, EROFS, F2FS, MD RAID)
    // ------------------------------------------------------------------

    #[test]
    fn erofs_and_f2fs_sit_at_0x400_and_nowhere_else() {
        let mut erofs = zeros(0x10000);
        erofs[0x400..0x404].copy_from_slice(&super::EROFS_MAGIC.to_le_bytes());
        assert_probe(&erofs, Some(FsKind::Erofs));

        let mut f2fs = zeros(0x10000);
        f2fs[0x400..0x404].copy_from_slice(&super::F2FS_MAGIC.to_le_bytes());
        assert_probe(&f2fs, Some(FsKind::F2fs));

        // A wrong magic one bit off is not a superblock.
        let mut decoy = zeros(0x10000);
        decoy[0x400..0x404].copy_from_slice(&super::F2FS_MAGIC.to_le_bytes());
        decoy[0x400] ^= 1;
        assert_probe(&decoy, None);

        // Truncated before the magic's fourth byte: no match, no panic.
        assert_probe(&zeros(0x403), None);
    }

    #[test]
    fn cramfs_matches_both_endiannesses_at_offset_zero() {
        for magic_bytes in [
            super::CRAMFS_MAGIC.to_le_bytes(),
            super::CRAMFS_MAGIC.to_be_bytes(),
        ] {
            let mut buffer = zeros(0x10000);
            buffer[0..4].copy_from_slice(&magic_bytes);
            buffer[16..32].copy_from_slice(super::CRAMFS_SIGNATURE);
            assert_probe(&buffer, Some(FsKind::Cramfs));
        }

        // The magic alone is not a filesystem: the `Compressed ROMFS`
        // signature field must sit 16 bytes past the superblock, so a
        // stray `u32` collision stays `None`.
        let mut bare = zeros(0x10000);
        bare[0..4].copy_from_slice(&super::CRAMFS_MAGIC.to_le_bytes());
        assert_probe(&bare, None);

        // Wrong magic, right signature: still `None`.
        let mut decoy = zeros(0x10000);
        decoy[0..4].copy_from_slice(&super::CRAMFS_MAGIC.to_le_bytes());
        decoy[3] ^= 1;
        decoy[16..32].copy_from_slice(super::CRAMFS_SIGNATURE);
        assert_probe(&decoy, None);

        // The `0x200` "behind a preamble" placement was considered and
        // deliberately dropped (no evidence: the UAPI header defines no
        // preamble and the decompile only compares offset 0) — a
        // well-formed superblock there must stay unrecognised.
        let mut at_0x200 = zeros(0x10000);
        at_0x200[0x200..0x204].copy_from_slice(&super::CRAMFS_MAGIC.to_le_bytes());
        at_0x200[0x210..0x220].copy_from_slice(super::CRAMFS_SIGNATURE);
        assert_probe(&at_0x200, None);

        // Truncated before the second byte of the magic: no match.
        assert_probe(&zeros(1), None);
    }

    #[test]
    fn apfs_container_sits_at_0x20_only() {
        let mut apfs = zeros(0x100);
        apfs[0x20..0x24].copy_from_slice(b"NXSB");
        assert_probe(&apfs, Some(FsKind::Apfs));

        // One byte off: not the container super block.
        let mut decoy = zeros(0x100);
        decoy[0x21..0x25].copy_from_slice(b"NXSB");
        assert_probe(&decoy, None);

        // Truncated at the magic: no match, no panic.
        assert_probe(&zeros(0x23), None);
    }

    #[test]
    fn mdraid_member_sits_at_0_or_0x1000() {
        // v1.1 placement: the magic right at offset 0 of the member.
        let mut v1_1 = zeros(0x2000);
        v1_1[0..4].copy_from_slice(&super::MDRAID_MAGIC.to_le_bytes());
        assert_probe(&v1_1, Some(FsKind::MdRaid));

        // v1.2 placement: the magic 4 KiB into the member device.
        let mut member = zeros(0x2000);
        member[0x1000..0x1004].copy_from_slice(&super::MDRAID_MAGIC.to_le_bytes());
        assert_probe(&member, Some(FsKind::MdRaid));

        // Offset-0 disjointness pin: the `fc 4e 2b a9` magic shares
        // its first byte with no other offset-0 magic (CramFS
        // `45 3d cd 28`/`28 cd 3d 45`, XFS `58 46 53 42`), so the v1.1
        // slot cannot reclassify an existing family's answer.
        assert_ne!(super::MDRAID_MAGIC.to_le_bytes()[0], 0x45);
        assert_ne!(super::MDRAID_MAGIC.to_le_bytes()[0], 0x28);
        assert_ne!(super::MDRAID_MAGIC.to_le_bytes()[0], 0x58);

        // 0x1000 is the v1.2 slot: the same `u32` one slot earlier is
        // just data.
        let mut decoy = zeros(0x2000);
        decoy[0x0FFC..0x1000].copy_from_slice(&super::MDRAID_MAGIC.to_le_bytes());
        assert_probe(&decoy, None);

        // Truncated before the fourth byte: no match, no panic.
        assert_probe(&zeros(0x1003), None);
    }

    // ------------------------------------------------------------------
    // Firmware / embedded tags (informational, never refusable)
    // ------------------------------------------------------------------

    /// `(on-disk magic bytes, kind)` per tag, byte order as the
    /// decompiled `FUN_14000b810` little-endian `u32` compare implies.
    fn firmware_tags() -> Vec<(&'static [u8; 4], FwKind)> {
        vec![
            (&super::FIRMWARE_UIMAGE, FwKind::Uimage),
            (&super::FIRMWARE_FDT, FwKind::Fdt),
            (&super::FIRMWARE_ANDROID_SPARSE, FwKind::AndroidSparse),
            (super::FIRMWARE_AVB, FwKind::Avb),
            (super::FIRMWARE_QUALCOMM, FwKind::Qualcomm),
            (super::FIRMWARE_ROCKCHIP_RESOURCE, FwKind::RockchipResource),
            (super::FIRMWARE_ROCKCHIP_KERNEL, FwKind::RockchipKernel),
            (
                super::FIRMWARE_ROCKCHIP_PARAMETER,
                FwKind::RockchipParameter,
            ),
            (super::FIRMWARE_ROCKCHIP_FIRMWARE, FwKind::RockchipFirmware),
            (super::FIRMWARE_AMLOGIC, FwKind::Amlogic),
            (super::FIRMWARE_ALLWINNER, FwKind::Allwinner),
            (&super::FIRMWARE_MEDIATEK, FwKind::MediaTek),
            (
                &super::FIRMWARE_MEDIATEK_EXTENSION,
                FwKind::MediaTekExtension,
            ),
        ]
    }

    #[test]
    fn firmware_tags_match_at_offset_zero() {
        for (magic, want) in firmware_tags() {
            // The tag followed by blank bytes: the shape a real image
            // header has.
            let mut buffer = vec![0u8; 64];
            buffer[..4].copy_from_slice(magic);
            assert_eq!(probe_firmware(&buffer), Some(want), "{} tag", want.as_str());
            // A wrong last byte is never a tag (the two MediaTek tags
            // differ only in the third byte, so a first-byte decoy
            // would no longer separate them either way).
            let mut decoy = buffer.clone();
            decoy[3] ^= 1;
            assert_eq!(probe_firmware(&decoy), None, "{} decoy", want.as_str());
        }
    }

    #[test]
    fn firmware_probe_never_matches_short_or_empty_buffers() {
        assert_eq!(probe_firmware(&[]), None);
        // Three bytes of a four-byte tag: not a tag, no panic.
        assert_eq!(probe_firmware(&[0x27, 0x05, 0x19]), None);
        // Hundreds of ASCII `a`s: no tag anywhere.
        assert_eq!(probe_firmware(&vec![b'a'; 512]), None);
    }

    /// Literal on-disk MediaTek bytes, pinned independently of the
    /// constants above: `0x58881688`/`0x58891688` little-endian is
    /// `88 16 88 58`/`88 16 89 58` on disk (a byte-swapped constant
    /// would encode `0x5888_1689`-shaped values instead). The two tags
    /// differ only in the third byte.
    #[test]
    fn mediatek_tags_carry_their_literal_on_disk_bytes() {
        assert_eq!(super::FIRMWARE_MEDIATEK, [0x88, 0x16, 0x88, 0x58]);
        assert_eq!(super::FIRMWARE_MEDIATEK_EXTENSION, [0x88, 0x16, 0x89, 0x58]);
        // And the literal byte sequences classify as their own kinds.
        assert_eq!(
            probe_firmware(&[0x88, 0x16, 0x88, 0x58]),
            Some(FwKind::MediaTek)
        );
        assert_eq!(
            probe_firmware(&[0x88, 0x16, 0x89, 0x58]),
            Some(FwKind::MediaTekExtension)
        );
    }

    #[test]
    fn fw_kind_as_str_spells_the_snake_case_json_tags() {
        let kinds = [
            (FwKind::Uimage, "uimage"),
            (FwKind::Fdt, "fdt"),
            (FwKind::AndroidSparse, "android_sparse"),
            (FwKind::Avb, "avb"),
            (FwKind::Qualcomm, "qualcomm"),
            (FwKind::RockchipResource, "rockchip_resource"),
            (FwKind::RockchipKernel, "rockchip_kernel"),
            (FwKind::RockchipParameter, "rockchip_parameter"),
            (FwKind::RockchipFirmware, "rockchip_firmware"),
            (FwKind::Amlogic, "amlogic"),
            (FwKind::Allwinner, "allwinner"),
            (FwKind::MediaTek, "mediatek"),
            (FwKind::MediaTekExtension, "mediatek_extension"),
        ];
        for (kind, tag) in kinds {
            // serde_json is not a dev-dependency of this crate (PLAN §5
            // forbids another one), so the JSON tag is pinned through
            // the identical literal, exactly like [`FsKind`].
            assert_eq!(kind.as_str(), tag, "{kind:?} tag");
        }
    }

    #[test]
    fn empty_and_random_buffers_probe_to_none() {
        assert_probe(&[], None);
        // Hundreds of ASCII `a`s: no tag anywhere, no BPB, nothing lands.
        assert_probe(&vec![b'a'; 512], None);
        // Plausible mental fluff: lengths nothing, contents zeroed...
        assert_probe(&zeros(0x10000), None);
    }

    #[test]
    fn as_str_spells_the_snake_case_json_tags() {
        let kinds = [
            (FsKind::Fat12, "fat12"),
            (FsKind::Fat16, "fat16"),
            (FsKind::Fat32, "fat32"),
            (FsKind::Ntfs, "ntfs"),
            (FsKind::Exfat, "exfat"),
            (FsKind::Ext2, "ext2"),
            (FsKind::Ext3, "ext3"),
            (FsKind::Ext4, "ext4"),
            (FsKind::Udf, "udf"),
            (FsKind::Iso9660, "iso9660"),
            (FsKind::Swap, "swap"),
            (FsKind::Lvm2, "lvm2"),
            (FsKind::Btrfs, "btrfs"),
            (FsKind::Xfs, "xfs"),
            (FsKind::Zfs, "zfs"),
            (FsKind::Apfs, "apfs"),
            (FsKind::Erofs, "erofs"),
            (FsKind::F2fs, "f2fs"),
            (FsKind::Cramfs, "cramfs"),
            (FsKind::MdRaid, "md_raid"),
        ];
        for (kind, tag) in kinds {
            // serde_json is not a dev-dependency of this crate (PLAN §5
            // forbids another one), so the JSON tag is pinned through
            // the identical literal: `rename_all = "snake_case"` above
            // derives exactly this spelling from each variant name.
            // (Same technique as the transport tags in furus_linux.)
            assert_eq!(kind.as_str(), tag, "{kind:?} tag");
        }
    }

    #[test]
    fn refusable_is_exactly_the_volume_managers() {
        for (kind, want) in [
            (FsKind::Fat12, false),
            (FsKind::Fat16, false),
            (FsKind::Fat32, false),
            (FsKind::Ntfs, false),
            (FsKind::Exfat, false),
            (FsKind::Ext2, false),
            (FsKind::Ext3, false),
            (FsKind::Ext4, false),
            (FsKind::Udf, false),
            (FsKind::Iso9660, false),
            (FsKind::Swap, false),
            (FsKind::Lvm2, true),
            (FsKind::Btrfs, true),
            (FsKind::Xfs, true),
            (FsKind::Zfs, true),
            // S40 families: only the RAID member is volume-manager
            // metadata; the four filesystems are erasable data.
            (FsKind::Apfs, false),
            (FsKind::Erofs, false),
            (FsKind::F2fs, false),
            (FsKind::Cramfs, false),
            (FsKind::MdRaid, true),
        ] {
            assert_eq!(kind.refusable(), want, "{kind:?} refusable");
        }
    }
}
