//! Read-only device export (S40 4.16 slice 9/9 part a): save a source
//! to a raw image or a Fixed-VHD image.
//!
//! The "Save drive to image" job streams `length` bytes from any
//! [`Read`]+[`Seek`] source (the CLI opens the device or image file in
//! read-only mode in part b) into any [`Write`] sink, then — for the
//! VHD flavour — appends the 512-byte `conectix` footer of a Fixed
//! (disk type 2) disk. The streaming functions here are pure plumbing:
//! a fixed 1 MiB buffer, exact-length semantics, per-chunk progress and
//! per-chunk cancellation, the same [`CoreError::Cancelled`] convention
//! the pipeline's mid-step cancellation uses. They never touch a device
//! and never write past `length`.
//!
//! The footer builder ([`fixed_vhd_footer`]) writes every field the
//! S15 reader validates ([`crate::image::open_image`] must accept what
//! this module produces — the round-trip test below pins it) plus the
//! fields it deliberately does not parse: the geometry, the timestamp
//! and the GUID.
//!
//! *Measured* — the CHS algorithm is QEMU's `calculate_geometry`
//! (block/vpc.c, identical in master and v11.1.2), which carries the
//! comment "This is the algorithm described in the VHD specification".
//! Real `qemu-img 11.1.2` fixed-VHD footers measured on this host
//! (4 MiB/64 MiB/512 MiB/2 GiB/8 GiB via `qemu-img create -f vpc
//! -o subformat=fixed`) all agree with the same algorithm after
//! QEMU's *create-only* round-up loop (its convert must not truncate,
//! so it bumps the requested sector count until the geometry covers
//! it: 4 MiB → 121/4/17 at 8228 sectors, 64 MiB → 964/8/17 at 131104
//! sectors, 512 MiB → 1041/16/63, 2 GiB → 4162/16/63, 8 GiB →
//! 16645/16/63). [`chs_geometry`] implements the un-rounded algorithm
//! itself: for a size that is not an exact CHS product the geometry
//! covers *less* than the size (the spec's own note "the geometry
//! doesn't always exactly match total_sectors but may round it
//! down"), and the footer's current size stays the exact source
//! length — which is what a save-to-image job must preserve. The S15
//! validator parses none of this, so the difference is documented,
//! not load-bearing.
//!
//! The checksum follows the spec's one's-complement sum over the
//! first 511 footer bytes with the checksum field itself excluded
//! (stored big-endian at offset 64). For a conforming footer whose
//! reserved tail is zero — this builder's always is — that sum equals
//! the sum over all 512 bytes with the checksum field zeroed, which is
//! exactly what the S15 validator and QEMU's `vpc_checksum` compute,
//! so the same footer validates under all three readings.

use std::fs::File;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use crate::error::CoreError;
use crate::error::Result;

/// Length of the VHD footer in bytes.
pub const VHD_FOOTER_LEN: usize = 512;

/// The streaming chunk: 1 MiB, the same budget the S03 digests use, so
/// a multi-gigabyte drive never resides in memory.
const CHUNK: usize = 1024 * 1024;

/// `conectix`, the footer cookie.
const FOOTER_COOKIE: &[u8; 8] = b"conectix";
/// Features field of a plain VHD: the spec reserves bit 1 and requires
/// it to be set to 1, so the value is `0x00000002` — the only non-zero
/// feature word every producer writes.
const FOOTER_FEATURES: u32 = 0x0000_0002;
/// The only file-format version the VHD layout defines (1.0).
const FOOTER_VERSION: u32 = 0x0001_0000;
/// Data offset of a fixed disk: no dynamic header follows.
const FIXED_DATA_OFFSET: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Disk type of a fixed VHD.
const DISK_TYPE_FIXED: u32 = 2;
/// Furus's creator-application tag: printable ASCII, like `qemu`,
/// `vpc ` or `win `.
const CREATOR_APP: &[u8; 4] = b"frus";
/// Furus's creator host OS tag (`Wi2k` on the measured images; the
/// spec hosts are free-form four-character tags).
const CREATOR_OS: &[u8; 4] = b"Lnux";

/// Footer offsets (all big-endian).
const FOOTER_FEATURES_AT: usize = 8;
const FOOTER_VERSION_AT: usize = 12;
const FOOTER_DATA_OFFSET_AT: usize = 16;
const FOOTER_TIMESTAMP_AT: usize = 24;
const FOOTER_CREATOR_AT: usize = 28;
const FOOTER_CREATOR_VERSION_AT: usize = 32;
const FOOTER_CREATOR_OS_AT: usize = 36;
const FOOTER_ORIGINAL_SIZE_AT: usize = 40;
const FOOTER_CURRENT_SIZE_AT: usize = 48;
const FOOTER_CYLS_AT: usize = 56;
const FOOTER_HEADS_AT: usize = 58;
const FOOTER_SECTORS_AT: usize = 59;
const FOOTER_TYPE_AT: usize = 60;
const FOOTER_CHECKSUM_AT: usize = 64;
const FOOTER_GUID_AT: usize = 68;
const FOOTER_SAVED_STATE_AT: usize = 84;

/// 512-byte payload sector the CHS math counts in.
const CHS_SECTOR: u64 = 512;
/// The spec's CHS maxima.
const CHS_MAX_CYLINDERS: u64 = 65535;
const CHS_MAX_HEADS: u64 = 16;
const CHS_MAX_SECTORS_PER_TRACK: u64 = 255;
/// The largest sector count the maxima represent.
const CHS_MAX_GEOMETRY: u64 = CHS_MAX_CYLINDERS * CHS_MAX_HEADS * CHS_MAX_SECTORS_PER_TRACK;

/// Compute the CHS geometry the VHD spec's algorithm produces for
/// `virtual_size`: `(cylinders, heads, sectors per track)`.
///
/// Port of QEMU's `calculate_geometry` (see the module header for the
/// measured cross-check against real footers): the sector count is
/// capped at the spec's maximum representable (`65535 × 16 × 255`);
/// large disks (≥ `65535 × 16 × 63` sectors) use 16 heads and 255
/// sectors per track; small disks start at 17 sectors per track and
/// fall back to 31 and then 63 to keep the cylinder count under 1024.
/// For a size that is not an exact CHS product the geometry rounds it
/// *down* (the spec's own note) — the footer's current size carries the
/// exact value regardless, so no data is lost.
pub fn chs_geometry(virtual_size: u64) -> (u16, u8, u8) {
    let total_sectors = (virtual_size / CHS_SECTOR).min(CHS_MAX_GEOMETRY);

    let mut sectors_per_track;
    let mut cyls_times_heads;
    let mut heads;
    if total_sectors >= CHS_MAX_CYLINDERS * 16 * 63 {
        sectors_per_track = CHS_MAX_SECTORS_PER_TRACK;
        heads = CHS_MAX_HEADS;
        cyls_times_heads = total_sectors / sectors_per_track;
    } else {
        sectors_per_track = 17;
        cyls_times_heads = total_sectors / sectors_per_track;
        heads = cyls_times_heads.div_ceil(1024);
        if heads < 4 {
            heads = 4;
        }
        if cyls_times_heads >= heads * 1024 || heads > 16 {
            sectors_per_track = 31;
            heads = 16;
            cyls_times_heads = total_sectors / sectors_per_track;
        }
        if cyls_times_heads >= heads * 1024 {
            sectors_per_track = 63;
            heads = 16;
            cyls_times_heads = total_sectors / sectors_per_track;
        }
    }
    let cyls = cyls_times_heads / heads;
    (
        cyls.min(u64::from(u16::MAX)) as u16,
        heads.min(u64::from(u8::MAX)) as u8,
        sectors_per_track.min(u64::from(u8::MAX)) as u8,
    )
}

/// Build the 512-byte `conectix` footer of a Fixed (disk type 2) VHD
/// whose virtual size is `virtual_size`.
///
/// `disk_guid` is copied verbatim into the unique-id field (callers
/// generate it, e.g. `Uuid::new_v4().into_bytes()`); `timestamp` is the
/// VHD timestamp (seconds since 2000-01-01 00:00:00 UTC, the spec's
/// epoch) and `creator_version` the Furus version packed as
/// major-in-the-high-16/minor-in-the-low-16, both written as given. A
/// zero `virtual_size` is refused (the S15 validator refuses a footer
/// whose current size is zero too).
///
/// Every field write is a fixed-length `copy_from_slice` into the
/// fixed-size buffer, so no field can run past the 512 bytes; the
/// checksum is the one's complement of the first 511 bytes' sum with
/// the checksum field excluded (see the module header).
pub fn fixed_vhd_footer(
    virtual_size: u64,
    disk_guid: [u8; 16],
    timestamp: u32,
    creator_version: u32,
) -> Result<[u8; VHD_FOOTER_LEN]> {
    if virtual_size == 0 {
        return Err(CoreError::invalid(
            "vhd footer: virtual size is zero; an empty export carries no disk",
        ));
    }
    let mut footer = [0u8; VHD_FOOTER_LEN];
    footer[0..8].copy_from_slice(FOOTER_COOKIE);
    footer[FOOTER_FEATURES_AT..FOOTER_FEATURES_AT + 4]
        .copy_from_slice(&FOOTER_FEATURES.to_be_bytes());
    footer[FOOTER_VERSION_AT..FOOTER_VERSION_AT + 4].copy_from_slice(&FOOTER_VERSION.to_be_bytes());
    footer[FOOTER_DATA_OFFSET_AT..FOOTER_DATA_OFFSET_AT + 8]
        .copy_from_slice(&FIXED_DATA_OFFSET.to_be_bytes());
    footer[FOOTER_TIMESTAMP_AT..FOOTER_TIMESTAMP_AT + 4].copy_from_slice(&timestamp.to_be_bytes());
    footer[FOOTER_CREATOR_AT..FOOTER_CREATOR_AT + 4].copy_from_slice(CREATOR_APP);
    footer[FOOTER_CREATOR_VERSION_AT..FOOTER_CREATOR_VERSION_AT + 4]
        .copy_from_slice(&creator_version.to_be_bytes());
    footer[FOOTER_CREATOR_OS_AT..FOOTER_CREATOR_OS_AT + 4].copy_from_slice(CREATOR_OS);
    footer[FOOTER_ORIGINAL_SIZE_AT..FOOTER_ORIGINAL_SIZE_AT + 8]
        .copy_from_slice(&virtual_size.to_be_bytes());
    footer[FOOTER_CURRENT_SIZE_AT..FOOTER_CURRENT_SIZE_AT + 8]
        .copy_from_slice(&virtual_size.to_be_bytes());
    let (cyls, heads, sectors_per_track) = chs_geometry(virtual_size);
    footer[FOOTER_CYLS_AT..FOOTER_CYLS_AT + 2].copy_from_slice(&cyls.to_be_bytes());
    footer[FOOTER_HEADS_AT] = heads;
    footer[FOOTER_SECTORS_AT] = sectors_per_track;
    footer[FOOTER_TYPE_AT..FOOTER_TYPE_AT + 4].copy_from_slice(&DISK_TYPE_FIXED.to_be_bytes());
    footer[FOOTER_GUID_AT..FOOTER_GUID_AT + 16].copy_from_slice(&disk_guid);
    footer[FOOTER_SAVED_STATE_AT] = 0; // not a saved-state disk

    let mut sum: u32 = 0;
    for (index, byte) in footer.iter().enumerate().take(VHD_FOOTER_LEN - 1) {
        if !(FOOTER_CHECKSUM_AT..FOOTER_CHECKSUM_AT + 4).contains(&index) {
            sum += u32::from(*byte);
        }
    }
    footer[FOOTER_CHECKSUM_AT..FOOTER_CHECKSUM_AT + 4].copy_from_slice(&(!sum).to_be_bytes());
    Ok(footer)
}

/// Stream exactly `length` bytes from `source` into `dest`.
///
/// The source is rewound to offset 0 first (a [`Seek`] error keeps the
/// `"<export source>"` label in [`CoreError::Io`], the convention the
/// pathless digest helpers use); the copy then runs in fixed
/// [`CHUNK`]-sized pieces, each read filled to its full size — a short
/// source read (EOF before `length`) is refused naming both counts,
/// never zero-padded — and each write issued as one
/// [`write_all`](std::io::Write::write_all). `cancelled` is checked
/// before every chunk and reports bare [`CoreError::Cancelled`];
/// `progress` is called once per written chunk with `(done, total)`.
/// Returns the bytes written (`length` on success).
pub fn export_to_raw<R: Read + Seek, W: Write>(
    source: &mut R,
    length: u64,
    dest: &mut W,
    progress: &mut dyn FnMut(u64, u64),
    cancelled: &dyn Fn() -> bool,
) -> Result<u64> {
    source
        .seek(SeekFrom::Start(0))
        .map_err(|source_error| CoreError::io("<export source>", source_error))?;

    let mut buffer = vec![0u8; CHUNK];
    let mut done: u64 = 0;
    while done < length {
        if cancelled() {
            return Err(CoreError::Cancelled);
        }
        let want = (length - done).min(CHUNK as u64) as usize;
        let mut filled = 0usize;
        while filled < want {
            let read = source
                .read(&mut buffer[filled..want])
                .map_err(|source_error| CoreError::io("<export source>", source_error))?;
            if read == 0 {
                return Err(CoreError::invalid(format!(
                    "export source ended after {} of the {} requested bytes",
                    done + byte_count(filled),
                    length
                )));
            }
            filled += read;
        }
        dest.write_all(&buffer[..want])
            .map_err(|dest_error| CoreError::io("<export destination>", dest_error))?;
        done += want as u64;
        progress(done, length);
    }
    Ok(done)
}

/// A `usize` byte count into the `u64` arithmetic (lossless: `usize`
/// never exceeds `u64` on a Rust target).
fn byte_count(count: usize) -> u64 {
    u64::try_from(count).expect("usize converts to u64 losslessly")
}

/// Stream exactly `length` bytes from `source` into `dest` as a Fixed
/// VHD: [`export_to_raw`] first, then the [`fixed_vhd_footer`]
/// footer built from `disk_guid` and `timestamp` appended — the total
/// bytes written is `length + 512`. Progress covers the data chunks
/// only (the footer is a single 512-byte append at the end); see
/// [`export_to_raw`] for the cancellation and exact-length semantics.
pub fn export_to_vhd<R: Read + Seek, W: Write>(
    source: &mut R,
    length: u64,
    dest: &mut W,
    disk_guid: [u8; 16],
    timestamp: u32,
    progress: &mut dyn FnMut(u64, u64),
    cancelled: &dyn Fn() -> bool,
) -> Result<u64> {
    let written = export_to_raw(source, length, dest, progress, cancelled)?;
    let footer = fixed_vhd_footer(length, disk_guid, timestamp, crate::version::version_u32())?;
    dest.write_all(&footer)
        .map_err(|dest_error| CoreError::io("<export destination>", dest_error))?;
    Ok(written + VHD_FOOTER_LEN as u64)
}

/// Open the export destination at `path` under the unprivileged-caller
/// rules: a symlink leaf is refused before anything is opened
/// ([`std::fs::symlink_metadata`] looks at the link itself), an
/// existing file is refused unless `overwrite` (and only a regular
/// file is overwritten — a directory or device node refuses), a fresh
/// path is created with `create_new(true)` and mode `0o600`, and the
/// parent directory must already exist. The overwrite open cannot
/// promise the path is never followed — a plain `truncate(true)` open
/// re-resolves it without `O_NOFOLLOW` — so instead the descriptor is
/// opened *without* truncating and must still match the inspected
/// `dev`/`ino` (and be a regular file) before `set_len(0)` truncates
/// it through the validated handle: a leaf swapped for a symlink or a
/// different file in the window between inspection and open is
/// refused, not followed. The caller owns what to do with a cancelled
/// or failed export's partial file; this helper only hands out the
/// handle.
pub fn open_output(path: &Path, overwrite: bool) -> Result<File> {
    // The parent must exist ("file.vhd" alone resolves against ".").
    let parent = match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
        Some(parent) => parent,
        None => Path::new("."),
    };
    match std::fs::symlink_metadata(parent) {
        Ok(_) => {}
        Err(source) => {
            return Err(CoreError::invalid(format!(
                "export destination {}: parent directory {} does not exist ({source})",
                path.display(),
                parent.display()
            )));
        }
    }

    // The target itself: a symlink is refused whether or not
    // `overwrite` was asked for — the link itself is inspected here and
    // refused before anything opens; a link swapped in *after* this
    // check is caught by the dev/ino validation of the opened handle.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(CoreError::invalid(format!(
            "refusing export destination {}: it is a symlink",
            path.display()
        ))),
        Ok(meta) => {
            if !overwrite {
                return Err(CoreError::invalid(format!(
                    "refusing export destination {}: it already exists (pass overwrite to replace it)",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(CoreError::invalid(format!(
                    "refusing export destination {}: not a regular file",
                    path.display()
                )));
            }
            // Open *without* `truncate`: a truncating open re-resolves
            // the path without `O_NOFOLLOW`, so a leaf swapped for a
            // symlink in the window since the `symlink_metadata` above
            // would be followed and its target truncated. Validate the
            // descriptor against the inspected inode first, and only
            // then truncate through the validated handle.
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .map_err(|source| CoreError::io(path, source))?;
            let opened = file
                .metadata()
                .map_err(|source| CoreError::io(path, source))?;
            validate_opened_handle(path, &meta, &opened)?;
            file.set_len(0)
                .map_err(|source| CoreError::io(path, source))?;
            Ok(file)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|source| CoreError::io(path, source)),
        Err(source) => Err(CoreError::io(path, source)),
    }
}

/// The overwrite arm's descriptor validation: the opened handle must
/// still be the regular file that was inspected before the open —
/// same device, same inode. Anything else (a symlink leaf swapped in
/// and followed, a different file reusing the path) refuses, so the
/// truncation that follows only ever lands on the inspected file.
///
/// The race itself is not unit-testable: it needs another process to
/// swap the leaf inside the window between `symlink_metadata` and the
/// open, which no deterministic in-process test can arrange — so the
/// comparison is factored out here and tested with metadata captured
/// from two distinct files instead.
fn validate_opened_handle(
    path: &Path,
    inspected: &std::fs::Metadata,
    opened: &std::fs::Metadata,
) -> Result<()> {
    if opened.is_file() && opened.dev() == inspected.dev() && opened.ino() == inspected.ino() {
        return Ok(());
    }
    Err(CoreError::invalid(format!(
        "refusing export destination {}: the file changed while it was being opened",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::io::SeekFrom;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::image::ImageKind;
    use crate::image::open_image;

    /// Fixed test GUID (a v4-shaped byte pattern; callers generate
    /// theirs with `Uuid::new_v4()`).
    const GUID: [u8; 16] = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x8f, 0x1e, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd,
    ];
    /// Fixed timestamp: 2026-01-01 00:00:00 UTC minus the VHD epoch.
    const TIMESTAMP: u32 = 825_388_800;

    /// Recompute the checksum the way the S15 validator does: one's
    /// complement of the sum over all 512 bytes with the checksum
    /// field zeroed. Independent of the builder's first-511 loop.
    fn validator_checksum(footer: &[u8; VHD_FOOTER_LEN]) -> u32 {
        let mut sum: u32 = 0;
        for (index, byte) in footer.iter().enumerate() {
            if !(64..68).contains(&index) {
                sum += u32::from(*byte);
            }
        }
        !sum
    }

    /// The stored big-endian checksum of `footer`.
    fn stored_checksum(footer: &[u8; VHD_FOOTER_LEN]) -> u32 {
        u32::from_be_bytes([footer[64], footer[65], footer[66], footer[67]])
    }

    #[test]
    fn footer_fields_sit_where_the_reader_expects_them() {
        let footer = fixed_vhd_footer(4 * 1024 * 1024, GUID, TIMESTAMP, 0x0004_0016)
            .expect("the footer builds");
        assert_eq!(&footer[0..8], b"conectix");
        assert_eq!(&footer[8..12], &0x0000_0002u32.to_be_bytes());
        assert_eq!(&footer[12..16], &0x0001_0000u32.to_be_bytes());
        assert_eq!(&footer[16..24], &0xFFFF_FFFF_FFFF_FFFFu64.to_be_bytes());
        assert_eq!(&footer[24..28], &TIMESTAMP.to_be_bytes());
        assert_eq!(&footer[28..32], b"frus");
        assert_eq!(&footer[32..36], &0x0004_0016u32.to_be_bytes());
        assert_eq!(&footer[36..40], b"Lnux");
        assert_eq!(&footer[40..48], &(4u64 * 1024 * 1024).to_be_bytes());
        assert_eq!(&footer[48..56], &(4u64 * 1024 * 1024).to_be_bytes());
        assert_eq!(&footer[60..64], &2u32.to_be_bytes());
        assert_eq!(&footer[68..84], &GUID);
        assert_eq!(footer[84], 0, "saved state is clear");
        // The reserved tail and the byte past the checksummed window
        // stay zero (see the checksum equivalence note).
        assert!(footer[85..].iter().all(|byte| *byte == 0));
        assert_eq!(footer[511], 0);
    }

    #[test]
    fn checksum_matches_an_independent_recompute_and_a_mutated_byte_refuses() {
        let footer =
            fixed_vhd_footer(4 * 1024 * 1024, GUID, TIMESTAMP, 1).expect("the footer builds");
        // The builder's first-511 sum equals the validator's full-512
        // (with field zeroed) reading, because the tail is zero.
        assert_eq!(stored_checksum(&footer), validator_checksum(&footer));

        // Flip one payload-side byte: the stored value no longer
        // matches the independent recompute of the mutated footer.
        let mut mutated = footer;
        mutated[100] ^= 0x01;
        assert_ne!(stored_checksum(&mutated), validator_checksum(&mutated));
    }

    #[test]
    fn zero_virtual_size_refuses() {
        let error = fixed_vhd_footer(0, GUID, TIMESTAMP, 1).expect_err("zero size refuses");
        assert!(error.to_string().contains("virtual size is zero"));
    }

    /// CHS vectors computed from the ported algorithm and
    /// cross-checked against real `qemu-img 11.1.2` footers: each
    /// measured geometry is the same algorithm after QEMU's
    /// round-up-to-representable loop (e.g. its 4 MiB footer is
    /// 121/4/17 at 8228 sectors, one step past this 8192-sector
    /// input); the un-rounded spec algorithm gives the values below.
    #[test]
    fn chs_geometry_matches_the_spec_algorithm_at_known_sizes() {
        // Tiny: zero sectors → the 17-sectors-per-track branch bottoms
        // out at 4 heads and no cylinders.
        assert_eq!(chs_geometry(1), (0, 4, 17));
        // 4 MiB (8192 sectors): 8192/17 = 481 cyls×heads, heads
        // bottoms out at 4, cylinders 481/4 = 120.
        assert_eq!(chs_geometry(4 * 1024 * 1024), (120, 4, 17));
        // 64 MiB (131072 sectors): 131072/17 = 7710, heads 8,
        // cylinders 963 (the measured qemu footer is the rounded-up
        // 964/8/17 at 131104 sectors).
        assert_eq!(chs_geometry(64 * 1024 * 1024), (963, 8, 17));
        // 512 MiB (1048576 sectors): falls through 31 to 63
        // sectors/track, 1040 cylinders.
        assert_eq!(chs_geometry(512 * 1024 * 1024), (1040, 16, 63));
        // 2 GiB: 4161 cylinders.
        assert_eq!(chs_geometry(2 * 1024 * 1024 * 1024), (4161, 16, 63));
        // 8 GiB: 16644 cylinders (qemu measures 16645 rounded up).
        assert_eq!(chs_geometry(8 * 1024 * 1024 * 1024), (16644, 16, 63));
        // The cap: 2040 GiB (0xFF000000 sectors) saturates at the
        // spec's maximum 65535/16/255 — and stays there beyond it.
        let cap = 0xFF00_0000u64 * 512;
        assert_eq!(chs_geometry(cap), (65535, 16, 255));
        assert_eq!(chs_geometry(cap + 512), (65535, 16, 255));
    }

    /// A `size`-byte source with a deterministic byte pattern.
    fn source_bytes(size: usize) -> Vec<u8> {
        (0..size).map(|index| (index % 253) as u8).collect()
    }

    const MIB: usize = 1024 * 1024;

    #[test]
    fn raw_export_is_byte_identical_and_reports_per_chunk_progress() {
        let data = source_bytes(4 * MIB);
        let mut source = Cursor::new(&data);
        let mut dest = Vec::new();
        let mut progress = Vec::new();
        let never = || false;

        let written = export_to_raw(
            &mut source,
            data.len() as u64,
            &mut dest,
            &mut |done, total| {
                progress.push((done, total));
            },
            &never,
        )
        .expect("the export completes");

        assert_eq!(written, data.len() as u64);
        assert_eq!(dest, data);
        // Four 1 MiB chunks, each naming the running done and the
        // fixed total.
        assert_eq!(
            progress,
            vec![
                (MIB as u64, 4 * MIB as u64),
                (2 * MIB as u64, 4 * MIB as u64),
                (3 * MIB as u64, 4 * MIB as u64),
                (4 * MIB as u64, 4 * MIB as u64),
            ]
        );
    }

    #[test]
    fn raw_export_of_a_tail_chunk_reports_the_last_partial_chunk() {
        let data = source_bytes(MIB + 17);
        let mut source = Cursor::new(&data);
        let mut dest = Vec::new();
        let mut progress = Vec::new();
        let written = export_to_raw(
            &mut source,
            data.len() as u64,
            &mut dest,
            &mut |done, total| {
                progress.push((done, total));
            },
            &|| false,
        )
        .expect("the export completes");
        assert_eq!(written, data.len() as u64);
        assert_eq!(dest, data);
        assert_eq!(
            progress,
            vec![
                (MIB as u64, data.len() as u64),
                (data.len() as u64, data.len() as u64)
            ]
        );
    }

    #[test]
    fn short_source_refuses_naming_both_counts() {
        let data = source_bytes(2 * MIB);
        let mut source = Cursor::new(&data);
        let mut dest = Vec::new();
        let error = export_to_raw(
            &mut source,
            4 * MIB as u64,
            &mut dest,
            &mut |_, _| {},
            &|| false,
        )
        .expect_err("the short source refuses");
        let text = error.to_string();
        assert!(text.contains("2097152"), "{text}");
        assert!(text.contains("4194304"), "{text}");
    }

    #[test]
    fn cancellation_before_a_chunk_refuses_and_stops_reporting() {
        let data = source_bytes(3 * MIB);
        let mut source = Cursor::new(&data);
        let mut dest = Vec::new();
        let chunks = AtomicUsize::new(0);
        let mut progress = Vec::new();

        let error = export_to_raw(
            &mut source,
            data.len() as u64,
            &mut dest,
            &mut |done, total| {
                progress.push((done, total));
                chunks.fetch_add(1, Ordering::AcqRel);
            },
            &|| chunks.load(Ordering::Acquire) >= 2,
        )
        .expect_err("the cancelled export refuses");

        assert!(matches!(error, CoreError::Cancelled), "{error:?}");
        // Two chunks were written and reported before the third one
        // was checked; nothing after that.
        assert_eq!(dest.len(), 2 * MIB);
        assert_eq!(progress.len(), 2);
        assert_eq!(
            progress.last().copied(),
            Some((2 * MIB as u64, 3 * MIB as u64))
        );

        // Cancelled from the very start: no chunk runs at all.
        let mut source = Cursor::new(&data);
        let mut dest = Vec::new();
        let mut progress = Vec::new();
        let error = export_to_raw(
            &mut source,
            data.len() as u64,
            &mut dest,
            &mut |_, _| progress.push(()),
            &|| true,
        )
        .expect_err("the pre-cancelled export refuses");
        assert!(matches!(error, CoreError::Cancelled), "{error:?}");
        assert!(dest.is_empty());
        assert!(progress.is_empty());
    }

    #[test]
    fn vhd_export_is_source_plus_footer_and_round_trips_through_open_image() {
        let data = source_bytes(4 * MIB);
        let mut source = Cursor::new(&data);
        let mut dest = Vec::new();
        let mut progress = Vec::new();
        let written = export_to_vhd(
            &mut source,
            data.len() as u64,
            &mut dest,
            GUID,
            TIMESTAMP,
            &mut |done, total| progress.push((done, total)),
            &|| false,
        )
        .expect("the export completes");

        // The container is the payload then the footer, nothing else.
        let footer = fixed_vhd_footer(
            data.len() as u64,
            GUID,
            TIMESTAMP,
            crate::version::version_u32(),
        )
        .expect("the footer builds");
        assert_eq!(written, data.len() as u64 + 512);
        assert_eq!(dest.len(), data.len() + 512);
        assert_eq!(&dest[..data.len()], &data[..]);
        assert_eq!(&dest[data.len()..], &footer[..]);

        // The written image opens as a VHD whose virtual size is the
        // exact source length.
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("exported.vhd");
        std::fs::write(&path, &dest).expect("the image writes");
        let image = open_image(&path).expect("the export validates");
        assert!(matches!(image.kind(), ImageKind::Vhd), "{:?}", image.kind());
        assert_eq!(image.size_bytes(), data.len() as u64);
        // Progress covered the data chunks only.
        assert_eq!(progress.len(), 4);
        assert_eq!(progress[3], (4 * MIB as u64, 4 * MIB as u64));
    }

    /// The builder's footer, appended to a synthetic sparse 4 MiB
    /// file (payload all holes), is accepted by `open_image` with the
    /// expected virtual size.
    #[test]
    fn footer_on_a_sparse_file_round_trips() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("sparse.vhd");
        let payload: u64 = 4 * 1024 * 1024;
        let mut file = std::fs::File::create(&path).expect("the file creates");
        file.set_len(payload + 512).expect("the file extends");
        file.seek(SeekFrom::Start(payload)).expect("the seek works");
        let footer =
            fixed_vhd_footer(payload, GUID, TIMESTAMP, 0x0004_0016).expect("the footer builds");
        file.write_all(&footer).expect("the footer writes");
        drop(file);

        let image = open_image(&path).expect("the image validates");
        assert!(matches!(image.kind(), ImageKind::Vhd), "{:?}", image.kind());
        assert_eq!(image.size_bytes(), payload);
    }

    #[test]
    fn open_output_writes_a_fresh_path_with_mode_0600() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("fresh.vhd");
        let mut file = open_output(&path, false).expect("the fresh path opens");
        file.write_all(b"ok").expect("the write works");
        drop(file);

        let meta = std::fs::metadata(&path).expect("the file exists");
        assert_eq!(meta.len(), 2);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn open_output_refuses_an_existing_file_without_overwrite() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("kept.vhd");
        std::fs::write(&path, b"keep me").expect("the file seeds");

        let error = open_output(&path, false).expect_err("the existing file refuses");
        let text = error.to_string();
        assert!(text.contains("already exists"), "{text}");
        assert!(text.contains("overwrite"), "{text}");
        // The file is untouched.
        assert_eq!(std::fs::read(&path).expect("the file reads"), b"keep me");

        // With overwrite it opens truncating, and stays writable.
        let mut file = open_output(&path, true).expect("the overwrite opens");
        file.write_all(b"new").expect("the write works");
        drop(file);
        assert_eq!(std::fs::read(&path).expect("the file reads"), b"new");
    }

    #[test]
    fn open_output_refuses_a_symlink_target_whether_or_not_overwriting() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let real = dir.path().join("real.vhd");
        std::fs::write(&real, b"real").expect("the file seeds");
        let link = dir.path().join("link.vhd");
        std::os::unix::fs::symlink(&real, &link).expect("the link creates");

        for overwrite in [false, true] {
            let error = open_output(&link, overwrite).expect_err("the symlink refuses");
            assert!(
                error.to_string().contains("symlink"),
                "overwrite={overwrite}: {error:?}"
            );
        }
        // The link's target is untouched.
        assert_eq!(std::fs::read(&real).expect("the file reads"), b"real");
    }

    #[test]
    fn open_output_validates_the_opened_handle_against_the_inspected_inode() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("out.vhd");
        std::fs::write(&path, b"inspected").expect("the file seeds");
        let inspected = std::fs::symlink_metadata(&path).expect("the metadata reads");

        // The same file opened through the path: same dev and inode,
        // so the validation passes and truncation may proceed.
        let same = std::fs::File::open(&path).expect("the file opens");
        let opened = same.metadata().expect("the handle metadata reads");
        validate_opened_handle(&path, &inspected, &opened)
            .expect("the same inode passes the validation");
        drop(same);

        // A different file's metadata: the dev/ino pair mismatches the
        // inspected one, so the validation refuses and names the path.
        let other = dir.path().join("other.vhd");
        std::fs::write(&other, b"other").expect("the file seeds");
        let opened = std::fs::symlink_metadata(&other).expect("the metadata reads");
        let error = validate_opened_handle(&path, &inspected, &opened)
            .expect_err("the mismatched inode refuses");
        let text = error.to_string();
        assert!(text.contains("out.vhd"), "{text}");
        assert!(text.contains("changed"), "{text}");

        // The inspected file is untouched either way.
        assert_eq!(std::fs::read(&path).expect("the file reads"), b"inspected");
    }

    #[test]
    fn open_output_refuses_a_missing_parent_and_a_non_regular_target() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let error = open_output(&dir.path().join("gone").join("out.vhd"), false)
            .expect_err("the missing parent refuses");
        assert!(error.to_string().contains("does not exist"), "{error:?}");

        let error = open_output(dir.path(), true).expect_err("a directory target refuses");
        assert!(
            error.to_string().contains("not a regular file"),
            "{error:?}"
        );
    }
}
