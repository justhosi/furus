//! Test-only fixtures shared by the image report and the copy/write
//! pipeline.
//!
//! Nothing here is compiled into the library: both modules need the same
//! synthetic ISO/UDF bridge image, and the dual-view volume that makes
//! one flat byte store answer the ISO and UDF readers differently must
//! live in one place. The builders claim nothing about real mastering
//! tools — they pin the reader's own accepted byte layout.
//!
//! [`set_image_volume`] is the other half of the seam: the shared source
//! opener opens image paths with `FileVolume` in production, while a
//! test can register a dual-view volume for exactly one path so an
//! end-to-end pipeline run sees the bridge the fixture describes.

use std::cell::RefCell;
use std::path::Path;
use std::path::PathBuf;
use std::rc::Rc;

use crate::error::CoreError;
use crate::error::Result;
use crate::fs::VecVolume;
use crate::fs::Volume;
use crate::iso::FLAG_DIRECTORY;
use crate::iso::SECTOR_BYTES;
use crate::iso::record::RECORD_FIXED_LEN;
use crate::report::PLATFORM_BIOS;
use crate::report::PLATFORM_EFI;

/// Sectors of the shared fixture images (32 sectors total).
pub(crate) const IMAGE_SECTORS: u32 = 32;
/// Primary-tree root directory sector.
pub(crate) const ROOT_SECTOR: u32 = 20;
/// Joliet-tree root directory sector.
pub(crate) const JOLIET_ROOT_SECTOR: u32 = 25;
/// `SOURCES/` directory sector (primary-tree fixture).
pub(crate) const SOURCES_SECTOR: u32 = 21;
/// `SOURCES/BOOT.WIM` content sector (primary-tree fixture).
pub(crate) const BOOT_WIM_SECTOR: u32 = 22;

/// Encode one directory record, mirroring the on-disk layout the
/// parser reads (both-endian words, zero date, sequence 1, the
/// even-length pad). A third consumer appeared with the copy
/// pipeline's bridge test, so the fixture now lives here rather than
/// being copied into each module (`iso/reader.rs` tests keep theirs).
pub(crate) fn encode_record(extent: u32, data_len: u32, flags: u8, identifier: &[u8]) -> Vec<u8> {
    let pad = if identifier.len().is_multiple_of(2) {
        1
    } else {
        0
    };
    let len = RECORD_FIXED_LEN + identifier.len() + pad;
    let mut out = vec![0u8; len];
    out[0] = len as u8;
    out[2..6].copy_from_slice(&extent.to_le_bytes());
    out[6..10].copy_from_slice(&extent.to_be_bytes());
    out[10..14].copy_from_slice(&data_len.to_le_bytes());
    out[14..18].copy_from_slice(&data_len.to_be_bytes());
    out[25] = flags;
    out[28..30].copy_from_slice(&1u16.to_le_bytes());
    out[30..32].copy_from_slice(&1u16.to_be_bytes());
    out[32] = identifier.len() as u8;
    out[33..33 + identifier.len()].copy_from_slice(identifier);
    out
}

/// Encode `text` as UCS-2BE bytes (BMP-only fixtures, so every
/// character is one unit). Same shared-fixture rule as above.
pub(crate) fn ucs2(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

/// Primary-descriptor sector with `label` and the root at
/// (`root_extent`, `root_len`). Same shared-fixture rule as above.
pub(crate) fn primary_sector(label: &str, root_extent: u32, root_len: u32) -> [u8; SECTOR_BYTES] {
    let mut sector = [0u8; SECTOR_BYTES];
    sector[0] = 1;
    sector[1..6].copy_from_slice(b"CD001");
    sector[6] = 1;
    let label_bytes = label.as_bytes();
    let take = label_bytes.len().min(32);
    sector[40..40 + take].copy_from_slice(&label_bytes[..take]);
    for byte in sector.iter_mut().skip(40 + take).take(32 - take) {
        *byte = b' ';
    }
    sector[80..84].copy_from_slice(&IMAGE_SECTORS.to_le_bytes());
    sector[84..88].copy_from_slice(&IMAGE_SECTORS.to_be_bytes());
    sector[120..122].copy_from_slice(&1u16.to_le_bytes());
    sector[122..124].copy_from_slice(&1u16.to_be_bytes());
    sector[124..126].copy_from_slice(&1u16.to_le_bytes());
    sector[126..128].copy_from_slice(&1u16.to_be_bytes());
    sector[128..130].copy_from_slice(&2048u16.to_le_bytes());
    sector[130..132].copy_from_slice(&2048u16.to_be_bytes());
    let root = encode_record(root_extent, root_len, FLAG_DIRECTORY, b"\x00");
    sector[156..156 + root.len()].copy_from_slice(&root);
    sector
}

/// Supplementary-descriptor sector: UCS-2BE volume identifier
/// (space-padded like real mastering tools), the given escape
/// opening, and the root at (`root_extent`, `root_len`). Kept
/// local, same as above.
pub(crate) fn joliet_sector(
    label: &str,
    escape: &[u8],
    root_extent: u32,
    root_len: u32,
) -> [u8; SECTOR_BYTES] {
    let mut sector = primary_sector("SUPP", root_extent, root_len);
    sector[0] = 2;
    let mut field = [0u8; 32];
    for pair in field.chunks_mut(2) {
        pair.copy_from_slice(&0x0020u16.to_be_bytes());
    }
    let encoded = ucs2(label);
    let take = encoded.len().min(32);
    field[..take].copy_from_slice(&encoded[..take]);
    sector[40..72].copy_from_slice(&field);
    for byte in sector.iter_mut().skip(88).take(32) {
        *byte = 0;
    }
    let take_escape = escape.len().min(32);
    sector[88..88 + take_escape].copy_from_slice(&escape[..take_escape]);
    sector
}

/// Terminator sector. Same shared-fixture rule as above.
pub(crate) fn terminator_sector() -> [u8; SECTOR_BYTES] {
    let mut sector = [0u8; SECTOR_BYTES];
    sector[0] = 255;
    sector[1..6].copy_from_slice(b"CD001");
    sector[6] = 1;
    sector
}

/// Pack records back to back at the start of one zeroed sector.
/// Same shared-fixture rule as above.
pub(crate) fn dir_sector(records: &[Vec<u8>]) -> [u8; SECTOR_BYTES] {
    let mut sector = [0u8; SECTOR_BYTES];
    let mut offset = 0;
    for record in records {
        sector[offset..offset + record.len()].copy_from_slice(record);
        offset += record.len();
    }
    sector
}

/// Write `writes` as (sector, bytes) pairs over a zeroed
/// 32-sector image.
pub(crate) fn image_with(writes: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_SECTORS as usize * SECTOR_BYTES];
    for (sector, bytes) in writes {
        let base = *sector as usize * SECTOR_BYTES;
        image[base..base + bytes.len()].copy_from_slice(&bytes[..]);
    }
    image
}

/// Fixture for the label test: primary label `TESTVOL` with an
/// empty root, plus a level-3 Joliet supplementary labelled
/// `Joliet Vol` with its own empty root.
pub(crate) fn label_fixture_bytes() -> Vec<u8> {
    image_with(&[
        (
            16,
            primary_sector("TESTVOL", ROOT_SECTOR, SECTOR_BYTES as u32).to_vec(),
        ),
        (
            17,
            joliet_sector(
                "Joliet Vol",
                b"%/E",
                JOLIET_ROOT_SECTOR,
                SECTOR_BYTES as u32,
            )
            .to_vec(),
        ),
        (18, terminator_sector().to_vec()),
        (
            ROOT_SECTOR,
            dir_sector(&[
                encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x00"),
                encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x01"),
            ])
            .to_vec(),
        ),
        (
            JOLIET_ROOT_SECTOR,
            dir_sector(&[
                encode_record(
                    JOLIET_ROOT_SECTOR,
                    SECTOR_BYTES as u32,
                    FLAG_DIRECTORY,
                    b"\x00",
                ),
                encode_record(
                    JOLIET_ROOT_SECTOR,
                    SECTOR_BYTES as u32,
                    FLAG_DIRECTORY,
                    b"\x01",
                ),
            ])
            .to_vec(),
        ),
    ])
}

/// Fixture for the index test: a primary-only tree holding
/// `SOURCES/BOOT.WIM` (12 content bytes).
pub(crate) fn tree_fixture_bytes() -> Vec<u8> {
    image_with(&[
        (
            16,
            primary_sector("TESTVOL", ROOT_SECTOR, SECTOR_BYTES as u32).to_vec(),
        ),
        (17, terminator_sector().to_vec()),
        (
            ROOT_SECTOR,
            dir_sector(&[
                encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x00"),
                encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x01"),
                encode_record(
                    SOURCES_SECTOR,
                    SECTOR_BYTES as u32,
                    FLAG_DIRECTORY,
                    b"SOURCES",
                ),
            ])
            .to_vec(),
        ),
        (
            SOURCES_SECTOR,
            dir_sector(&[
                encode_record(SOURCES_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x00"),
                encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x01"),
                encode_record(BOOT_WIM_SECTOR, 12, 0, b"BOOT.WIM;1"),
            ])
            .to_vec(),
        ),
        (BOOT_WIM_SECTOR, b"wim-content!".to_vec()),
    ])
}

/// A memory volume holding `bytes`.
pub(crate) fn memory_volume(bytes: &[u8]) -> VecVolume {
    let mut volume = VecVolume::new(bytes.len() as u64, 512).expect("the fixture fits in RAM");
    if !bytes.is_empty() {
        volume.write_all_at(0, bytes).expect("the fixture writes");
    }
    volume
}

/// Encode `text` as UTF-16LE with a `FF FE` BOM, the way real WIM
/// XML resources are stored (slice 2 measured this).
pub(crate) fn utf16le_bom(text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Whole WIM file bytes around `xml`: the slice-2 synthetic header
/// builder with the measured XPRESS flags.
pub(crate) fn wim_file(xml: &str) -> Vec<u8> {
    crate::wim::header::wim_bytes(&utf16le_bom(xml), 0x20082)
}

/// One fixture file: identifier, sector, record length, bytes.
pub(crate) type FixtureFile<'a> = (&'a [u8], u32, u32, Vec<u8>);

/// Primary-only ISO with subdirectories: the root at sector 20
/// holds one record per [`FixtureFile`] in `root_files`; each
/// `(dir_name, files)` in `dirs` becomes a subdirectory (at sectors
/// 21 and up, in order) holding one record per file the same way.
/// Each file's `bytes` go to its sector while the record carries
/// `length`, so a test can lie about a length (for the oversize-text
/// test the content stays tiny). Identifiers carry the `;1` version
/// suffix, as real mastering tools write them.
pub(crate) fn multi_dir_iso(
    label: &str,
    root_files: Vec<FixtureFile<'_>>,
    dirs: Vec<(&[u8], Vec<FixtureFile<'_>>)>,
) -> Vec<u8> {
    let mut root = vec![
        encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x00"),
        encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x01"),
    ];
    let mut writes: Vec<(u32, Vec<u8>)> = vec![
        (
            16,
            primary_sector(label, ROOT_SECTOR, SECTOR_BYTES as u32).to_vec(),
        ),
        (17, terminator_sector().to_vec()),
    ];
    for (identifier, sector, length, bytes) in root_files {
        root.push(encode_record(sector, length, 0, identifier));
        writes.push((sector, bytes));
    }
    let mut dir_sector_no = 21u32;
    let mut dir_writes = Vec::new();
    for (dir_name, files) in dirs {
        root.push(encode_record(
            dir_sector_no,
            SECTOR_BYTES as u32,
            FLAG_DIRECTORY,
            dir_name,
        ));
        let mut dir = vec![
            encode_record(dir_sector_no, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x00"),
            encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x01"),
        ];
        for (identifier, sector, length, bytes) in files {
            dir.push(encode_record(sector, length, 0, identifier));
            writes.push((sector, bytes));
        }
        dir_writes.push((dir_sector_no, dir_sector(&dir).to_vec()));
        dir_sector_no = dir_sector_no.saturating_add(1);
    }
    writes.push((ROOT_SECTOR, dir_sector(&root).to_vec()));
    writes.extend(dir_writes);
    image_with(&writes)
}

/// Primary-only ISO with one subdirectory at sector 21: the same
/// layout as [`multi_dir_iso`] with the `TESTVOL` label, kept so the
/// Windows fixtures above stay untouched.
pub(crate) fn one_dir_iso(
    dir_name: &[u8],
    root_files: &[(&[u8], u32, &[u8])],
    sub_files: &[(&[u8], u32, &[u8])],
) -> Vec<u8> {
    multi_dir_iso(
        "TESTVOL",
        root_files
            .iter()
            .map(|(identifier, sector, bytes)| {
                (*identifier, *sector, bytes.len() as u32, bytes.to_vec())
            })
            .collect(),
        vec![(
            dir_name,
            sub_files
                .iter()
                .map(|(identifier, sector, bytes)| {
                    (*identifier, *sector, bytes.len() as u32, bytes.to_vec())
                })
                .collect(),
        )],
    )
}

/// Boot WIM XML: one image, build 19041.
pub(crate) const BOOT_XML_19041: &str = "<WIM><TOTALBYTES>1</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>Windows 10 Pro</NAME><DISPLAYNAME>Windows 10 Pro</DISPLAYNAME><WINDOWS><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>19041</BUILD><REVISION>1</REVISION></VERSION></WINDOWS></IMAGE></WIM>";

/// Install WIM XML: two images, builds 19041.
pub(crate) const INSTALL_XML_TWO: &str = "<WIM><TOTALBYTES>2</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>Windows 10 Pro</NAME><DISPLAYNAME>Windows 10 Pro</DISPLAYNAME><WINDOWS><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>19041</BUILD></VERSION></WINDOWS></IMAGE><IMAGE INDEX=\"2\"><NAME>Windows 10 Home</NAME><DISPLAYNAME>Windows 10 Home</DISPLAYNAME><WINDOWS><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>19041</BUILD></VERSION></WINDOWS></IMAGE></WIM>";

/// Boot WIM XML: one image, build 7601 (Windows 7, pre-Windows To Go).
pub(crate) const BOOT_XML_7601: &str = "<WIM><TOTALBYTES>1</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>Windows 7 Ultimate</NAME><DISPLAYNAME>Windows 7 Ultimate</DISPLAYNAME><WINDOWS><VERSION><MAJOR>6</MAJOR><MINOR>1</MINOR><BUILD>7601</BUILD></VERSION></WINDOWS></IMAGE></WIM>";

/// Install WIM XML: one image, build 7601.
pub(crate) const INSTALL_XML_7601: &str = "<WIM><TOTALBYTES>1</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>Windows 7 Ultimate</NAME><DISPLAYNAME>Windows 7 Ultimate</DISPLAYNAME><WINDOWS><VERSION><MAJOR>6</MAJOR><MINOR>1</MINOR><BUILD>7601</BUILD></VERSION></WINDOWS></IMAGE></WIM>";

/// Boot WIM XML with no `<WINDOWS>` block: what `wimlib` writes
/// when it captures a plain directory, and what a repacked boot.wim
/// looks like.
pub(crate) const BOOT_XML_NO_WINDOWS: &str = "<WIM><TOTALBYTES>1</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>Boot image</NAME><DISPLAYNAME>Boot image</DISPLAYNAME></IMAGE></WIM>";

/// Install WIM XML: two images, build 22631.
pub(crate) const INSTALL_XML_22631: &str = "<WIM><TOTALBYTES>2</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>Windows 11 Pro</NAME><DISPLAYNAME>Windows 11 Pro</DISPLAYNAME><WINDOWS><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>22631</BUILD></VERSION></WINDOWS></IMAGE><IMAGE INDEX=\"2\"><NAME>Windows 11 Home</NAME><DISPLAYNAME>Windows 11 Home</DISPLAYNAME><WINDOWS><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>22631</BUILD></VERSION></WINDOWS></IMAGE></WIM>";

/// Install WIM XML with no images: parses cleanly but yields no
/// editions.
pub(crate) const INSTALL_XML_EMPTY: &str = "<WIM><TOTALBYTES>0</TOTALBYTES></WIM>";

/// UDF fixture blocks are 2048 bytes so the UDF tree shares one
/// byte-addressed image with the ISO tree below. The layout mirrors
/// `udf/reader.rs`'s 512-byte fixture: anchor at 256, six-descriptor
/// main sequence at 96..102, partition at 300, FSD at 308 and root
/// at 310, with payload entries from 311 on. Kept here (rather than
/// behind a shared test crate) so later slices can reuse it.
pub(crate) const UDF_BLOCK: u32 = SECTOR_BYTES as u32;
pub(crate) const UDF_ANCHOR_BLOCK: u32 = 256;
pub(crate) const UDF_MAIN_BLOCK: u32 = 96;
pub(crate) const UDF_PART_BLOCK: u32 = 300;
pub(crate) const UDF_FSD_REL: u32 = 8;
pub(crate) const UDF_ROOT_REL: u32 = 10;
pub(crate) const UDF_TOTAL_BLOCKS: u32 = 384;

/// UDF volume recognition sequence: BEA01, NSR03, TEA01.
pub(crate) fn udf_recognition() -> Vec<u8> {
    let mut region = vec![0u8; 3 * UDF_BLOCK as usize];
    for (index, id) in [*b"BEA01", *b"NSR03", *b"TEA01"].iter().enumerate() {
        let base = index * UDF_BLOCK as usize;
        region[base] = 0;
        region[base + 1..base + 6].copy_from_slice(id);
        region[base + 6] = 1;
    }
    region
}

/// Anchor with a main descriptor sequence at [`UDF_MAIN_BLOCK`] and
/// no reserve, CRC fixed.
pub(crate) fn udf_anchor() -> Vec<u8> {
    let mut block = vec![0u8; UDF_BLOCK as usize];
    block[16..20].copy_from_slice(&(8 * UDF_BLOCK).to_le_bytes());
    block[20..24].copy_from_slice(&UDF_MAIN_BLOCK.to_le_bytes());
    crate::udf::stamp_tag(&mut block, 2, (UDF_BLOCK - 16) as u16, UDF_ANCHOR_BLOCK);
    block
}

/// A descriptor block carrying only its tag (`id`): primary (1),
/// unallocated (7), implementation use (4) or terminator (8).
pub(crate) fn udf_tagged(id: u16, lbn: u32) -> Vec<u8> {
    let mut block = vec![0u8; UDF_BLOCK as usize];
    crate::udf::stamp_tag(&mut block, id, (UDF_BLOCK - 16) as u16, lbn);
    block
}

/// Partition descriptor: partition 0 at [`UDF_PART_BLOCK`], 64
/// blocks long, contents `+NSR03`.
pub(crate) fn udf_partition(lbn: u32) -> Vec<u8> {
    let mut block = vec![0u8; UDF_BLOCK as usize];
    block[22..24].copy_from_slice(&0u16.to_le_bytes());
    block[25..31].copy_from_slice(b"+NSR03");
    block[188..192].copy_from_slice(&UDF_PART_BLOCK.to_le_bytes());
    block[192..196].copy_from_slice(&64u32.to_le_bytes());
    crate::udf::stamp_tag(&mut block, 5, (UDF_BLOCK - 16) as u16, lbn);
    block
}

/// Logical volume descriptor: label `LABEL`, revision 2.01, one
/// type-1 map to partition 0, FSD at partition-relative
/// [`UDF_FSD_REL`].
pub(crate) fn udf_logical(lbn: u32) -> Vec<u8> {
    let mut block = vec![0u8; UDF_BLOCK as usize];
    block[84] = 8;
    block[85..90].copy_from_slice(b"LABEL");
    block[84 + 127] = 6;
    block[212..216].copy_from_slice(&UDF_BLOCK.to_le_bytes());
    block[217..236].copy_from_slice(b"*OSTA UDF Compliant");
    block[240..242].copy_from_slice(&0x0201u16.to_le_bytes());
    block[248..252].copy_from_slice(&UDF_BLOCK.to_le_bytes());
    block[252..256].copy_from_slice(&UDF_FSD_REL.to_le_bytes());
    block[264..268].copy_from_slice(&6u32.to_le_bytes());
    block[268..272].copy_from_slice(&1u32.to_le_bytes());
    block[440..446].copy_from_slice(&[1, 6, 1, 0, 0, 0]);
    crate::udf::stamp_tag(&mut block, 6, (446 - 16) as u16, lbn);
    block
}

/// File set descriptor at partition-relative `lbn`, root ICB at
/// [`UDF_ROOT_REL`] (one block).
pub(crate) fn udf_fsd(lbn: u32) -> Vec<u8> {
    let mut block = vec![0u8; UDF_BLOCK as usize];
    block[400..404].copy_from_slice(&UDF_BLOCK.to_le_bytes());
    block[404..408].copy_from_slice(&UDF_ROOT_REL.to_le_bytes());
    crate::udf::stamp_tag(&mut block, 256, (UDF_BLOCK - 16) as u16, lbn);
    block
}

/// Extended file entry with `data` embedded and file type `ftype`
/// (4 for directories, 5 for regular files), claiming
/// partition-relative `rel`.
pub(crate) fn udf_ext_entry(rel: u32, data: &[u8], ftype: u8) -> Vec<u8> {
    assert!(
        data.len() <= UDF_BLOCK as usize - 216,
        "the fixture entry must fit in one 2048-byte block"
    );
    let mut block = vec![0u8; UDF_BLOCK as usize];
    block[27] = ftype;
    // 0x1CA5 maps to 0o755, 0x1884 to 0o644 (the UDF reader's own
    // pin): a readable mode keeps copy tests from landing 0000 files.
    let permissions: u32 = if ftype == 4 { 0x1CA5 } else { 0x1884 };
    block[44..48].copy_from_slice(&permissions.to_le_bytes());
    block[16 + 18..16 + 20].copy_from_slice(&3u16.to_le_bytes());
    block[56..64].copy_from_slice(&(data.len() as u64).to_le_bytes());
    block[208..212].copy_from_slice(&0u32.to_le_bytes());
    block[212..216].copy_from_slice(&(data.len() as u32).to_le_bytes());
    block[216..216 + data.len()].copy_from_slice(data);
    crate::udf::stamp_tag(&mut block, 266, (UDF_BLOCK - 16) as u16, rel);
    block
}

/// One file identifier descriptor: characteristics `char`, ICB at
/// partition-relative `lbn`, OSTA-compressed-Unicode `name`, and tag
/// location `loc` (the directory block holding this record).
pub(crate) fn udf_fid(characteristics: u8, lbn: u32, name: &[u8], loc: u32) -> Vec<u8> {
    let body = 38 + name.len();
    let total = body + (4 - body % 4) % 4;
    let mut record = vec![0u8; total];
    record[16..18].copy_from_slice(&1u16.to_le_bytes());
    record[18] = characteristics;
    record[19] = name.len() as u8;
    record[20..24].copy_from_slice(&UDF_BLOCK.to_le_bytes());
    record[24..28].copy_from_slice(&lbn.to_le_bytes());
    record[38..38 + name.len()].copy_from_slice(name);
    crate::udf::stamp_tag(&mut record, 257, (total - 16) as u16, loc);
    record
}

/// A dual-view store for the synthetic bridge: the ISO descriptor
/// sequence and the UDF recognition sequence overlap in the first
/// sectors at byte 32768. S39's bounded scanner reads that window one
/// 2048-byte sector at a time, so this fixture composes the whole
/// 64-sector window from the ISO image with `BEA01`/NSR/`TEA01`
/// written into free sectors 40..42 (past the ISO descriptors, El
/// Torito catalog, stub root and README). ISO reads inside the window
/// see their original bytes; UDF reads see the leading `CD001`
/// descriptors followed by the extended-area chain. Reads outside the
/// window still come from the ISO image. Production code knows
/// nothing about it.
const VRS_AT: usize = 32768;
/// Same ceiling as the production scanner: 64 sectors from byte 32768.
const VRS_SECTORS: usize = 64;
const VRS_WINDOW: usize = VRS_SECTORS * SECTOR_BYTES;
/// Window index 24 is absolute sector 40, clear of every ISO fixture
/// sector the bridge tests read.
const UDF_VRS_INDEX: usize = 24;

pub(crate) struct BridgeVolume {
    image: VecVolume,
    vrs: Vec<u8>,
}

impl Volume for BridgeVolume {
    fn total_bytes(&self) -> u64 {
        self.image.total_bytes()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let at = offset.checked_sub(VRS_AT as u64);
        let end = at.and_then(|start| {
            u64::try_from(buf.len())
                .ok()
                .and_then(|len| start.checked_add(len))
        });
        if let (Some(start), Some(end)) = (at, end)
            && end <= VRS_WINDOW as u64
        {
            let from = usize::try_from(start)
                .map_err(|_| CoreError::invalid("bridge fixture offset is not addressable"))?;
            let to = from
                .checked_add(buf.len())
                .ok_or_else(|| CoreError::invalid("bridge fixture read length overflows"))?;
            let bytes = self
                .vrs
                .get(from..to)
                .ok_or_else(|| CoreError::invalid("bridge recognition window is out of bounds"))?;
            buf.copy_from_slice(bytes);
            return Ok(());
        }
        self.image.read_exact_at(offset, buf)
    }

    fn write_all_at(&mut self, _offset: u64, _buf: &[u8]) -> Result<()> {
        Err(CoreError::invalid("bridge fixture is read-only"))
    }
}

pub(crate) fn bridge_volume(bytes: Vec<u8>) -> BridgeVolume {
    let begin = VRS_AT;
    let end = begin + VRS_WINDOW;
    assert!(
        end <= bytes.len(),
        "the bridge fixture must cover the VRS window"
    );
    let mut vrs = bytes[begin..end].to_vec();
    let recognition = udf_recognition();
    let udf_at = UDF_VRS_INDEX * SECTOR_BYTES;
    vrs[udf_at..udf_at + recognition.len()].copy_from_slice(&recognition);
    BridgeVolume {
        image: memory_volume(&bytes),
        vrs,
    }
}

/// One 2048-byte El Torito catalog sector: a bootable BIOS
/// validation/initial pair plus a bootable EFI section, so a bridge
/// can pin both boot flags.
pub(crate) fn bridge_boot_catalog() -> [u8; SECTOR_BYTES] {
    let mut sector = [0u8; SECTOR_BYTES];
    sector[0] = 0x01; // validation id
    sector[1] = PLATFORM_BIOS;
    sector[28..32].copy_from_slice(&[0xAA, 0x55, 0x55, 0xAA]); // checksum + key
    for at in [32usize, 96] {
        sector[at] = 0x88; // bootable initial/section entry
        sector[at + 7] = 4; // sector count
        sector[at + 8..at + 12].copy_from_slice(&34u32.to_le_bytes());
    }
    sector[64] = 0x91; // final section header
    sector[65] = PLATFORM_EFI;
    sector[66..68].copy_from_slice(&1u16.to_le_bytes());
    sector
}

/// Dual-signal fixture: an ISO stub (`README.TXT` only) around a
/// UDF Windows tree (`/sources/boot.wim`, `/sources/install.wim`,
/// `/setup.exe`). With `catalog` the ISO boot record also names a
/// BIOS+EFI El Torito catalog.
pub(crate) fn bridge_windows_image(catalog: bool) -> Vec<u8> {
    let mut image = vec![0u8; UDF_TOTAL_BLOCKS as usize * UDF_BLOCK as usize];
    let put = |image: &mut Vec<u8>, block: u32, bytes: &[u8]| {
        let base = block as usize * UDF_BLOCK as usize;
        assert!(
            base + bytes.len() <= image.len(),
            "the fixture block fits in the image"
        );
        image[base..base + bytes.len()].copy_from_slice(bytes);
    };
    // ISO side: descriptors, stub root, one README.
    put(
        &mut image,
        16,
        &primary_sector("ISOSTUB", ROOT_SECTOR, SECTOR_BYTES as u32),
    );
    if catalog {
        let mut boot = [0u8; SECTOR_BYTES];
        boot[0] = 0;
        boot[1..6].copy_from_slice(b"CD001");
        boot[6] = 1;
        boot[71..75].copy_from_slice(&19u32.to_le_bytes());
        put(&mut image, 17, &boot);
        put(&mut image, 18, &terminator_sector());
        put(&mut image, 19, &bridge_boot_catalog());
    } else {
        put(&mut image, 17, &terminator_sector());
    }
    put(
        &mut image,
        ROOT_SECTOR,
        &dir_sector(&[
            encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x00"),
            encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x01"),
            encode_record(22, 9, 0, b"README.TXT;1"),
        ]),
    );
    put(&mut image, 22, b"plain txt");
    // UDF side: descriptor chain, anchor, FSD, root and payload.
    put(&mut image, UDF_MAIN_BLOCK, &udf_tagged(1, UDF_MAIN_BLOCK));
    put(
        &mut image,
        UDF_MAIN_BLOCK + 1,
        &udf_logical(UDF_MAIN_BLOCK + 1),
    );
    put(
        &mut image,
        UDF_MAIN_BLOCK + 2,
        &udf_partition(UDF_MAIN_BLOCK + 2),
    );
    put(
        &mut image,
        UDF_MAIN_BLOCK + 3,
        &udf_tagged(7, UDF_MAIN_BLOCK + 3),
    );
    put(
        &mut image,
        UDF_MAIN_BLOCK + 4,
        &udf_tagged(4, UDF_MAIN_BLOCK + 4),
    );
    put(
        &mut image,
        UDF_MAIN_BLOCK + 5,
        &udf_tagged(8, UDF_MAIN_BLOCK + 5),
    );
    put(&mut image, UDF_ANCHOR_BLOCK, &udf_anchor());
    put(
        &mut image,
        UDF_PART_BLOCK + UDF_FSD_REL,
        &udf_fsd(UDF_FSD_REL),
    );
    let sources_rel = 11u32;
    let boot_rel = 12u32;
    let install_rel = 13u32;
    let setup_rel = 14u32;
    let mut root = udf_fid(0x0A, UDF_ROOT_REL, &[], UDF_ROOT_REL);
    root.extend_from_slice(&udf_fid(
        0x02,
        sources_rel,
        &[8, b's', b'o', b'u', b'r', b'c', b'e', b's'],
        UDF_ROOT_REL,
    ));
    root.extend_from_slice(&udf_fid(
        0x00,
        setup_rel,
        &[8, b's', b'e', b't', b'u', b'p', b'.', b'e', b'x', b'e'],
        UDF_ROOT_REL,
    ));
    put(
        &mut image,
        UDF_PART_BLOCK + UDF_ROOT_REL,
        &udf_ext_entry(UDF_ROOT_REL, &root, 4),
    );
    let mut sources = udf_fid(0x0A, UDF_ROOT_REL, &[], sources_rel);
    sources.extend_from_slice(&udf_fid(
        0x00,
        boot_rel,
        &[8, b'b', b'o', b'o', b't', b'.', b'w', b'i', b'm'],
        sources_rel,
    ));
    sources.extend_from_slice(&udf_fid(
        0x00,
        install_rel,
        &[
            8, b'i', b'n', b's', b't', b'a', b'l', b'l', b'.', b'w', b'i', b'm',
        ],
        sources_rel,
    ));
    put(
        &mut image,
        UDF_PART_BLOCK + sources_rel,
        &udf_ext_entry(sources_rel, &sources, 4),
    );
    put(
        &mut image,
        UDF_PART_BLOCK + boot_rel,
        &udf_ext_entry(boot_rel, &wim_file(BOOT_XML_19041), 5),
    );
    put(
        &mut image,
        UDF_PART_BLOCK + install_rel,
        &udf_ext_entry(install_rel, &wim_file(INSTALL_XML_TWO), 5),
    );
    put(
        &mut image,
        UDF_PART_BLOCK + setup_rel,
        &udf_ext_entry(setup_rel, b"setup", 5),
    );
    image
}

/// ISO with `/<dir>/SOURCES/<file>` — the two-level tree the
/// x64/x86 payload rules need (`multi_dir_iso` only makes one
/// level).
pub(crate) fn nested_dir_iso(dir: &[u8], file_id: &[u8], bytes: &[u8]) -> Vec<u8> {
    image_with(&[
        (
            16,
            primary_sector("TESTVOL", ROOT_SECTOR, SECTOR_BYTES as u32).to_vec(),
        ),
        (17, terminator_sector().to_vec()),
        (
            ROOT_SECTOR,
            dir_sector(&[
                encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x00"),
                encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x01"),
                encode_record(21, SECTOR_BYTES as u32, FLAG_DIRECTORY, dir),
            ])
            .to_vec(),
        ),
        (
            21,
            dir_sector(&[
                encode_record(21, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x00"),
                encode_record(ROOT_SECTOR, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x01"),
                encode_record(22, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"SOURCES"),
            ])
            .to_vec(),
        ),
        (
            22,
            dir_sector(&[
                encode_record(22, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x00"),
                encode_record(21, SECTOR_BYTES as u32, FLAG_DIRECTORY, b"\x01"),
                encode_record(23, bytes.len() as u32, 0, file_id),
            ])
            .to_vec(),
        ),
        (23, bytes.to_vec()),
    ])
}

// One registered image volume, keyed by the path the pipeline will
// open. Thread-local so parallel tests cannot hand a bridge fixture to
// another test's path; `take` consumes it, matching the single open in
// the source builder.
thread_local! {
    static IMAGE_VOLUME: RefCell<Option<(PathBuf, Rc<dyn Volume>)>> = const { RefCell::new(None) };
}

/// Register `volume` as the store the source opener must use for
/// `path` instead of a real file. Test-only.
pub(crate) fn set_image_volume(path: &Path, volume: Rc<dyn Volume>) {
    IMAGE_VOLUME.with(|slot| {
        *slot.borrow_mut() = Some((path.to_path_buf(), volume));
    });
}

/// Consume a registered volume when `path` matches, else `None` (the
/// opener then uses `FileVolume` as always). Test-only.
pub(crate) fn take_image_volume(path: &Path) -> Option<Rc<dyn Volume>> {
    IMAGE_VOLUME.with(|slot| {
        let mut slot = slot.borrow_mut();
        let matches = slot
            .as_ref()
            .is_some_and(|(registered, _)| registered == path);
        if matches {
            slot.take().map(|(_, volume)| volume)
        } else {
            None
        }
    })
}
