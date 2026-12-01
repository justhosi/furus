//! The offline UEFI Secure Boot audit (S40, Rufus 4.16 parity, slice 4/9
//! part a): what an image's EFI binaries say about their own SBAT
//! versions and whether their Authenticode hashes are revoked.
//!
//! Two checks run per `.efi` payload, entirely offline (no firmware, no
//! network, no signature verification):
//!
//! * **SBAT** — a shim-loader revocation convention: a `.sbat` PE
//!   section holds CSV rows `component,version,...` naming a component
//!   and the policy generation it was built with. Components below a
//!   pinned minimum floor (below) are flagged as `sbat-below-minimum`,
//!   exactly like Rufus's `SbatLevel` check warns for bootloaders the
//!   2023+ revocations already cover. The floor is the exact table from
//!   the Rufus 4.16 decompiled analysis (see `TECHNICAL.md` §S40).
//! * **DBX** — Microsoft's UEFI revocation database: a set of SHA-256
//!   hashes of *images* (not certificates) that firmware must refuse to
//!   boot. The four pinned per-architecture DBX update payloads
//!   ([`crate::boot::Resource::DbxI386`] .. `DbxArm64`, manifest ids
//!   701–704) are parsed into hash sets, and each audited PE's
//!   Authenticode image hash is matched against them: a hit is a
//!   `revoked-dbx` finding.
//!
//! Everything is strictly bounds-checked and refuses (rather than
//! guesses): a file that will not parse yields one `unparsable-efi`
//! finding and never aborts the analysis. Absent `.sbat` sections, images
//! without EFI files and missing/unparsable DBX assets are *not*
//! findings — the DBX match silently disables itself for the run when
//! its pinned payloads cannot be loaded (test environments without
//! `assets/` stay quiet).
//!
//! Deliberate limitation: Rufus additionally ignores four SHA-1 signer
//! thumbprints of known-bad vendors. That needs an X.509/PKCS#7
//! certificate parser and would only ever *suppress* warnings, while DBX
//! matches here are literal PE image hashes — so it is not implemented
//! (see `TECHNICAL.md` §S40).

use std::collections::HashSet;

use serde::Deserialize;
use serde::Serialize;
use sha2::Digest;
use sha2::Sha256;

use crate::boot;
use crate::boot::Resource;
use crate::error::Result;

/// Cap on a single audited PE, in bytes: real EFI loaders are a few MiB,
/// so anything larger is not one of ours and is never read. This is also
/// the total-read budget of one [`audit`] run (the two share the same
/// fixed value, as the Rufus 4.16 analysis does).
pub(crate) const MAX_PE_BYTES: u64 = 32 * 1024 * 1024;

/// Cap on the section count of one PE: the PE-COFF specification allows
/// 96, real images use a handful, so 65 is hostile input.
pub(crate) const MAX_SECTIONS: usize = 64;

/// Cap on `.sbat` section content, in bytes: the SBAT data of real
/// loaders is a few hundred bytes, so 1 MiB is generous.
pub(crate) const MAX_SBAT_BYTES: usize = 1024 * 1024;

/// Cap on the number of EFI files audited per image: analysis must stay
/// bounded on a hostile image full of `.efi` entries.
pub(crate) const MAX_EFI_FILES: usize = 64;

/// One Secure Boot finding for an image file. The `code` is one of
/// `"sbat-below-minimum"`, `"revoked-dbx"` or `"unparsable-efi"`; `path`
/// is the archive path inside the image; `detail` is a human sentence
/// naming the component/version or the DBX match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureBootFinding {
    /// The finding family (see the module docs).
    pub code: String,
    /// Image path of the offending file, e.g. `/efi/boot/bootx64.efi`.
    pub path: String,
    /// Human sentence naming component/version or the DBX match.
    pub detail: String,
}

fn unparsable(path: &str, reason: impl std::fmt::Display) -> SecureBootFinding {
    SecureBootFinding {
        code: "unparsable-efi".to_string(),
        path: path.to_string(),
        detail: reason.to_string(),
    }
}

// ---------------------------------------------------------------------------
// PE32/PE32+ parsing
// ---------------------------------------------------------------------------

/// u16 LE at `at`, or `None` past the end (callers refuse; never clamp).
fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let window = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([window[0], window[1]]))
}

/// u32 LE at `at`, or `None` past the end.
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let window = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([
        window[0], window[1], window[2], window[3],
    ]))
}

/// One parsed PE section-table entry (only the fields the audit needs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeSection {
    /// Section name, NUL-trimmed (lossy UTF-8: names are ASCII in
    /// practice and a weird byte must not fail the parse).
    pub(crate) name: String,
    /// `SizeOfRawData`: how many bytes the section occupies in the file.
    pub(crate) size_of_raw_data: u32,
    /// `PointerToRawData`: file offset of the section's raw data.
    pub(crate) pointer_to_raw_data: u32,
}

/// A strictly bounds-checked PE32/PE32+ image over borrowed bytes.
///
/// The parser never allocates from untrusted values, never clamps a
/// bogus range and never panics: every refusal comes back as an error
/// naming the field, and the audit turns it into one
/// `unparsable-efi` finding.
#[derive(Debug)]
pub(crate) struct PeImage<'a> {
    /// The whole file bytes.
    bytes: &'a [u8],
    /// COFF `Machine` (e.g. `0x8664`); picks the DBX resource.
    machine: u16,
    /// Section table, at most [`MAX_SECTIONS`] entries.
    sections: Vec<PeSection>,
    /// File offset of the 4-byte `CheckSum` field (optional header + 64).
    checksum_offset: usize,
    /// File offset of the 8-byte security data-directory entry (index 4).
    security_dir_offset: usize,
    /// Security directory `VirtualAddress` (a *file* offset for the
    /// certificate table, per the PE/COFF spec special case) and `Size`.
    security_dir_va: u64,
    security_dir_size: u64,
    /// `SizeOfHeaders`, refused at hash time when it overruns the file.
    size_of_headers: u64,
}

impl<'a> PeImage<'a> {
    /// Parse `bytes` as a PE32 or PE32+ image, refusing anything the
    /// Authenticode hash or the `.sbat` scan cannot trust.
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self> {
        let invalid = |reason: String| crate::error::CoreError::invalid(reason);
        // DOS header: `MZ` at 0, e_lfanew (u32 LE) at 0x3C. The file
        // must hold at least the header window and the PE signature
        // plus a minimal COFF header at e_lfanew (24 bytes).
        if bytes.len() < 0x40 || bytes.first() != Some(&b'M') || bytes.get(1) != Some(&b'Z') {
            return Err(invalid(
                "not a PE image: missing the MZ signature".to_string(),
            ));
        }
        let Some(e_lfanew) = u32_at(bytes, 0x3C) else {
            return Err(invalid("not a PE image: no e_lfanew field".to_string()));
        };
        let e_lfanew = e_lfanew as usize;
        if e_lfanew.checked_add(24).is_none_or(|end| end > bytes.len()) {
            return Err(invalid(format!(
                "not a PE image: e_lfanew {e_lfanew} lands past the end of the file"
            )));
        }
        if bytes.get(e_lfanew..e_lfanew + 4) != Some(&b"PE\0\0"[..]) {
            return Err(invalid(
                "not a PE image: missing the PE\\0\\0 signature".to_string(),
            ));
        }
        // COFF header (20 bytes at e_lfanew + 4).
        let coff = e_lfanew + 4;
        let machine = u16_at(bytes, coff)
            .ok_or_else(|| invalid("PE truncated in the COFF header".to_string()))?;
        let number_of_sections = u16_at(bytes, coff + 2)
            .ok_or_else(|| invalid("PE truncated in the COFF header".to_string()))?;
        if number_of_sections as usize > MAX_SECTIONS {
            return Err(invalid(format!(
                "PE has {number_of_sections} sections, over the {MAX_SECTIONS} section cap"
            )));
        }
        let size_of_optional_header = u16_at(bytes, coff + 16)
            .ok_or_else(|| invalid("PE truncated in the COFF header".to_string()))?
            as usize;
        // Real optional headers are 224 (PE32) / 240 (PE32+) bytes;
        // anything below the data-directory floor or absurdly large is
        // hostile input.
        if !(96..=512).contains(&size_of_optional_header) {
            return Err(invalid(format!(
                "PE optional header size {size_of_optional_header} is outside the 96..=512 window"
            )));
        }
        // Optional header. Both flavours share the offsets the audit
        // needs up to the data directories; only the directory base
        // differs (96 for PE32, 112 for PE32+).
        let opt = coff + 20;
        if opt
            .checked_add(size_of_optional_header)
            .is_none_or(|end| end > bytes.len())
        {
            return Err(invalid("PE optional header overruns the file".to_string()));
        }
        let magic = u16_at(bytes, opt)
            .ok_or_else(|| invalid("PE truncated in the optional header".to_string()))?;
        let dir_base = match magic {
            0x10b => opt + 96,  // PE32
            0x20b => opt + 112, // PE32+
            _ => {
                return Err(invalid(format!(
                    "PE optional header magic {magic:#06x} is neither PE32 nor PE32+"
                )));
            }
        };
        let checksum_offset = opt + 64;
        let security_dir_offset = dir_base + 4 * 8; // data-directory index 4
        if security_dir_offset
            .checked_add(8)
            .is_none_or(|end| end > opt + size_of_optional_header)
        {
            return Err(invalid(
                "PE security data-directory entry runs outside the optional header".to_string(),
            ));
        }
        let security_dir_va = u32_at(bytes, security_dir_offset)
            .ok_or_else(|| invalid("PE truncated in the security data directory".to_string()))?
            as u64;
        let security_dir_size = u32_at(bytes, security_dir_offset + 4)
            .ok_or_else(|| invalid("PE truncated in the security data directory".to_string()))?
            as u64;
        let size_of_headers = u32_at(bytes, opt + 60)
            .ok_or_else(|| invalid("PE truncated in the optional header".to_string()))?
            as u64;
        // Section table: 40-byte entries right after the optional
        // header. The whole table must fit the file; each section's raw
        // range must too (refuse, never clamp).
        let table = opt + size_of_optional_header;
        let table_end = table
            .checked_add(
                40usize
                    .checked_mul(number_of_sections as usize)
                    .ok_or_else(|| {
                        invalid("PE section table size overflows the byte arithmetic".to_string())
                    })?,
            )
            .ok_or_else(|| {
                invalid("PE section table size overflows the byte arithmetic".to_string())
            })?;
        if table_end > bytes.len() {
            return Err(invalid(format!(
                "PE section table ends at {table_end}, past the {} byte file",
                bytes.len()
            )));
        }
        let mut sections = Vec::new();
        for index in 0..number_of_sections as usize {
            let at = table + index * 40;
            let raw_name = bytes
                .get(
                    at..at.checked_add(8).ok_or_else(|| {
                        invalid("PE section name overflows the byte arithmetic".to_string())
                    })?,
                )
                .ok_or_else(|| invalid("PE section table overruns the file".to_string()))?;
            let name_len = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            let name = String::from_utf8_lossy(&raw_name[..name_len]).into_owned();
            let size_of_raw_data = u32_at(bytes, at + 16)
                .ok_or_else(|| invalid(format!("PE truncated in section '{name}' header")))?;
            let pointer_to_raw_data = u32_at(bytes, at + 20)
                .ok_or_else(|| invalid(format!("PE truncated in section '{name}' header")))?;
            let end = u64::from(pointer_to_raw_data).checked_add(u64::from(size_of_raw_data));
            if end.is_none_or(|end| end > bytes.len() as u64) {
                return Err(invalid(format!(
                    "PE section '{name}' raw range ({} bytes at {}) overruns the file",
                    size_of_raw_data, pointer_to_raw_data
                )));
            }
            sections.push(PeSection {
                name,
                size_of_raw_data,
                pointer_to_raw_data,
            });
        }
        Ok(Self {
            bytes,
            machine,
            sections,
            checksum_offset,
            security_dir_offset,
            security_dir_va,
            security_dir_size,
            size_of_headers,
        })
    }

    /// COFF `Machine` of the image (e.g. `0x14c`, `0x8664`).
    pub(crate) fn machine(&self) -> u16 {
        self.machine
    }

    /// The section named `name` (ASCII case-insensitive), if present.
    pub(crate) fn find_section(&self, name: &str) -> Option<&PeSection> {
        self.sections
            .iter()
            .find(|section| section.name.eq_ignore_ascii_case(name))
    }

    /// The raw file bytes of `section` (its validated range).
    pub(crate) fn section_bytes(&self, section: &PeSection) -> &'a [u8] {
        let start = section.pointer_to_raw_data as usize;
        let len = section.size_of_raw_data as usize;
        self.bytes
            .get(start..start.checked_add(len).unwrap_or(self.bytes.len()))
            .unwrap_or(&[])
    }

    /// The Authenticode SHA-256 image hash per Microsoft's PE Authenticode
    /// specification:
    ///
    /// 1. Headers `[0..SizeOfHeaders]`, skipping the 4-byte `CheckSum` and
    ///    the 8-byte `IMAGE_DIRECTORY_ENTRY_SECURITY` entry.
    /// 2. All sections with `SizeOfRawData > 0`, sorted ascending by
    ///    `PointerToRawData` (refusing overlapping or out-of-bounds ranges),
    ///    accumulating `sum_of_bytes_hashed`.
    /// 3. Trailing extra data in `[sum_of_bytes_hashed .. file_len - cert_size]`,
    ///    excluding the trailing certificate table cleanly.
    pub(crate) fn authenticode_sha256(&self) -> Result<[u8; 32]> {
        let invalid = |reason: String| crate::error::CoreError::invalid(reason);
        let len = self.bytes.len();
        let size_of_headers = usize::try_from(self.size_of_headers).map_err(|_| {
            invalid("PE SizeOfHeaders does not fit this machine's address space".to_string())
        })?;
        if size_of_headers > len {
            return Err(invalid(format!(
                "PE SizeOfHeaders {size_of_headers} overruns the {len} byte file"
            )));
        }
        // Both excluded header windows must sit inside [0..SizeOfHeaders],
        // with CheckSum strictly before IMAGE_DIRECTORY_ENTRY_SECURITY.
        let checksum_end = self.checksum_offset + 4;
        let secdir_end = self.security_dir_offset + 8;
        if checksum_end > self.security_dir_offset || secdir_end > size_of_headers {
            return Err(invalid(format!(
                "PE header exclusion windows overrun SizeOfHeaders {size_of_headers}"
            )));
        }

        // The certificate table is excluded when present and must sit at the
        // tail of the file so [sum_of_bytes_hashed .. file_len - cert_size]
        // cleanly omits it.
        let cert_size = if self.security_dir_size != 0 {
            let start = usize::try_from(self.security_dir_va).map_err(|_| {
                invalid("PE certificate table offset is not addressable".to_string())
            })?;
            let size = usize::try_from(self.security_dir_size).map_err(|_| {
                invalid(
                    "PE certificate table size does not fit this machine's address space"
                        .to_string(),
                )
            })?;
            let end = start.checked_add(size).ok_or_else(|| {
                invalid("PE certificate table range overflows the byte arithmetic".to_string())
            })?;
            if end > len {
                return Err(invalid(format!(
                    "PE certificate table ({} bytes at {start}) overruns the {len} byte file",
                    self.security_dir_size
                )));
            }
            if end != len {
                return Err(invalid(format!(
                    "PE certificate table ({} bytes at {start}) does not end at EOF ({len}): refusing an ambiguous exclusion",
                    self.security_dir_size
                )));
            }
            if start < size_of_headers {
                return Err(invalid(
                    "PE certificate table overlaps the PE headers: refusing an ambiguous exclusion"
                        .to_string(),
                ));
            }
            size
        } else {
            0
        };
        let hash_end = len - cert_size;

        // a) Hash headers [0..SizeOfHeaders] skipping CheckSum and
        // IMAGE_DIRECTORY_ENTRY_SECURITY.
        let mut hasher = Sha256::new();
        hasher.update(&self.bytes[..self.checksum_offset]);
        hasher.update(&self.bytes[checksum_end..self.security_dir_offset]);
        hasher.update(&self.bytes[secdir_end..size_of_headers]);
        let mut sum_of_bytes_hashed = size_of_headers;

        // b) Hash all sections with SizeOfRawData > 0 sorted ascending by
        // PointerToRawData, rejecting overlapping or out-of-bounds ranges.
        let mut sections: Vec<(usize, usize, &str)> = self
            .sections
            .iter()
            .filter(|section| section.size_of_raw_data > 0)
            .map(|section| {
                (
                    section.pointer_to_raw_data as usize,
                    section.size_of_raw_data as usize,
                    section.name.as_str(),
                )
            })
            .collect();
        sections.sort_by_key(|&(ptr, _, _)| ptr);

        let mut prev_end = size_of_headers;
        for (ptr, size, name) in sections {
            let end = ptr.checked_add(size).ok_or_else(|| {
                invalid(format!(
                    "PE section '{name}' raw range overflows the byte arithmetic"
                ))
            })?;
            if end > hash_end {
                return Err(invalid(format!(
                    "PE section '{name}' ({size} bytes at {ptr}) overlaps the certificate table or overruns the hashable image end ({hash_end})"
                )));
            }
            if ptr < prev_end {
                return Err(invalid(format!(
                    "PE section '{name}' at {ptr} overlaps headers or an earlier section ending at {prev_end}"
                )));
            }
            hasher.update(&self.bytes[ptr..end]);
            prev_end = end;
            sum_of_bytes_hashed = sum_of_bytes_hashed.checked_add(size).ok_or_else(|| {
                invalid("PE Authenticode hashed byte count overflows".to_string())
            })?;
        }

        // c) Hash trailing extra data in [sum_of_bytes_hashed .. file_len - cert_size].
        if hash_end > sum_of_bytes_hashed {
            hasher.update(&self.bytes[sum_of_bytes_hashed..hash_end]);
        }

        Ok(hasher.finalize().into())
    }
}

// ---------------------------------------------------------------------------
// .sbat parsing and the minimum-version floor
// ---------------------------------------------------------------------------

/// The SBAT minimum-version floor, exactly as the Rufus 4.16 decompiled
/// analysis pins it (`TECHNICAL.md` §S40). Keys are lowercase component
/// names; a `.sbat` row for any of them below the required version is a
/// `sbat-below-minimum` finding.
fn sbat_floor(component_lower: &str) -> Option<u64> {
    match component_lower {
        "sbat" => Some(2_025_051_000),
        "shim" => Some(4),
        "grub" => Some(5),
        "grub.proxmox" => Some(2),
        "bootmgrsecurityversionnumber" => Some(0xB_0000),
        _ => None,
    }
}

/// Parse one `.sbat` version field: decimal, or `0x`-prefixed hex, as u64.
fn sbat_version(field: &str) -> Option<u64> {
    let field = field.trim();
    if let Some(hex) = field.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else {
        field.parse::<u64>().ok()
    }
}

/// The `(component, version)` rows of a `.sbat` payload. Malformed rows
/// are skipped (never fail the file); extra CSV fields are ignored.
///
/// The `sbat` row is special: it reads `sbat,<generation>,<date>` and
/// the compared version is the *date* in the third field (the shim SBAT
/// convention — the generation is always 1), while every other component
/// compares its own second field. A `sbat` row without a parsable date
/// is skipped.
fn sbat_rows(content: &str) -> Vec<(String, u64)> {
    let mut rows = Vec::new();
    for line in content.lines() {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(',');
        let Some(component) = fields.next() else {
            continue;
        };
        let component = component.trim();
        if component.is_empty() {
            continue;
        }
        // At most 6 fields are kept: anything past them is ignored.
        let fields: Vec<&str> = fields.by_ref().take(5).collect();
        let version = if component.eq_ignore_ascii_case("sbat") {
            fields.get(1).and_then(|field| sbat_version(field))
        } else {
            fields.first().and_then(|field| sbat_version(field))
        };
        let Some(version) = version else {
            continue;
        };
        rows.push((component.to_string(), version));
    }
    rows
}

/// Scan a parsed PE's `.sbat` section against the floor table, pushing
/// one finding per floor component whose version is below the minimum.
/// An absent `.sbat` is not a finding; an oversized one is unparsable.
fn audit_sbat(path: &str, pe: &PeImage, findings: &mut Vec<SecureBootFinding>) {
    let Some(section) = pe.find_section(".sbat") else {
        return;
    };
    let content = pe.section_bytes(section);
    if content.len() > MAX_SBAT_BYTES {
        findings.push(unparsable(
            path,
            format!(
                "'.sbat' section is {} bytes, over the {MAX_SBAT_BYTES} byte cap",
                content.len()
            ),
        ));
        return;
    }
    let text = String::from_utf8_lossy(content);
    for (component, version) in sbat_rows(&text) {
        let lower = component.to_ascii_lowercase();
        if let Some(required) = sbat_floor(&lower)
            && version < required
        {
            findings.push(SecureBootFinding {
                code: "sbat-below-minimum".to_string(),
                path: path.to_string(),
                detail: format!(
                    "SBAT component '{component}' version {version} is below the required {required}"
                ),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// DBX parsing (the pinned RCDATA_701..704 resources)
// ---------------------------------------------------------------------------

/// `EFI_CERT_SHA256_GUID`, the mixed-endian byte encoding of
/// `C1C41626-504C-4092-ACA9-41F936934328`: the only signature-list type
/// this parser keeps (the DBX hash entries are 32-byte image hashes).
const EFI_CERT_SHA256_GUID: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];

/// Parse a DBX update blob (the pinned `RCDATA_701..704.bin` bytes) into
/// its SHA-256 image hashes.
///
/// Layout, as verified against the pinned payloads: an
/// `EFI_VARIABLE_AUTHENTICATION_2` header — a 16-byte `EFI_TIME`, then a
/// `WIN_CERTIFICATE_UEFI_GUID` (`dwLength` u32 LE at offset 16, the
/// length of that certificate including its own 8-byte header, then
/// `wRevision`/`wCertificateType` and a 16-byte `CertType` GUID carrying
/// the PKCS#7 signature) — followed by the variable payload: one or more
/// `EFI_SIGNATURE_LIST`s. Each list is a 16-byte `SignatureType` GUID,
/// `SignatureListSize`/`SignatureHeaderSize`/`SignatureSize` u32s, the
/// header bytes, then `SignatureSize`-strided entries of
/// `EFI_SIGNATURE_DATA` (a 16-byte owner GUID plus the data).
///
/// Only `EFI_CERT_SHA256_GUID` lists are kept, and only each entry's
/// 32-byte hash (the owner GUID is dropped). Strict bounds: a list that
/// overruns the payload, a zero-size list, a `SignatureSize` under 16 or
/// one that does not divide the list body, a SHA-256 entry without a
/// full 32-byte hash, and a `dwLength` running past the file all refuse
/// with [`crate::CoreError::InvalidInput`]; no input panics.
pub(crate) fn parse_dbx(bytes: &[u8]) -> Result<Vec<[u8; 32]>> {
    const WIN_CERT_HEADER_BYTES: u64 = 8; // dwLength + wRevision + wCertificateType
    let invalid = |reason: String| crate::error::CoreError::invalid(reason);
    let Some(dw_length) = u32_at(bytes, 16) else {
        return Err(invalid(
            "DBX blob is shorter than the EFI_VARIABLE_AUTHENTICATION_2 header".to_string(),
        ));
    };
    let dw_length = u64::from(dw_length);
    if dw_length < WIN_CERT_HEADER_BYTES + 16 {
        return Err(invalid(format!(
            "DBX blob dwLength {dw_length} is too small for the WIN_CERTIFICATE_UEFI_GUID header"
        )));
    }
    // `dwLength` includes its own 8-byte WIN_CERTIFICATE header: the
    // authenticated part (signature) ends at 16 + dwLength, and the
    // EFI_SIGNATURE_LIST payload follows it.
    let header_end = 16u64
        .checked_add(dw_length)
        .ok_or_else(|| invalid("DBX blob dwLength overflows the byte arithmetic".to_string()))?;
    if header_end > bytes.len() as u64 {
        return Err(invalid(format!(
            "DBX blob dwLength {dw_length} runs past the {} byte file",
            bytes.len()
        )));
    }
    let lists = bytes.get(header_end as usize..).unwrap_or(&[]);
    let mut hashes = Vec::new();
    let mut at = 0usize;
    while at < lists.len() {
        let Some(list_bytes) = lists.get(
            at..at.checked_add(28).ok_or_else(|| {
                invalid("DBX signature list header overflows the byte arithmetic".to_string())
            })?,
        ) else {
            return Err(invalid(
                "DBX signature list header is truncated".to_string(),
            ));
        };
        let sig_type: [u8; 16] = list_bytes[..16]
            .try_into()
            .map_err(|_| invalid("DBX signature list header is truncated".to_string()))?;
        let list_size = u32::from_le_bytes([
            list_bytes[16],
            list_bytes[17],
            list_bytes[18],
            list_bytes[19],
        ]) as usize;
        let header_size = u32::from_le_bytes([
            list_bytes[20],
            list_bytes[21],
            list_bytes[22],
            list_bytes[23],
        ]) as usize;
        let signature_size = u32::from_le_bytes([
            list_bytes[24],
            list_bytes[25],
            list_bytes[26],
            list_bytes[27],
        ]) as usize;
        // A zero-size list would never advance the walk: refuse rather
        // than loop.
        if list_size == 0 {
            return Err(invalid("DBX signature list has zero size".to_string()));
        }
        if at
            .checked_add(list_size)
            .is_none_or(|end| end > lists.len())
        {
            return Err(invalid(format!(
                "DBX signature list of {list_size} bytes overruns the payload"
            )));
        }
        let fixed = 28usize.checked_add(header_size).ok_or_else(|| {
            invalid("DBX signature list size overflows the byte arithmetic".to_string())
        })?;
        if list_size < fixed {
            return Err(invalid(format!(
                "DBX signature list size {list_size} is smaller than its {fixed} byte header"
            )));
        }
        if signature_size < 16 {
            return Err(invalid(format!(
                "DBX signature size {signature_size} is too small for the 16-byte owner GUID"
            )));
        }
        let body = list_size - fixed;
        if !body.is_multiple_of(signature_size) {
            return Err(invalid(format!(
                "DBX signature size {signature_size} does not divide the {body} byte list body"
            )));
        }
        if sig_type == EFI_CERT_SHA256_GUID {
            if signature_size < 16 + 32 {
                return Err(invalid(format!(
                    "DBX SHA-256 signature size {signature_size} is too small for a 32-byte hash"
                )));
            }
            for index in 0..body / signature_size {
                let entry = at + fixed + index * signature_size;
                let hash: [u8; 32] = lists[entry + 16..entry + 48]
                    .try_into()
                    .map_err(|_| invalid("DBX signature entry is truncated".to_string()))?;
                hashes.push(hash);
            }
        }
        at += list_size;
    }
    Ok(hashes)
}

/// The per-run DBX database: the four pinned per-architecture update
/// payloads, parsed into hash sets.
///
/// Built once per [`audit`] run. If any of the four payloads is missing
/// or refuses to parse, [`DbxDatabase::load`] returns `None` and DBX
/// matching is silently disabled for the run — a documented deliberate
/// rule so test environments without `assets/` (and installs whose
/// payload tree is damaged) analyse images without DBX findings instead
/// of failing or emitting spurious warnings.
pub(crate) struct DbxDatabase {
    /// One hash set per loaded resource, in [`Resource`] order.
    sets: Vec<(Resource, HashSet<[u8; 32]>)>,
}

impl DbxDatabase {
    /// Load and parse the four pinned DBX payloads, or `None` when any
    /// of them cannot be loaded or parsed (see the type docs).
    fn load() -> Option<Self> {
        let resources = [
            Resource::DbxI386,
            Resource::DbxX64,
            Resource::DbxArm,
            Resource::DbxArm64,
        ];
        let mut sets = Vec::new();
        for resource in resources {
            let payload = boot::load(resource).ok()?;
            let hashes = parse_dbx(payload.bytes()).ok()?;
            sets.push((resource, hashes.into_iter().collect()));
        }
        Some(Self { sets })
    }

    /// The DBX resource name that revokes `hash` for a PE with COFF
    /// machine `machine`, if any. The mapping is the Rufus one:
    /// `0x14c`→i386, `0x8664`→x64, `0x1c0`→ARM, `0xaa64`→ARM64; any
    /// other machine is checked against the union of all four (a
    /// documented catch-all: an unknown architecture must not skip the
    /// revocation check just because we cannot narrow the database).
    fn revoked_by(&self, machine: u16, hash: &[u8; 32]) -> Option<&'static str> {
        let matches = |resource: &Resource| match machine {
            0x14c => *resource == Resource::DbxI386,
            0x8664 => *resource == Resource::DbxX64,
            0x1c0 => *resource == Resource::DbxArm,
            0xaa64 => *resource == Resource::DbxArm64,
            _ => true,
        };
        self.sets
            .iter()
            .filter(|(resource, _)| matches(resource))
            .find(|(_, set)| set.contains(hash))
            .map(|(resource, _)| resource.file())
    }
}

// ---------------------------------------------------------------------------
// Audit driver
// ---------------------------------------------------------------------------

/// Audit the EFI files of one image.
///
/// `files` yields `(path, size)` pairs from the image's tree index;
/// directories must not be passed (they carry no size). The driver takes
/// at most [`MAX_EFI_FILES`] entries whose path ends in `.efi`
/// (ASCII case-insensitive) and whose size is at most [`MAX_PE_BYTES`],
/// and reads at most [`MAX_PE_BYTES`] bytes in total — whichever cap
/// hits first stops the run. Each selected file is read fully through
/// `read` (offset plus buffer; a short read is refused) and scanned for
/// the SBAT floor and DBX revocations.
///
/// Every parse or read failure becomes one `unparsable-efi` finding with
/// the reason; the analysis never aborts. Findings are ordered by
/// (`path`, `code`) — a stable sort, so same-key findings keep their
/// `.sbat` row order.
pub(crate) fn audit<'a, I>(
    files: I,
    read: impl FnMut(&str, u64, &mut [u8]) -> Result<usize>,
) -> Vec<SecureBootFinding>
where
    I: IntoIterator<Item = (&'a str, u64)>,
{
    let dbx = DbxDatabase::load();
    run_audit(files, read, dbx.as_ref())
}

/// [`audit`] over an injected DBX database, so tests can drive the
/// revocation match without the pinned assets.
fn run_audit<'a, I>(
    files: I,
    mut read: impl FnMut(&str, u64, &mut [u8]) -> Result<usize>,
    dbx: Option<&DbxDatabase>,
) -> Vec<SecureBootFinding>
where
    I: IntoIterator<Item = (&'a str, u64)>,
{
    let mut findings = Vec::new();
    let mut audited = 0usize;
    let mut read_total: u64 = 0;
    for (path, size) in files {
        if !path.to_ascii_lowercase().ends_with(".efi") {
            continue;
        }
        if size > MAX_PE_BYTES {
            continue;
        }
        if audited >= MAX_EFI_FILES || read_total.saturating_add(size) > MAX_PE_BYTES {
            break;
        }
        let len = match usize::try_from(size) {
            Ok(len) => len,
            Err(_) => {
                findings.push(unparsable(
                    path,
                    format!("'{path}' is {size} bytes, which does not fit this machine's memory"),
                ));
                continue;
            }
        };
        let mut bytes: Vec<u8> = Vec::new();
        if bytes.try_reserve(len).is_err() {
            findings.push(unparsable(
                path,
                format!("'{path}' needs {len} bytes, which cannot be buffered"),
            ));
            continue;
        }
        bytes.resize(len, 0);
        match read(path, 0, &mut bytes) {
            Ok(placed) if placed == len => audit_one(path, &bytes, dbx, &mut findings),
            Ok(placed) => findings.push(unparsable(
                path,
                format!("'{path}' read placed only {placed} of {len} bytes: refusing a short read"),
            )),
            Err(error) => {
                findings.push(unparsable(path, format!("'{path}' read refused: {error}")))
            }
        }
        audited += 1;
        read_total += size;
    }
    findings.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.code.cmp(&b.code)));
    findings
}

/// Audit one fully-read EFI file: SBAT floor, then DBX revocation.
fn audit_one(
    path: &str,
    bytes: &[u8],
    dbx: Option<&DbxDatabase>,
    findings: &mut Vec<SecureBootFinding>,
) {
    let pe = match PeImage::parse(bytes) {
        Ok(pe) => pe,
        Err(error) => {
            findings.push(unparsable(path, error));
            return;
        }
    };
    audit_sbat(path, &pe, findings);
    if let Some(dbx) = dbx {
        match pe.authenticode_sha256() {
            Ok(hash) => {
                if let Some(resource) = dbx.revoked_by(pe.machine(), &hash) {
                    findings.push(SecureBootFinding {
                        code: "revoked-dbx".to_string(),
                        path: path.to_string(),
                        detail: format!(
                            "the Authenticode SHA-256 image hash matches the revoked DBX update {resource}"
                        ),
                    });
                }
            }
            Err(error) => {
                findings.push(unparsable(path, format!("'{path}' hash refused: {error}")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `assets/resources/` next to the workspace root, without going
    /// through asset-dir resolution (the same pattern as `boot/mod.rs`).
    fn resources_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../assets/resources"
        ))
    }

    /// Build a minimal synthetic PE32+ image: DOS header, PE signature,
    /// COFF header with `machine`, a 240-byte optional header, and the
    /// named sections appended in file order. Only the fields the parser
    /// reads are set; everything else stays zero.
    fn synthetic_pe(machine: u16, sections: &[(&str, &[u8])]) -> Vec<u8> {
        let optional_size = 240usize; // PE32+ with the full data-directory table
        // DOS header: MZ at 0, e_lfanew = 0x40 at 0x3C.
        let mut out = vec![0u8; 0x40];
        out[..2].copy_from_slice(b"MZ");
        out[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        // PE signature.
        out.extend_from_slice(b"PE\0\0");
        // COFF header.
        out.extend_from_slice(&machine.to_le_bytes());
        out.extend_from_slice(&(sections.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
        out.extend_from_slice(&0u32.to_le_bytes()); // PointerToSymbolTable
        out.extend_from_slice(&0u32.to_le_bytes()); // NumberOfSymbols
        out.extend_from_slice(&(optional_size as u16).to_le_bytes());
        out.extend_from_slice(&0x22u16.to_le_bytes()); // Characteristics
        // Optional header (PE32+): magic, SizeOfHeaders, CheckSum, and a
        // zeroed security data-directory entry (index 4).
        let opt = out.len();
        out.extend(std::iter::repeat_n(0u8, optional_size));
        out[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        let security_entry = opt + 112 + 32;
        out[security_entry..security_entry + 8].copy_from_slice(&0u64.to_le_bytes());
        // Section table, then each section's raw data.
        let table = out.len();
        out.extend(std::iter::repeat_n(0u8, sections.len() * 40));
        let size_of_headers = out.len();
        out[opt + 60..opt + 64].copy_from_slice(&(size_of_headers as u32).to_le_bytes());
        for (index, (name, content)) in sections.iter().enumerate() {
            let at = table + index * 40;
            let mut name_bytes = [0u8; 8];
            name_bytes[..name.len()].copy_from_slice(name.as_bytes());
            out[at..at + 8].copy_from_slice(&name_bytes);
            let start = out.len() as u32;
            out.extend_from_slice(content);
            out[at + 16..at + 20].copy_from_slice(&(content.len() as u32).to_le_bytes());
            out[at + 20..at + 24].copy_from_slice(&start.to_le_bytes());
        }
        out
    }

    /// Overwrite the 4-byte `CheckSum` field of a synthetic PE.
    fn with_checksum(mut pe: Vec<u8>, checksum: u32) -> Vec<u8> {
        // opt header at 0x40+4+20 = 0x58; CheckSum at 0x58 + 64.
        let at = 0x58 + 64;
        pe[at..at + 4].copy_from_slice(&checksum.to_le_bytes());
        pe
    }

    /// Set the security data-directory entry of a synthetic PE.
    fn with_security_entry(mut pe: Vec<u8>, va: u32, size: u32) -> Vec<u8> {
        // opt header at 0x58 (PE32+, 240 bytes); security entry at
        // 0x58 + 112 + 32.
        let at = 0x58 + 112 + 32;
        pe[at..at + 4].copy_from_slice(&va.to_le_bytes());
        pe[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        pe
    }

    /// Build a synthetic DBX blob: an `EFI_VARIABLE_AUTHENTICATION_2`
    /// header (zeroed EFI_TIME, a stub WIN_CERTIFICATE_UEFI_GUID whose
    /// `dwLength` covers a 16-byte GUID plus a minimal DER SEQUENCE) and
    /// the signature list of `guid` carrying `hashes`.
    fn synthetic_dbx(guid: &[u8; 16], hashes: &[[u8; 32]]) -> Vec<u8> {
        // One EFI_SIGNATURE_LIST: fixed 28-byte header, no list header,
        // 48-byte entries (16-byte owner GUID + the 32-byte hash).
        let mut list = guid.to_vec();
        list.extend_from_slice(&((28 + hashes.len() * 48) as u32).to_le_bytes());
        list.extend_from_slice(&0u32.to_le_bytes()); // SignatureHeaderSize
        list.extend_from_slice(&48u32.to_le_bytes()); // SignatureSize
        for hash in hashes {
            list.extend_from_slice(&[0u8; 16]); // SignatureOwner
            list.extend_from_slice(hash);
        }
        // The PKCS#7 stub inside the WIN_CERTIFICATE_UEFI_GUID: a DER
        // SEQUENCE holding a couple of filler bytes (the parser never
        // looks inside it).
        let der = [0x30, 0x03, 0x02, 0x01, 0x01];
        // EFI_VARIABLE_AUTHENTICATION_2.
        let mut out = vec![0u8; 16]; // EFI_TIME
        let cert_len = (8 + 16 + der.len()) as u32;
        out.extend_from_slice(&cert_len.to_le_bytes()); // dwLength
        out.extend_from_slice(&0x0200u16.to_le_bytes()); // wRevision
        out.extend_from_slice(&0x0EF1u16.to_le_bytes()); // WIN_CERT_TYPE_EFI_GUID
        out.extend_from_slice(&[
            0x9d, 0xaf, 0xd2, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56,
            0x65, 0xa7,
        ]); // PKCS7 GUID
        out.extend_from_slice(&der);
        out.extend_from_slice(&list);
        out
    }

    /// The SHA-256 list GUID (the type the parser keeps).
    fn sha256_guid() -> [u8; 16] {
        EFI_CERT_SHA256_GUID
    }

    /// The real `EFI_CERT_SHA1_GUID` (826CA512-CF10-4AC9-B187-BE01496631BD).
    fn sha1_guid() -> [u8; 16] {
        [
            0x12, 0xa5, 0x6c, 0x82, 0x10, 0xcf, 0xc9, 0x4a, 0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66,
            0x31, 0xbd,
        ]
    }

    /// A test [`DbxDatabase`] over one parsed synthetic blob, attributed
    /// to the x64 resource.
    fn database_from(blob: &[u8]) -> DbxDatabase {
        let hashes = parse_dbx(blob).expect("the synthetic DBX parses");
        DbxDatabase {
            sets: vec![(Resource::DbxX64, hashes.into_iter().collect())],
        }
    }

    /// A read closure over `files` (path → bytes), counting calls.
    fn file_reader<'a>(
        files: &'a [(&'a str, &'a [u8])],
        reads: &'a mut usize,
    ) -> impl FnMut(&str, u64, &mut [u8]) -> Result<usize> + 'a {
        move |path: &str, offset: u64, buf: &mut [u8]| {
            *reads += 1;
            let bytes = files
                .iter()
                .find(|(name, _)| *name == path)
                .map(|(_, bytes)| *bytes)
                .ok_or_else(|| crate::error::CoreError::invalid("no such file"))?;
            let start = offset as usize;
            let window = bytes
                .get(start..start + buf.len())
                .ok_or_else(|| crate::error::CoreError::invalid("short read"))?;
            buf.copy_from_slice(window);
            Ok(buf.len())
        }
    }

    #[test]
    fn compliant_sbat_yields_no_findings() {
        let sbat = "sbat,1,2025051000\nshim,4\ngrub,5\nBOOTMGRSECURITYVERSIONNUMBER,0xB0000\n";
        let pe = synthetic_pe(0x8664, &[(".sbat", sbat.as_bytes())]);
        let findings = run_audit(
            [("/efi/boot/bootx64.efi", pe.len() as u64)],
            file_reader(&[("/efi/boot/bootx64.efi", &pe)], &mut 0),
            None,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn revoked_sbat_names_component_found_and_required() {
        let sbat = "sbat,1,2025051000\ngrub,4\nBOOTMGRSECURITYVERSIONNUMBER,0x70000\n";
        let pe = synthetic_pe(0x8664, &[(".sbat", sbat.as_bytes())]);
        let path = "/efi/boot/bootx64.efi";
        let findings = run_audit(
            [(path, pe.len() as u64)],
            file_reader(&[("/efi/boot/bootx64.efi", &pe)], &mut 0),
            None,
        );
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|finding| finding.code == "sbat-below-minimum" && finding.path == path)
        );
        let grub = findings
            .iter()
            .find(|finding| finding.detail.contains("grub"))
            .expect("a grub finding");
        assert!(grub.detail.contains("4"), "{:?}", grub.detail);
        assert!(grub.detail.contains("5"), "{:?}", grub.detail);
        let bootmgr = findings
            .iter()
            .find(|finding| finding.detail.contains("BOOTMGRSECURITYVERSIONNUMBER"))
            .expect("a bootmgr finding");
        assert!(bootmgr.detail.contains("458752"), "{:?}", bootmgr.detail);
        assert!(bootmgr.detail.contains("720896"), "{:?}", bootmgr.detail);
    }

    #[test]
    fn hex_and_decimal_versions_and_uppercase_names_both_accepted() {
        // Hex and decimal spell out the same versions; a differently
        // cased component name still matches the floor.
        let sbat = "GRUB,0x5\nshim,4\n";
        let pe = synthetic_pe(0x8664, &[(".sbat", sbat.as_bytes())]);
        let findings = run_audit(
            [("/efi/boot/bootx64.efi", pe.len() as u64)],
            file_reader(&[("/efi/boot/bootx64.efi", &pe)], &mut 0),
            None,
        );
        assert!(findings.is_empty(), "{findings:?}");
        // And one below the floor still fires in hex.
        let sbat = "GRUB,0x4\n";
        let pe = synthetic_pe(0x8664, &[(".sbat", sbat.as_bytes())]);
        let findings = run_audit(
            [
                ("/efi/boot/bootx64.efi", pe.len() as u64),
                ("/other.txt", 4),
            ],
            file_reader(
                &[
                    ("/efi/boot/bootx64.efi", &pe),
                    ("/other.txt", b"text".as_slice()),
                ],
                &mut 0,
            ),
            None,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].detail.contains("GRUB"),
            "{:?}",
            findings[0].detail
        );
    }

    #[test]
    fn malformed_sbat_rows_are_skipped_not_fatal() {
        // A malformed row, an unknown component, and a valid row below
        // the floor: only the valid offender is a finding.
        let sbat = "garbage-row-no-version\nnotinthefloor,1\ngrub,3\n";
        let pe = synthetic_pe(0x8664, &[(".sbat", sbat.as_bytes())]);
        let findings = run_audit(
            [("/efi/boot/bootx64.efi", pe.len() as u64)],
            file_reader(&[("/efi/boot/bootx64.efi", &pe)], &mut 0),
            None,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].detail.contains("grub"),
            "{:?}",
            findings[0].detail
        );
    }

    #[test]
    fn a_pe_without_sbat_is_not_a_finding() {
        let pe = synthetic_pe(0x8664, &[(".text", b"code")]);
        let findings = run_audit(
            [("/efi/boot/bootx64.efi", pe.len() as u64)],
            file_reader(&[("/efi/boot/bootx64.efi", &pe)], &mut 0),
            None,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn broken_pe_headers_yield_unparsable_without_panicking() {
        // e_lfanew past the end of the file.
        let mut pe = synthetic_pe(0x8664, &[]);
        let past_end = (pe.len() + 100) as u32;
        pe[0x3C..0x40].copy_from_slice(&past_end.to_le_bytes());
        let findings = run_audit(
            [("/a.efi", pe.len() as u64)],
            file_reader(&[("/a.efi", &pe)], &mut 0),
            None,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "unparsable-efi", "{:?}", findings[0]);

        // NumberOfSections 65 (over the 64 cap).
        let mut pe = synthetic_pe(0x8664, &[]);
        let coff = 0x44;
        pe[coff + 2..coff + 4].copy_from_slice(&65u16.to_le_bytes());
        let findings = run_audit(
            [("/a.efi", pe.len() as u64)],
            file_reader(&[("/a.efi", &pe)], &mut 0),
            None,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].detail.contains("sections"), "{:?}", findings[0]);

        // Section table overruns the file: claim two sections, truncate
        // the file in the middle of the table.
        let mut pe = synthetic_pe(0x8664, &[(".a", b"x"), (".b", b"y")]);
        pe.truncate(0x58 + 240 + 20);
        let findings = run_audit(
            [("/a.efi", pe.len() as u64)],
            file_reader(&[("/a.efi", &pe)], &mut 0),
            None,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "unparsable-efi", "{:?}", findings[0]);

        // A `.sbat` over the 1 MiB cap.
        let big = vec![b'a'; MAX_SBAT_BYTES + 1];
        let pe = synthetic_pe(0x8664, &[(".sbat", &big)]);
        let findings = run_audit(
            [("/a.efi", pe.len() as u64)],
            file_reader(&[("/a.efi", &pe)], &mut 0),
            None,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "unparsable-efi", "{:?}", findings[0]);

        // No panic on any truncation of a valid image: every prefix is
        // either unparsable or absent, never a crash.
        let pe = synthetic_pe(0x8664, &[(".sbat", b"grub,5\n"), (".text", b"code")]);
        for cut in (0..pe.len()).step_by(7) {
            let prefix = &pe[..cut];
            let findings = run_audit(
                [("/a.efi", prefix.len() as u64)],
                file_reader(&[("/a.efi", prefix)], &mut 0),
                None,
            );
            assert!(findings.len() <= 1, "cut {cut}: {findings:?}");
        }
    }

    #[test]
    fn authenticode_hash_matches_and_a_revoked_dbx_blob_flags_the_image() {
        let pe = with_checksum(
            with_security_entry(synthetic_pe(0x8664, &[(".text", b"code")]), 0, 0),
            0x1234_5678,
        );
        let parsed = PeImage::parse(&pe).expect("the synthetic PE parses");
        let hash = parsed.authenticode_sha256().expect("the image hashes");
        let blob = synthetic_dbx(&sha256_guid(), &[hash]);
        let dbx = database_from(&blob);
        let findings = run_audit(
            [("/efi/boot/bootx64.efi", pe.len() as u64)],
            file_reader(&[("/efi/boot/bootx64.efi", &pe)], &mut 0),
            Some(&dbx),
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].code, "revoked-dbx", "{:?}", findings[0]);
        assert_eq!(
            findings[0].path, "/efi/boot/bootx64.efi",
            "{:?}",
            findings[0]
        );
        assert!(
            findings[0].detail.contains(Resource::DbxX64.file()),
            "{:?}",
            findings[0].detail
        );

        // An i386 image is checked against the i386 set only: the same
        // hash parked in the x64 resource does not flag it.
        let pe32 = with_checksum(synthetic_pe(0x14c, &[(".text", b"code")]), 0);
        let parsed32 = PeImage::parse(&pe32).expect("the synthetic PE parses");
        let hash32 = parsed32.authenticode_sha256().expect("the image hashes");
        let blob32 = synthetic_dbx(&sha256_guid(), &[hash32]);
        let dbx32 = database_from(&blob32);
        let findings = run_audit(
            [("/efi/boot/bootia32.efi", pe32.len() as u64)],
            file_reader(&[("/efi/boot/bootia32.efi", &pe32)], &mut 0),
            Some(&dbx32),
        );
        assert!(
            findings.is_empty(),
            "the i386 hash is in the x64 set: {findings:?}"
        );
    }

    #[test]
    fn a_sha1_signature_list_is_ignored() {
        let pe = synthetic_pe(0x8664, &[(".text", b"code")]);
        let parsed = PeImage::parse(&pe).expect("the synthetic PE parses");
        let hash = parsed.authenticode_sha256().expect("the image hashes");
        // Same hash, but parked in a SHA-1 list: nothing to keep.
        let blob = synthetic_dbx(&sha1_guid(), &[hash]);
        let dbx = database_from(&blob);
        assert!(
            dbx.sets[0].1.is_empty(),
            "the SHA-1 list must not contribute hashes"
        );
        let findings = run_audit(
            [("/efi/boot/bootx64.efi", pe.len() as u64)],
            file_reader(&[("/efi/boot/bootx64.efi", &pe)], &mut 0),
            Some(&dbx),
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn truncated_dbx_blobs_refuse_without_panicking() {
        let pe = synthetic_pe(0x8664, &[]);
        let hash = PeImage::parse(&pe)
            .and_then(|parsed| parsed.authenticode_sha256())
            .expect("the image hashes");
        let blob = synthetic_dbx(&sha256_guid(), &[hash]);
        // dwLength running past the end of the file.
        let mut inflated = blob.clone();
        let inflated_len = inflated.len() as u32 + 1000;
        inflated[16..20].copy_from_slice(&inflated_len.to_le_bytes());
        assert!(
            parse_dbx(&inflated).is_err(),
            "dwLength past the file refuses"
        );
        // A file shorter than the auth2 header.
        assert!(parse_dbx(&blob[..10]).is_err(), "a 10-byte blob refuses");
        // Corrupt list sizes: zero-size list, and a signature size that
        // does not divide the list body.
        let payload_at = 16 + 24 + 5; // EFI_TIME + WIN_CERT header + GUID + DER stub
        let mut corrupt = blob.clone();
        corrupt[payload_at + 16..payload_at + 20].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse_dbx(&corrupt).is_err(), "a zero-size list refuses");
        let mut corrupt = blob.clone();
        corrupt[payload_at + 24..payload_at + 28].copy_from_slice(&50u32.to_le_bytes());
        assert!(parse_dbx(&corrupt).is_err(), "a non-dividing size refuses");
        // No panic on any truncation.
        for cut in 0..blob.len() {
            let _ = parse_dbx(&blob[..cut]);
        }
    }

    #[test]
    fn authenticode_excludes_checksum_security_entry_and_cert_table() {
        // Changing the CheckSum field or the security data-directory
        // entry must not change the hash; changing any other byte must.
        // The image carries no certificate table, so the mutated entry
        // keeps the range absent (size stays 0).
        let pe = with_security_entry(
            with_checksum(synthetic_pe(0x8664, &[(".text", b"code")]), 0x1234_5678),
            0,
            0,
        );
        let parsed = PeImage::parse(&pe).expect("the PE parses");
        let base = parsed.authenticode_sha256().expect("the image hashes");
        for (what, at) in [("checksum", 0x58 + 64), ("security entry", 0x58 + 112 + 32)] {
            let mut changed = pe.clone();
            changed[at..at + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            let parsed = PeImage::parse(&changed).expect("the mutated PE parses");
            let hash = parsed.authenticode_sha256().expect("the image hashes");
            assert_eq!(hash, base, "the {} bytes are excluded from the hash", what);
        }
        // The certificate table is excluded too: a base image with a
        // 64-byte cert table at 0x1000 hashes the same when a byte
        // inside the table changes, and differently when a byte outside
        // it does.
        let mut with_certs = with_security_entry(
            with_checksum(synthetic_pe(0x8664, &[(".text", b"code")]), 0x1234_5678),
            0x1000,
            64,
        );
        with_certs.resize(0x1000 + 64, 0xEE);
        let parsed = PeImage::parse(&with_certs).expect("the PE parses");
        let cert_base = parsed.authenticode_sha256().expect("the image hashes");
        let mut flipped_in = with_certs.clone();
        let last = flipped_in.len() - 1;
        flipped_in[last] ^= 0xFF;
        let parsed = PeImage::parse(&flipped_in).expect("the mutated PE parses");
        let hash = parsed.authenticode_sha256().expect("the image hashes");
        assert_eq!(hash, cert_base, "bytes inside the cert table are excluded");
        // A non-excluded byte does change the hash.
        let mut flipped_out = with_certs.clone();
        flipped_out[0x200] ^= 0xFF; // hashed file content, outside both windows
        let parsed = PeImage::parse(&flipped_out).expect("the mutated PE parses");
        let hash = parsed.authenticode_sha256().expect("the image hashes");
        assert_ne!(hash, cert_base, "other bytes are hashed");
    }

    #[test]
    fn real_dbx_payloads_parse_to_non_empty_sets() {
        for resource in [
            Resource::DbxI386,
            Resource::DbxX64,
            Resource::DbxArm,
            Resource::DbxArm64,
        ] {
            let payload =
                boot::load_from(&resources_dir(), resource).expect("the pinned DBX loads");
            let hashes = parse_dbx(payload.bytes()).expect("the real DBX parses");
            assert!(
                !hashes.is_empty(),
                "{} carries SHA-256 hashes",
                resource.file()
            );
        }
    }

    #[test]
    fn audit_stops_after_64_files() {
        // 100 synthetic EFI entries: at most 64 are read, and the 65th's
        // SBAT violation must not surface.
        let mut entries: Vec<(String, u64)> = Vec::new();
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        for index in 0..100 {
            let sbat = if index < 70 { "grub,3\n" } else { "grub,5\n" };
            let pe = synthetic_pe(0x8664, &[(".sbat", sbat.as_bytes())]);
            let path = format!("/efi/boot/boot{index}.efi");
            entries.push((path.clone(), pe.len() as u64));
            files.push((path, pe));
        }
        let mut reads = 0usize;
        let refs: Vec<(&str, u64)> = entries
            .iter()
            .map(|(path, size)| (path.as_str(), *size))
            .collect();
        let served: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(path, pe)| (path.as_str(), pe.as_slice()))
            .collect();
        let findings = run_audit(refs, file_reader(&served, &mut reads), None);
        assert_eq!(reads, 64, "the audit reads at most 64 files");
        // The findings must come from the first 64 entries only.
        assert_eq!(findings.len(), 64, "{:?}", findings.len());
        assert!(
            findings
                .iter()
                .all(|finding| !finding.path.contains("boot70.efi")),
            "the 71st entry is never read: {findings:?}"
        );
    }

    #[test]
    fn audit_orders_findings_by_path_then_code() {
        // Two files, both with SBAT violations: the findings are grouped
        // by path in sorted order.
        let first = synthetic_pe(0x8664, &[(".sbat", b"grub,3\n".as_slice())]);
        let second = synthetic_pe(0x14c, &[(".sbat", b"shim,1\n".as_slice())]);
        let mut reads = 0usize;
        let findings = run_audit(
            [
                ("/efi/boot/bootx64.efi", first.len() as u64),
                ("/efi/boot/bootia32.efi", second.len() as u64),
            ],
            file_reader(
                &[
                    ("bootx64.efi", first.as_slice()),
                    ("bootia32.efi", second.as_slice()),
                ],
                &mut reads,
            ),
            None,
        );
        let paths: Vec<&str> = findings
            .iter()
            .map(|finding| finding.path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec!["/efi/boot/bootia32.efi", "/efi/boot/bootx64.efi"]
        );
    }

    #[test]
    fn authenticode_hashes_unsorted_sections_in_ascending_file_offset_order() {
        // Build a two-section PE where section table entry 0 (.data) sits at
        // a higher PointerToRawData than section table entry 1 (.text), plus a
        // zero-size .bss section (PointerToRawData = 0, SizeOfRawData = 0).
        let mut pe = synthetic_pe(
            0x8664,
            &[(".data", b"DDDD"), (".text", b"TTTT"), (".bss", b"")],
        );
        // Table starts at 0x58 + 240 = 0x148; SizeOfHeaders = 0x148 + 3 * 40 = 0x1C0.
        let table = 0x58 + 240;
        let size_of_headers = table + 3 * 40;
        // Swap the raw pointers of .data and .text so .data points past .text,
        // and zero .bss's PointerToRawData.
        let text_ptr = size_of_headers as u32;
        let data_ptr = (size_of_headers + 4) as u32;
        pe[size_of_headers..size_of_headers + 4].copy_from_slice(b"TTTT");
        pe[size_of_headers + 4..size_of_headers + 8].copy_from_slice(b"DDDD");
        // Entry 0 (.data) -> data_ptr
        pe[table + 20..table + 24].copy_from_slice(&data_ptr.to_le_bytes());
        // Entry 1 (.text) -> text_ptr
        pe[table + 40 + 20..table + 40 + 24].copy_from_slice(&text_ptr.to_le_bytes());
        // Entry 2 (.bss) -> 0
        pe[table + 80 + 20..table + 80 + 24].copy_from_slice(&0u32.to_le_bytes());

        let parsed = PeImage::parse(&pe).expect("unsorted PE parses");
        let actual = parsed.authenticode_sha256().expect("hashes cleanly");

        // Compute the spec digest directly: headers (minus checksum/secdir) +
        // .text + .data.
        let checksum_off = 0x58 + 64;
        let secdir_off = 0x58 + 112 + 32;
        let mut expected = Sha256::new();
        expected.update(&pe[..checksum_off]);
        expected.update(&pe[checksum_off + 4..secdir_off]);
        expected.update(&pe[secdir_off + 8..size_of_headers]);
        expected.update(b"TTTT");
        expected.update(b"DDDD");
        let expected: [u8; 32] = expected.finalize().into();

        assert_eq!(actual, expected);
    }

    #[test]
    fn authenticode_handles_header_and_inter_section_gaps_and_trailing_data() {
        // Layout:
        //   [0..size_of_headers] : PE headers (0x198 bytes)
        //   [0x198..0x200]       : header padding gap (0xAA)
        //   [0x200..0x210]       : .text (16 bytes of 0x11)
        //   [0x210..0x240]       : inter-section gap (0xBB)
        //   [0x240..0x250]       : .data (16 bytes of 0x22)
        //   [0x250..0x280]       : trailing overlay data (0xCC)
        //   [0x280..0x2C0]       : certificate table (64 bytes of 0xFF)
        let mut pe = synthetic_pe(0x8664, &[(".text", &[]), (".data", &[])]);
        let table = 0x58 + 240;
        let size_of_headers = table + 2 * 40; // 0x198
        pe.resize(0x2C0, 0);
        // Header gap
        pe[size_of_headers..0x200].fill(0xAA);
        // .text
        pe[0x200..0x210].fill(0x11);
        pe[table + 16..table + 20].copy_from_slice(&16u32.to_le_bytes());
        pe[table + 20..table + 24].copy_from_slice(&0x200u32.to_le_bytes());
        // Inter-section gap
        pe[0x210..0x240].fill(0xBB);
        // .data
        pe[0x240..0x250].fill(0x22);
        pe[table + 40 + 16..table + 40 + 20].copy_from_slice(&16u32.to_le_bytes());
        pe[table + 40 + 20..table + 40 + 24].copy_from_slice(&0x240u32.to_le_bytes());
        // Trailing overlay
        pe[0x250..0x280].fill(0xCC);
        // Certificate table at EOF
        pe[0x280..0x2C0].fill(0xFF);
        let pe = with_security_entry(with_checksum(pe, 0xCAFE_BABE), 0x280, 64);

        let parsed = PeImage::parse(&pe).expect("gapped PE parses");
        let actual = parsed.authenticode_sha256().expect("hashes per spec");

        let checksum_off = 0x58 + 64;
        let secdir_off = 0x58 + 112 + 32;
        let sum_of_bytes_hashed = size_of_headers + 16 + 16;
        let hash_end = 0x2C0 - 64;
        let mut expected = Sha256::new();
        expected.update(&pe[..checksum_off]);
        expected.update(&pe[checksum_off + 4..secdir_off]);
        expected.update(&pe[secdir_off + 8..size_of_headers]);
        expected.update(&pe[0x200..0x210]);
        expected.update(&pe[0x240..0x250]);
        expected.update(&pe[sum_of_bytes_hashed..hash_end]);
        let expected: [u8; 32] = expected.finalize().into();

        assert_eq!(actual, expected);

        // Mutating the trailing overlay changes the hash; mutating the cert
        // table does not.
        let mut overlay_mut = pe.clone();
        overlay_mut[0x260] ^= 0x01;
        assert_ne!(
            PeImage::parse(&overlay_mut)
                .unwrap()
                .authenticode_sha256()
                .unwrap(),
            actual
        );
        let mut cert_mut = pe;
        cert_mut[0x2A0] ^= 0x01;
        assert_eq!(
            PeImage::parse(&cert_mut)
                .unwrap()
                .authenticode_sha256()
                .unwrap(),
            actual
        );
    }

    #[test]
    fn authenticode_refuses_overlapping_sections_and_non_trailing_cert_table() {
        // Overlapping sections: .text and .data share file bytes.
        let mut overlapping = synthetic_pe(0x8664, &[(".text", b"12345678"), (".data", b"abcd")]);
        let table = 0x58 + 240;
        let size_of_headers = (table + 2 * 40) as u32;
        overlapping[table + 40 + 20..table + 40 + 24]
            .copy_from_slice(&(size_of_headers + 4).to_le_bytes());
        let err = PeImage::parse(&overlapping)
            .expect("parses")
            .authenticode_sha256()
            .expect_err("overlapping sections must be refused");
        assert!(err.to_string().contains("overlaps"), "{err}");

        // Non-trailing certificate table (bytes exist after VirtualAddress + Size).
        let mut non_trailing =
            with_security_entry(synthetic_pe(0x8664, &[(".text", b"code")]), 0x200, 32);
        non_trailing.resize(0x240, 0xEE);
        let err = PeImage::parse(&non_trailing)
            .expect("parses")
            .authenticode_sha256()
            .expect_err("non-trailing certificate table must be refused");
        assert!(err.to_string().contains("does not end at EOF"), "{err}");
    }
}
