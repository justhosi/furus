//! Generic `regf` hive editor backing the BCD and To Go writers (S21, slice 7 of 12).
//!
//! Extracted verbatim from `windows::bcd` with the same behaviour: parse and
//! structural validation, free-cell first-fit allocation with neighbour merging,
//! in-place growth, whole-bin appends, key lookup, value read/write, key and value
//! creation, and header-checksum recompute. The only deliberate change from the
//! `bcd` original is that parsing no longer pins the root key name: the BCD
//! template roots at `System` while a real `SYSTEM` hive roots at `ROOT`, so the
//! name check lives in `windows::bcd` where the template shape is known.
//!
//! Layout notes live with the constants below; the editor never allocates outside
//! its own free cells except by appending whole 4 KiB `hbin` pages.

use std::cmp::Ordering;

use crate::error::CoreError;
use crate::error::Result;

/// Magic at header offset 0.
pub(crate) const HDR_MAGIC: &[u8; 4] = b"regf";
/// Header offset of the root cell offset (`u32`).
pub(crate) const HDR_ROOT: usize = 0x24;
/// Header offset of the total hive-bin length (`u32`).
pub(crate) const HDR_BIN_LENGTH: usize = 0x28;
/// Header offset of the checksum (`u32`).
pub(crate) const HDR_CHECKSUM: usize = 0x1FC;
/// Minimum readable header: the checksum word must be present.
pub(crate) const HDR_MIN_LEN: usize = 0x200;
/// File offset of the first hive bin.
pub(crate) const BIN_BASE: usize = 4096;
/// Hive bin page size; appended bins use the same size.
pub(crate) const BIN_SIZE: usize = 0x1000;
/// Hive bin header length; cells start here.
pub(crate) const HBIN_HEAD: usize = 0x20;
/// Usable bytes of a fresh appended bin (one free cell).
pub(crate) const HBIN_USABLE: usize = BIN_SIZE - HBIN_HEAD;
/// Cell offsets are relative to this file offset.
pub(crate) const CELL_BASE: usize = 4096;
/// Minimum cell size (header plus a token body).
pub(crate) const MIN_CELL: usize = 8;
/// Cell size granularity.
pub(crate) const CELL_ROUND: usize = 8;
/// Offset meaning "no cell".
pub(crate) const NONE: u32 = 0xFFFF_FFFF;
/// `nk` name-length field offset (tag-relative).
pub(crate) const NK_NAMELEN: usize = 0x48;
/// `nk` name field offset (tag-relative).
pub(crate) const NK_NAME: usize = 0x4C;
/// `nk` fixed body length (tag through name-length bytes).
pub(crate) const NK_FIXED: usize = 0x4C;
/// `nk` flags value for a latin-1 (compressed) name.
pub(crate) const NK_COMPRESSED: u16 = 0x20;
/// `vk` fixed header length (tag through flags).
pub(crate) const VK_FIXED: usize = 0x14;
/// `vk` flags value for a latin-1 value name.
pub(crate) const VK_LATIN1: u16 = 0x0001;
/// `vk` data-size bit for inline (resident) data.
pub(crate) const INLINE_FLAG: u32 = 0x8000_0000;
/// Subkey-list count field offset (tag-relative).
pub(crate) const LIST_COUNT: usize = 0x02;
/// Subkey-list entries offset (tag-relative).
pub(crate) const LIST_ENTRIES: usize = 0x04;
/// Deepest `ri` index nesting accepted when flattening a subkey list.
///
/// Windows builds at most two-level `ri` trees; 16 gives generous headroom
/// while still refusing a hostile chain long before the recursion could
/// exhaust the stack.
pub(crate) const LIST_MAX_DEPTH: usize = 16;
/// Most leaf subkeys accepted from one subkey list. A whole 4 KiB hive
/// bin holds at most 1016 four-byte entries, so this only ever trips on a
/// corrupt or deliberately inflated `ri` tree.
pub(crate) const LIST_MAX_LEAVES: usize = 1 << 20;
/// Value types the builder reads and writes.
pub(crate) const REG_SZ: u32 = 1;
pub(crate) const REG_BINARY: u32 = 3;
pub(crate) const REG_MULTI_SZ: u32 = 7;
/// Value type for `REG_DWORD` inline integers (for example `Select\Current` and `SanPolicy`).
pub(crate) const REG_DWORD: u32 = 4;

/// Write `bytes` at `at` inside a fixed buffer, without indexing.
///
/// The device layouts use only compile-time offsets inside `[u8; 88]`,
/// so a short write is a programming error: it is caught by
/// `debug_assert` in tests and the unit tests pin every byte anyway.
pub(crate) fn imprint<const N: usize>(buf: &mut [u8; N], at: usize, bytes: &[u8]) {
    debug_assert!(
        at.checked_add(bytes.len()).is_some_and(|end| end <= N),
        "device field at {at:#x} does not fit"
    );
    for (slot, byte) in buf.iter_mut().skip(at).take(bytes.len()).zip(bytes.iter()) {
        *slot = *byte;
    }
}

/// Encode `text` as UTF-16LE with a single NUL terminator (`REG_SZ` body).
pub(crate) fn utf16_nul(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len().saturating_mul(2).saturating_add(2));
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// Encode `items` as UTF-16LE NUL-separated with a final extra NUL
/// (`REG_MULTI_SZ` body).
pub(crate) fn utf16_multisz(items: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(&utf16_nul(item));
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// Decode a `REG_SZ` body, stripping the single trailing NUL.
pub(crate) fn decode_sz(data: &[u8]) -> Result<String> {
    Ok(decode_utf16(data, "REG_SZ")?
        .strip_suffix('\0')
        .unwrap_or_default()
        .to_string())
}

/// Decode a `REG_MULTI_SZ` body into its strings.
#[cfg(test)]
pub(crate) fn decode_multisz(data: &[u8]) -> Result<Vec<String>> {
    let text = decode_utf16(data, "REG_MULTI_SZ")?;
    let mut parts: Vec<String> = text.split('\0').map(str::to_string).collect();
    while parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    Ok(parts)
}

/// Decode whole-UTF-16LE-units data.
pub(crate) fn decode_utf16(data: &[u8], what: &str) -> Result<String> {
    if !data.len().is_multiple_of(2) {
        return Err(CoreError::invalid(format!(
            "bcd {what} value is {} bytes, not whole UTF-16 units",
            data.len()
        )));
    }
    let mut units = Vec::with_capacity(data.len().saturating_add(1) / 2);
    for pair in data.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes(*pair));
    }
    String::from_utf16(&units)
        .map_err(|_| CoreError::invalid(format!("bcd {what} value is not valid UTF-16")))
}

/// Format an element id as 8 uppercase hex digits (the `Elements`
/// subkey name shape the template uses).
pub(crate) fn element_name(id: u32) -> [u8; 8] {
    let mut name = [b'0'; 8];
    let mut rest = id;
    for slot in name.iter_mut().rev() {
        let nibble = (rest & 0xF) as u8;
        *slot = if nibble < 10 {
            b'0' + nibble
        } else {
            b'A' + (nibble - 10)
        };
        rest >>= 4;
    }
    name
}

/// The subkey-list hash convention this file family uses: the first 4
/// name bytes as little-endian `u32` (all 101 template entries
/// verify). Names here are always at least 4 bytes; shorter names
/// zero-pad.
pub(crate) fn lf_hash(name: &[u8]) -> u32 {
    let mut first = [0u8; 4];
    for (slot, byte) in first.iter_mut().zip(name.iter()) {
        *slot = *byte;
    }
    u32::from_le_bytes(first)
}

/// The Windows `lh` ("hash leaf") subkey-list hash: start at 0 and run
/// `hash = hash * 37 + upper(ch)` over *every* character of the name,
/// wrapping in `u32` (37 is the documented `lh` multiplier).
///
/// `lf` and `lh` coexist because Windows stores both and picks one per
/// list: `lf` records the first four name bytes, `lh` the whole name.
/// [`lf_hash`] must therefore stay exactly as it is — the bundled BCD
/// template's 101 `lf` entries are first-four-bytes words.
///
/// Upper-casing is ASCII-only (see [`upper_unit`]): a non-ASCII code unit
/// is hashed unchanged, where Windows would fold it through its OS
/// upcase table. That can make our hash disagree with Windows' for a
/// non-ASCII sibling name, which is acceptable because every name furus
/// creates is ASCII and hashes are never used to *find* a key here —
/// [`Hive::find_child`] compares names, never hashes.
pub(crate) fn lh_hash(name: &[u8], latin1: bool) -> u32 {
    let mut hash = 0u32;
    let mut index = 0usize;
    while let Some(unit) = name_unit(name, latin1, index) {
        hash = hash
            .wrapping_mul(37)
            .wrapping_add(u32::from(upper_unit(unit)));
        index = index.saturating_add(1);
    }
    hash
}

/// Fold one stored name code unit to upper case for the registry's
/// case-insensitive rules.
///
/// Only `a`..=`z` fold. The registry uses its own OS-wide upcase table,
/// so `É`/`é` stay *distinct* names here, and a non-ASCII name's `lh`
/// hash can differ from Windows'. Both limits are accepted deliberately:
/// every name furus writes is ASCII, the lists it rewrites hold ASCII
/// names (element hex ids, object GUIDs, service names), and folding one
/// code unit to at most one unit keeps the comparison allocation-free and
/// the ordering a total order. A Unicode fold that expands to several
/// characters (`ß` -> `SS`) has no single-unit answer anyway.
fn upper_unit(unit: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) {
        unit - u16::from(b'a' - b'A')
    } else {
        unit
    }
}

/// The `index`-th code unit of a stored name: latin-1 names carry one
/// unit per byte, UTF-16LE names one per pair. A trailing odd byte yields
/// `None`, so a truncated UTF-16 name simply compares short.
fn name_unit(name: &[u8], latin1: bool, index: usize) -> Option<u16> {
    if latin1 {
        return name.get(index).map(|&byte| u16::from(byte));
    }
    name.as_chunks::<2>()
        .0
        .get(index)
        .map(|pair| u16::from_le_bytes(*pair))
}

/// Compare two stored names the way the registry does: case-insensitively
/// (ASCII fold), code unit by code unit, across both encodings and
/// without allocating. The raw bytes are only a storage form here, so a
/// latin-1 name compares equal to the UTF-16LE spelling of the same text.
pub(crate) fn name_cmp(a: &[u8], a_latin1: bool, b: &[u8], b_latin1: bool) -> Ordering {
    let mut index = 0usize;
    loop {
        match (name_unit(a, a_latin1, index), name_unit(b, b_latin1, index)) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(left), Some(right)) => {
                let (left, right) = (upper_unit(left), upper_unit(right));
                if left != right {
                    return left.cmp(&right);
                }
            }
        }
        index = index.saturating_add(1);
    }
}

/// Compare a stored key or value name against an ASCII `want`:
/// case-insensitively, latin-1 byte for byte and UTF-16LE against the
/// widened want. The length check falls out of [`name_cmp`]: a name and
/// a want of different lengths can never compare equal.
pub(crate) fn name_matches(stored: &[u8], latin1: bool, want: &[u8]) -> bool {
    name_cmp(stored, latin1, want, true).is_eq()
}

/// A parsed hive: the owned bytes plus the validated root cell offset.
pub(crate) struct Hive {
    pub(crate) buf: Vec<u8>,
    pub(crate) root: usize,
}

/// A subkey list flattened through its `ri` index cells: the leaf `nk`
/// offsets in list order, and every list cell the walk passed through
/// (root first) so a rewrite can release the cells it replaces.
struct SubkeyList {
    leaves: Vec<usize>,
    cells: Vec<usize>,
}

/// One entry of a subkey list being written: the child `nk` offset plus
/// the raw stored name (with its encoding) the tag's hash is derived from.
pub(crate) struct SubkeyEntry {
    name: Vec<u8>,
    latin1: bool,
    offset: u32,
}

impl Hive {
    /// File offset of `cell` (cells are relative to 4096).
    pub(crate) fn cell_file(cell: usize, what: &str) -> Result<usize> {
        cell.checked_add(CELL_BASE).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd cell offset {cell:#x} overflows reading {what}"
            ))
        })
    }

    /// Copy `N` bytes at `at`, refusing short reads with context.
    pub(crate) fn read_at<const N: usize>(&self, at: usize, what: &str) -> Result<[u8; N]> {
        let end = at.checked_add(N).ok_or_else(|| {
            CoreError::invalid(format!(
                "registry hive ends before {what} at offset {at:#x}"
            ))
        })?;
        let slice = self.buf.get(at..end).ok_or_else(|| {
            CoreError::invalid(format!(
                "registry hive ends before {what} at offset {at:#x}"
            ))
        })?;
        let mut out = [0u8; N];
        for (slot, byte) in out.iter_mut().zip(slice.iter()) {
            *slot = *byte;
        }
        Ok(out)
    }

    pub(crate) fn read_u16(&self, at: usize, what: &str) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_at(at, what)?))
    }

    pub(crate) fn read_u32(&self, at: usize, what: &str) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_at(at, what)?))
    }

    pub(crate) fn read_i32(&self, at: usize, what: &str) -> Result<i32> {
        Ok(i32::from_le_bytes(self.read_at(at, what)?))
    }

    /// Write `bytes` at `at`, refusing short writes with context.
    pub(crate) fn store_at(&mut self, at: usize, bytes: &[u8], what: &str) -> Result<()> {
        let end = at.checked_add(bytes.len()).ok_or_else(|| {
            CoreError::invalid(format!("bcd cell offset {at:#x} overflows writing {what}"))
        })?;
        if end > self.buf.len() {
            return Err(CoreError::invalid(format!(
                "registry hive ends at {:#x} before {what} at offset {at:#x}",
                self.buf.len()
            )));
        }
        let Some(window) = self.buf.get_mut(at..end) else {
            return Err(CoreError::invalid(format!(
                "bcd write window vanished writing {what} at offset {at:#x}"
            )));
        };
        window.copy_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn store_u16(&mut self, at: usize, value: u16, what: &str) -> Result<()> {
        self.store_at(at, &value.to_le_bytes(), what)
    }

    pub(crate) fn store_u32(&mut self, at: usize, value: u32, what: &str) -> Result<()> {
        self.store_at(at, &value.to_le_bytes(), what)
    }

    /// The XOR of the 127 `u32` words at `0x00..=0x1FB`, or `None`
    /// when the header is short.
    pub(crate) fn header_checksum(buf: &[u8]) -> Option<u32> {
        let head = buf.get(..HDR_CHECKSUM)?;
        let mut xor = 0u32;
        for chunk in head.as_chunks::<4>().0 {
            xor ^= u32::from_le_bytes(*chunk);
        }
        Some(xor)
    }

    /// Root cell offset recorded at parse time.
    pub(crate) fn root(&self) -> usize {
        self.root
    }

    /// Parse and structurally validate a template hive.
    pub(crate) fn parse(template: &[u8]) -> Result<Self> {
        if template.len() < HDR_MIN_LEN {
            return Err(CoreError::invalid(format!(
                "registry hive is {} bytes, smaller than the 512-byte registry header",
                template.len()
            )));
        }
        let magic: [u8; 4] = template
            .get(..4)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| CoreError::invalid("registry hive ends before the magic".to_string()))?;
        if &magic != HDR_MAGIC {
            return Err(CoreError::invalid(
                "registry hive is not a registry hive: bad magic".to_string(),
            ));
        }
        let bin_len = u32::from_le_bytes(
            template
                .get(HDR_BIN_LENGTH..HDR_BIN_LENGTH + 4)
                .and_then(|slice| slice.try_into().ok())
                .ok_or_else(|| {
                    CoreError::invalid("registry hive ends before the hive-bin length".to_string())
                })?,
        ) as usize;
        if bin_len < BIN_SIZE {
            return Err(CoreError::invalid(format!(
                "registry hive declares {bin_len} bytes of bins, smaller than one 4096-byte hive bin"
            )));
        }
        if !bin_len.is_multiple_of(BIN_SIZE) {
            return Err(CoreError::invalid(format!(
                "registry hive declares {bin_len} bytes of bins, not a multiple of 4096"
            )));
        }
        let declared_end = BIN_BASE.checked_add(bin_len).ok_or_else(|| {
            CoreError::invalid(format!(
                "registry hive declares {bin_len} bytes of bins that overflow"
            ))
        })?;
        if declared_end > template.len() {
            let short = declared_end.saturating_sub(template.len());
            return Err(CoreError::invalid(format!(
                "registry hive declares {bin_len} bytes of bins ending at {declared_end:#x} but the buffer is {} bytes (short by {short} bytes)",
                template.len()
            )));
        }
        let mut hive = Self {
            buf: template[..declared_end].to_vec(),
            root: 0,
        };
        let root = hive.read_u32(HDR_ROOT, "root cell offset")? as usize;
        let root_file = Self::cell_file(root, "root cell")?;
        let root_end = root_file.checked_add(6).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd root cell offset {root:#x} overflows the template"
            ))
        })?;
        let root_tag = hive.buf.get(root_file..root_end).ok_or_else(|| {
            CoreError::invalid(format!(
                "registry hive of {} bytes has no root cell at offset {root:#x}",
                hive.buf.len()
            ))
        })?;
        if root_tag.get(4..6) != Some(b"nk".as_slice()) {
            return Err(CoreError::invalid(format!(
                "registry hive root at offset {root:#x} is not a key"
            )));
        }
        hive.root = root;
        hive.check_bins()?;
        let stored = hive.read_u32(HDR_CHECKSUM, "header checksum")?;
        let computed = Self::header_checksum(&hive.buf).ok_or_else(|| {
            CoreError::invalid("registry hive ends before the header checksum".to_string())
        })?;
        if stored != computed {
            return Err(CoreError::invalid(format!(
                "registry hive checksum mismatch: stored {stored:#x}, computed {computed:#x}"
            )));
        }
        Ok(hive)
    }

    /// Validate the hive-bin tiling and every cell size.
    pub(crate) fn check_bins(&self) -> Result<()> {
        let len = self.buf.len();
        if len < BIN_BASE + HBIN_HEAD {
            return Err(CoreError::invalid(format!(
                "registry hive is {len} bytes, smaller than one 4128-byte hive bin"
            )));
        }
        if !len.is_multiple_of(BIN_SIZE) {
            let short = BIN_SIZE.saturating_sub(len % BIN_SIZE);
            return Err(CoreError::invalid(format!(
                "registry hive length {len} is not a whole number of 4 KiB hive bins (short by {short} bytes)"
            )));
        }
        let mut bin = BIN_BASE;
        while bin < len {
            let magic: [u8; 4] = self.read_at(bin, "hive bin magic")?;
            if &magic != b"hbin" {
                return Err(CoreError::invalid(format!(
                    "registry hive hive bin at offset {bin:#x} has bad magic"
                )));
            }
            let size = self.read_i32(bin + 8, "hive bin size")?;
            if size < BIN_SIZE as i32 || size % BIN_SIZE as i32 != 0 {
                return Err(CoreError::invalid(format!(
                    "registry hive hive bin at offset {bin:#x} has size {size}, expected a positive multiple of 4096"
                )));
            }
            let size = size as usize;
            let bin_end = bin.checked_add(size).ok_or_else(|| {
                CoreError::invalid(format!(
                    "registry hive hive bin at offset {bin:#x} overflows the template"
                ))
            })?;
            if bin_end > len {
                let short = bin_end.saturating_sub(len);
                return Err(CoreError::invalid(format!(
                    "registry hive hive bin at offset {bin:#x} needs {bin_end:#x} bytes but the template ends at {len:#x} (short by {short} bytes)"
                )));
            }
            let mut cur = bin.checked_add(HBIN_HEAD).ok_or_else(|| {
                CoreError::invalid(format!(
                    "registry hive hive bin at offset {bin:#x} overflows the template"
                ))
            })?;
            while cur < bin_end {
                let raw = self.read_i32(cur, "cell size")?;
                if raw == 0 {
                    return Err(CoreError::invalid(format!(
                        "registry hive has a zero-size cell at offset {cur:#x}"
                    )));
                }
                let cap = raw.unsigned_abs() as usize;
                if cap < MIN_CELL || !cap.is_multiple_of(CELL_ROUND) {
                    return Err(CoreError::invalid(format!(
                        "registry hive has a corrupt cell size {raw} at offset {cur:#x}"
                    )));
                }
                cur = cur.checked_add(cap).ok_or_else(|| {
                    CoreError::invalid(format!(
                        "registry hive cell at offset {cur:#x} overflows the template"
                    ))
                })?;
                if cur > bin_end {
                    let short = cur.saturating_sub(bin_end);
                    return Err(CoreError::invalid(format!(
                        "registry hive cell at offset {cur:#x} overruns its hive bin ending at {bin_end:#x} (short by {short} bytes)"
                    )));
                }
            }
            if cur != bin_end {
                return Err(CoreError::invalid(format!(
                    "registry hive cells do not tile the hive bin ending at {bin_end:#x}"
                )));
            }
            bin = bin_end;
        }
        Ok(())
    }

    /// Tag bytes of `cell` (`nk`, `vk`, `lf`, ...).
    pub(crate) fn cell_tag(&self, cell: usize) -> Result<[u8; 2]> {
        let file = Self::cell_file(cell, "cell tag")?;
        let at = file.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd cell offset {cell:#x} overflows reading its tag"
            ))
        })?;
        self.read_at(at, "cell tag")
    }

    /// Body capacity of the cell at file offset `file` (signed size
    /// already read): total minus the 4-byte header.
    pub(crate) fn capacity(raw_size: i32) -> usize {
        (raw_size.unsigned_abs() as usize).saturating_sub(4)
    }

    /// Read a `u32` `nk` field at tag-relative `field`.
    pub(crate) fn nk_u32(&self, cell: usize, field: usize, what: &str) -> Result<u32> {
        let file = Self::cell_file(cell, what)?;
        let body = file.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd cell offset {cell:#x} overflows reading {what}"
            ))
        })?;
        let at = body.checked_add(field).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd cell offset {cell:#x} overflows reading {what}"
            ))
        })?;
        self.read_u32(at, what)
    }

    /// Read the stored name bytes of an `nk` key.
    pub(crate) fn nk_name(&self, cell: usize) -> Result<(Vec<u8>, bool)> {
        let file = Self::cell_file(cell, "key name")?;
        let body = file.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd cell offset {cell:#x} overflows reading key flags"
            ))
        })?;
        let flags = self.read_u16(
            body.checked_add(0x02).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd cell offset {cell:#x} overflows reading key flags"
                ))
            })?,
            "key flags",
        )?;
        let len = self.read_u16(
            body.checked_add(NK_NAMELEN).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd cell offset {cell:#x} overflows reading key name length"
                ))
            })?,
            "key name length",
        )? as usize;
        let at = body.checked_add(NK_NAME).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd cell offset {cell:#x} overflows reading key name"
            ))
        })?;
        let end = at.checked_add(len).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd key at offset {cell:#x} has a name length {len} that overflows"
            ))
        })?;
        let name = self
            .buf
            .get(at..end)
            .ok_or_else(|| {
                CoreError::invalid(format!(
                    "registry hive ends before the name of the key at offset {cell:#x}"
                ))
            })?
            .to_vec();
        Ok((name, flags & NK_COMPRESSED != 0))
    }

    /// Read a `u32` `vk` field at tag-relative `field`.
    pub(crate) fn vk_u32(&self, cell: usize, field: usize, what: &str) -> Result<u32> {
        let file = Self::cell_file(cell, what)?;
        let body = file.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd cell offset {cell:#x} overflows reading {what}"
            ))
        })?;
        let at = body.checked_add(field).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd cell offset {cell:#x} overflows reading {what}"
            ))
        })?;
        self.read_u32(at, what)
    }

    /// First subkey of `parent`, or `None` when it has none.
    pub(crate) fn first_child(&self, parent: usize) -> Result<Option<usize>> {
        let nsub = self.nk_u32(parent, 0x14, "subkey count")?;
        if nsub == 0 {
            return Ok(None);
        }
        let list = self.nk_u32(parent, 0x1C, "subkey list")?;
        if list == NONE {
            return Err(CoreError::invalid(format!(
                "bcd key at offset {parent:#x} counts {nsub} subkeys but has no subkey list"
            )));
        }
        let leaves = self.list_leaves(list as usize)?;
        if leaves.len() != nsub as usize {
            return Err(CoreError::invalid(format!(
                "bcd key at offset {parent:#x} counts {nsub} subkeys but its list holds {}",
                leaves.len()
            )));
        }
        Ok(leaves.first().copied())
    }

    /// Flatten the subkey list at `list` into its leaf `nk` offsets, in
    /// list order, following nested `ri` index lists.
    ///
    /// `ri` entries point at other subkey-list cells (`lf`/`lh`/`li`/`ri`)
    /// rather than at keys, so reading every entry as an `nk` rejects the
    /// multi-level lists Windows builds for keys with many subkeys. The
    /// walk is bounded on purpose: a corrupt hive must fail closed instead
    /// of spinning (cycles) or recursing without limit (nesting).
    pub(crate) fn list_leaves(&self, list: usize) -> Result<Vec<usize>> {
        Ok(self.subkey_list(list)?.leaves)
    }

    /// The flattened shape of a subkey list: every leaf `nk` offset plus
    /// every list cell the walk passed through (root first), so a rewrite
    /// can release the index cells it replaces.
    fn subkey_list(&self, list: usize) -> Result<SubkeyList> {
        let mut flat = SubkeyList {
            leaves: Vec::new(),
            cells: Vec::new(),
        };
        self.walk_subkey_list(list, 0, &mut flat)?;
        Ok(flat)
    }

    /// Recursive half of [`Self::subkey_list`].
    fn walk_subkey_list(&self, list: usize, depth: usize, flat: &mut SubkeyList) -> Result<()> {
        if depth > LIST_MAX_DEPTH {
            return Err(CoreError::invalid(format!(
                "bcd subkey list at offset {list:#x} nests ri index lists more than {LIST_MAX_DEPTH} deep"
            )));
        }
        // A list cell belongs to exactly one parent, so reaching one twice
        // is either a cycle or a shared sub-tree that would double-count
        // the parent's subkeys: refuse both rather than follow them.
        if flat.cells.contains(&list) {
            return Err(CoreError::invalid(format!(
                "bcd subkey list at offset {list:#x} is reached twice (cycle in its ri index lists)"
            )));
        }
        flat.cells.push(list);
        let (count, entry_size, entries, _) = self.list_head(list)?;
        let is_index = self.cell_tag(list)? == *b"ri";
        for index in 0..count {
            let at = (index as usize)
                .checked_mul(entry_size)
                .and_then(|n| entries.checked_add(n))
                .ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd subkey list at offset {list:#x} entry {index} overflows"
                    ))
                })?;
            let entry = self.read_u32(at, "subkey list entry")? as usize;
            let tag = self.cell_tag(entry).map_err(|_| {
                CoreError::invalid(format!(
                    "bcd subkey list at offset {list:#x} points past the hive at {entry:#x}"
                ))
            })?;
            if is_index {
                if !matches!(&tag, b"lf" | b"lh" | b"li" | b"ri") {
                    return Err(CoreError::invalid(format!(
                        "bcd subkey list at offset {list:#x} points at a non-list cell {entry:#x} from its ri index"
                    )));
                }
                let nested = depth.checked_add(1).ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd subkey list at offset {list:#x} nests deeper than the offset range"
                    ))
                })?;
                self.walk_subkey_list(entry, nested, flat)?;
            } else {
                if &tag != b"nk" {
                    return Err(CoreError::invalid(format!(
                        "bcd subkey list at offset {list:#x} points at a non-key cell {entry:#x}"
                    )));
                }
                if flat.leaves.len() >= LIST_MAX_LEAVES {
                    return Err(CoreError::invalid(format!(
                        "bcd subkey list at offset {list:#x} holds more than {LIST_MAX_LEAVES} subkeys"
                    )));
                }
                flat.leaves.push(entry);
            }
        }
        Ok(())
    }

    /// Read a subkey-list head: (count, entry size, entries offset,
    /// has-hash). Validates the tag, the count against the parent key,
    /// and the cell capacity.
    pub(crate) fn list_head(&self, list: usize) -> Result<(u32, usize, usize, bool)> {
        let tag = self.cell_tag(list)?;
        let (entry_size, hashed) = match &tag {
            [b'l', b'f'] | [b'l', b'h'] => (8usize, true),
            [b'l', b'i'] | [b'r', b'i'] => (4usize, false),
            _ => {
                return Err(CoreError::invalid(format!(
                    "bcd subkey list at offset {list:#x} has a bad tag"
                )));
            }
        };
        let file = Self::cell_file(list, "subkey list")?;
        let body = file.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd subkey list at offset {list:#x} overflows reading its count"
            ))
        })?;
        let count = self.read_u16(
            body.checked_add(LIST_COUNT).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd subkey list at offset {list:#x} overflows reading its count"
                ))
            })?,
            "subkey list count",
        )? as u32;
        let entries = body.checked_add(LIST_ENTRIES).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd subkey list at offset {list:#x} overflows reading its entries"
            ))
        })?;
        let raw = self.read_i32(file, "subkey list size")?;
        let cap = Self::capacity(raw);
        let need = (count as usize)
            .checked_mul(entry_size)
            .and_then(|n| n.checked_add(LIST_ENTRIES))
            .ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd subkey list at offset {list:#x} counts {count} entries that overflow"
                ))
            })?;
        if need > cap {
            let short = need.saturating_sub(cap);
            return Err(CoreError::invalid(format!(
                "bcd subkey list at offset {list:#x} needs {need} bytes but its cell holds {cap} (short by {short} bytes)"
            )));
        }
        Ok((count, entry_size, entries, hashed))
    }

    /// The child offset of list entry `index`, following `ri` index lists
    /// so a caller that walks entries by number still sees the leaves.
    ///
    /// Production reads go through [`Self::list_leaves`], which validates
    /// the whole list once; this entry accessor exists for tests that want
    /// one entry by position.
    #[cfg(test)]
    pub(crate) fn list_child(&self, list: usize, index: u32) -> Result<Option<usize>> {
        if self.cell_tag(list)? == *b"ri" {
            // An `ri` cell counts sub-lists, not subkeys: index into the
            // flattened leaves instead.
            return Ok(self.list_leaves(list)?.get(index as usize).copied());
        }
        let (count, entry_size, entries, _) = self.list_head(list)?;
        if index >= count {
            return Ok(None);
        }
        let at = (index as usize)
            .checked_mul(entry_size)
            .and_then(|n| entries.checked_add(n))
            .ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd subkey list at offset {list:#x} entry {index} overflows"
                ))
            })?;
        let child = self.read_u32(at, "subkey list entry")? as usize;
        let tag = self.cell_tag(child).map_err(|_| {
            CoreError::invalid(format!(
                "bcd subkey list at offset {list:#x} points past the template at {child:#x}"
            ))
        })?;
        if &tag != b"nk" {
            return Err(CoreError::invalid(format!(
                "bcd subkey list at offset {list:#x} points at a non-key cell {child:#x}"
            )));
        }
        Ok(Some(child))
    }

    /// Find the subkey `want` under `parent` by name, case-insensitively.
    pub(crate) fn find_child(&self, parent: usize, want: &[u8]) -> Result<Option<usize>> {
        let nsub = self.nk_u32(parent, 0x14, "subkey count")?;
        if nsub == 0 {
            return Ok(None);
        }
        let list = self.nk_u32(parent, 0x1C, "subkey list")?;
        if list == NONE {
            return Err(CoreError::invalid(format!(
                "bcd key at offset {parent:#x} counts {nsub} subkeys but has no subkey list"
            )));
        }
        let leaves = self.list_leaves(list as usize)?;
        if leaves.len() != nsub as usize {
            return Err(CoreError::invalid(format!(
                "bcd key at offset {parent:#x} counts {nsub} subkeys but its list holds {}",
                leaves.len()
            )));
        }
        for child in leaves {
            let (name, latin1) = self.nk_name(child)?;
            if name_matches(&name, latin1, want) {
                return Ok(Some(child));
            }
        }
        Ok(None)
    }

    /// The `vk` offsets listed under an `nk` key.
    pub(crate) fn value_list(&self, key: usize) -> Result<Vec<usize>> {
        let nval = self.nk_u32(key, 0x24, "value count")?;
        if nval == 0 {
            return Ok(Vec::new());
        }
        let list = self.nk_u32(key, 0x28, "value list")?;
        if list == NONE {
            return Err(CoreError::invalid(format!(
                "bcd key at offset {key:#x} counts {nval} values but has no value list"
            )));
        }
        let file = Self::cell_file(list as usize, "value list")?;
        let raw = self.read_i32(file, "value list size")?;
        let cap = Self::capacity(raw);
        let need = (nval as usize).checked_mul(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd key at offset {key:#x} counts {nval} values that overflow"
            ))
        })?;
        if need > cap {
            let short = need.saturating_sub(cap);
            return Err(CoreError::invalid(format!(
                "bcd value list at offset {list:#x} needs {need} bytes but its cell holds {cap} (short by {short} bytes)"
            )));
        }
        let mut out = Vec::with_capacity(nval.min(64) as usize);
        for index in 0..nval {
            let at = file
                .checked_add(4)
                .and_then(|base| {
                    (index as usize)
                        .checked_mul(4)
                        .and_then(|n| base.checked_add(n))
                })
                .ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd value list at offset {list:#x} entry {index} overflows"
                    ))
                })?;
            let vk = self.read_u32(at, "value list entry")? as usize;
            let tag = self.cell_tag(vk).map_err(|_| {
                CoreError::invalid(format!(
                    "bcd value list at offset {list:#x} points past the template at {vk:#x}"
                ))
            })?;
            if &tag != b"vk" {
                return Err(CoreError::invalid(format!(
                    "bcd value list at offset {list:#x} points at a non-value cell {vk:#x}"
                )));
            }
            out.push(vk);
        }
        Ok(out)
    }

    /// Find the value `want` under `key` by name.
    pub(crate) fn find_value(&self, key: usize, want: &[u8]) -> Result<Option<usize>> {
        for vk in self.value_list(key)? {
            let file = Self::cell_file(vk, "value name")?;
            let body = file.checked_add(4).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd value at offset {vk:#x} overflows reading its name length"
                ))
            })?;
            let len = self.read_u16(
                body.checked_add(0x02).ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd value at offset {vk:#x} overflows reading its name length"
                    ))
                })?,
                "value name length",
            )? as usize;
            let flags = self.read_u16(
                body.checked_add(0x10).ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd value at offset {vk:#x} overflows reading its flags"
                    ))
                })?,
                "value flags",
            )?;
            let at = body.checked_add(VK_FIXED).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd value at offset {vk:#x} overflows reading its name"
                ))
            })?;
            let end = at.checked_add(len).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd value at offset {vk:#x} has a name length {len} that overflows"
                ))
            })?;
            let name = self.buf.get(at..end).ok_or_else(|| {
                CoreError::invalid(format!(
                    "registry hive ends before the name of the value at offset {vk:#x}"
                ))
            })?;
            if name_matches(name, flags & VK_LATIN1 != 0, want) {
                return Ok(Some(vk));
            }
        }
        Ok(None)
    }

    /// Read a value's (type, data), following the data cell unless the
    /// value is inline.
    pub(crate) fn value_data(&self, vk: usize) -> Result<(u32, Vec<u8>)> {
        let raw_size = self.vk_u32(vk, 0x04, "value data size")?;
        let vtype = self.vk_u32(vk, 0x0C, "value type")?;
        let len = (raw_size & !INLINE_FLAG) as usize;
        if raw_size & INLINE_FLAG != 0 {
            if len > 4 {
                return Err(CoreError::invalid(format!(
                    "bcd inline value at offset {vk:#x} claims {len} bytes"
                )));
            }
            let file = Self::cell_file(vk, "inline value data")?;
            let body = file.checked_add(4).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd value at offset {vk:#x} overflows reading inline data"
                ))
            })?;
            let at = body.checked_add(0x08).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd value at offset {vk:#x} overflows reading inline data"
                ))
            })?;
            let end = at.checked_add(len).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd inline value at offset {vk:#x} has a length {len} that overflows"
                ))
            })?;
            let data = self
                .buf
                .get(at..end)
                .ok_or_else(|| {
                    CoreError::invalid(format!(
                        "registry hive ends before the inline data at offset {vk:#x}"
                    ))
                })?
                .to_vec();
            return Ok((vtype, data));
        }
        let data_cell = self.vk_u32(vk, 0x08, "value data offset")? as usize;
        let file = Self::cell_file(data_cell, "value data")?;
        let raw = self.read_i32(file, "value data cell size")?;
        let cap = Self::capacity(raw);
        if len > cap {
            let short = len.saturating_sub(cap);
            return Err(CoreError::invalid(format!(
                "bcd value at offset {vk:#x} needs {len} data bytes but its cell holds {cap} (short by {short} bytes)"
            )));
        }
        let at = file.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd value data cell at offset {data_cell:#x} overflows"
            ))
        })?;
        let end = at.checked_add(len).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd value at offset {vk:#x} has a data length {len} that overflows"
            ))
        })?;
        let data = self
            .buf
            .get(at..end)
            .ok_or_else(|| {
                CoreError::invalid(format!(
                    "registry hive ends before the data of the value at offset {vk:#x}"
                ))
            })?
            .to_vec();
        Ok((vtype, data))
    }

    /// Read one BCD element under an `Elements` key: the (`Element`,
    /// (type, data)) of `Elements\{id}`.
    pub(crate) fn element_value(&self, elements: usize, id: u32) -> Result<Option<(u32, Vec<u8>)>> {
        let name = element_name(id);
        let Some(key) = self.find_child(elements, &name)? else {
            return Ok(None);
        };
        let Some(vk) = self.find_value(key, b"Element")? else {
            return Ok(None);
        };
        Ok(Some(self.value_data(vk)?))
    }

    /// Read one BCD element under `Objects\{object}`.
    #[cfg(test)]
    pub(crate) fn element_data(&self, object: &str, id: u32) -> Result<Option<(u32, Vec<u8>)>> {
        let objects = self.find_child(self.root, b"Objects")?.ok_or_else(|| {
            CoreError::invalid("registry hive has no System\\Objects key".to_string())
        })?;
        let Some(key) = self.find_child(objects, object.as_bytes())? else {
            return Ok(None);
        };
        let Some(elements) = self.find_child(key, b"Elements")? else {
            return Ok(None);
        };
        self.element_value(elements, id)
    }

    /// Round `4 + body` up to the cell granularity, refusing overflow.
    pub(crate) fn cell_total(body_len: usize) -> Result<usize> {
        let total = body_len.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "registry hive has no room for a {body_len}-byte cell body"
            ))
        })?;
        total
            .checked_add(CELL_ROUND - 1)
            .map(|v| v & !(CELL_ROUND - 1))
            .ok_or_else(|| {
                CoreError::invalid(format!(
                    "registry hive has no room for a {body_len}-byte cell body"
                ))
            })
    }

    /// Mark the cell at file offset `file` allocated (`size` negative).
    pub(crate) fn mark_allocated(&mut self, file: usize, total: usize) -> Result<()> {
        let size = i32::try_from(total).map_err(|_| {
            CoreError::invalid(format!(
                "registry hive has no room for a {total}-byte cell (largest single cell is 4064 bytes)"
            ))
        })?;
        self.store_at(file, &(-size).to_le_bytes(), "cell size")?;
        self.zero_body(file, total.saturating_sub(4))
    }

    /// Zero `len` bytes starting at absolute offset `at`.
    pub(crate) fn zero_range(&mut self, mut at: usize, mut remaining: usize) -> Result<()> {
        while remaining > 0 {
            let step = remaining.min(4096);
            self.store_at(at, &vec![0u8; step], "zero fill")?;
            at = at.checked_add(step).ok_or_else(|| {
                CoreError::invalid(format!("bcd range at offset {at:#x} overflows zeroing"))
            })?;
            remaining = remaining.saturating_sub(step);
        }
        Ok(())
    }

    /// Zero `len` body bytes after the size header at `file`.
    pub(crate) fn zero_body(&mut self, file: usize, len: usize) -> Result<()> {
        let at = file.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!("bcd cell at offset {file:#x} overflows zeroing"))
        })?;
        self.zero_range(at, len)
    }

    /// Allocate a cell with a `body_len`-byte body: first fit from the
    /// hive's own free cells (splitting a larger one), else an appended
    /// hive bin page. Returns the cell offset.
    pub(crate) fn alloc(&mut self, body_len: usize) -> Result<usize> {
        let total = Self::cell_total(body_len)?;
        if total > HBIN_USABLE {
            let free = self.free_space();
            return Err(CoreError::invalid(format!(
                "registry hive needs {total} bytes but only {free} are free (largest single cell is 4064 bytes)"
            )));
        }
        loop {
            if let Some(cell) = self.take_free(total)? {
                return Ok(cell);
            }
            self.append_hbin()?;
        }
    }

    /// Take the first free cell holding `total` bytes, splitting a
    /// larger one when the remainder stays a valid cell.
    pub(crate) fn take_free(&mut self, total: usize) -> Result<Option<usize>> {
        let len = self.buf.len();
        let mut bin = BIN_BASE;
        while bin < len {
            let size = self.read_i32(bin + 8, "hive bin size")?;
            if size < BIN_SIZE as i32 || size % BIN_SIZE as i32 != 0 {
                return Err(CoreError::invalid(format!(
                    "registry hive hive bin at offset {bin:#x} has size {size}"
                )));
            }
            let bin_end = bin.checked_add(size as usize).ok_or_else(|| {
                CoreError::invalid(format!(
                    "registry hive hive bin at offset {bin:#x} overflows the template"
                ))
            })?;
            let mut cur = bin.checked_add(HBIN_HEAD).ok_or_else(|| {
                CoreError::invalid(format!(
                    "registry hive hive bin at offset {bin:#x} overflows the template"
                ))
            })?;
            while cur < bin_end {
                let raw = self.read_i32(cur, "cell size")?;
                let cap = Self::capacity(raw);
                if raw > 0 && cap + 4 >= total {
                    let have = cap + 4;
                    let rest = have.saturating_sub(total);
                    if rest >= MIN_CELL {
                        self.mark_allocated(cur, total)?;
                        let next = cur.checked_add(total).ok_or_else(|| {
                            CoreError::invalid(format!(
                                "bcd cell at offset {cur:#x} overflows splitting"
                            ))
                        })?;
                        let free_size = i32::try_from(rest).map_err(|_| {
                            CoreError::invalid(format!(
                                "registry hive has no room for a {rest}-byte free cell"
                            ))
                        })?;
                        self.store_at(next, &free_size.to_le_bytes(), "free cell size")?;
                    } else {
                        self.mark_allocated(cur, have)?;
                    }
                    let cell = cur.checked_sub(CELL_BASE).ok_or_else(|| {
                        CoreError::invalid(format!(
                            "bcd cell at file offset {cur:#x} is below the cell base"
                        ))
                    })?;
                    return Ok(Some(cell));
                }
                cur = cur.checked_add(cap + 4).ok_or_else(|| {
                    CoreError::invalid(format!(
                        "registry hive cell at offset {cur:#x} overflows the template"
                    ))
                })?;
            }
            bin = bin_end;
        }
        Ok(None)
    }

    /// The bin bounds containing file offset `file`.
    pub(crate) fn bin_bounds(&self, file: usize) -> Result<(usize, usize)> {
        let len = self.buf.len();
        let mut bin = BIN_BASE;
        while bin < len {
            let size = self.read_i32(bin + 8, "hive bin size")? as usize;
            let end = bin.checked_add(size).ok_or_else(|| {
                CoreError::invalid(format!(
                    "registry hive hive bin at offset {bin:#x} overflows the template"
                ))
            })?;
            if file >= bin && file < end {
                return Ok((bin, end));
            }
            bin = end;
        }
        Err(CoreError::invalid(format!(
            "bcd cell at file offset {file:#x} is in no hive bin"
        )))
    }

    /// Total free bytes across all bins, for shortage messages.
    pub(crate) fn free_space(&self) -> usize {
        let mut total = 0usize;
        let mut bin = BIN_BASE;
        while bin < self.buf.len() {
            let Ok(size) = self.read_i32(bin + 8, "hive bin size") else {
                break;
            };
            if size < BIN_SIZE as i32 || size % BIN_SIZE as i32 != 0 {
                break;
            }
            let bin_end = match bin.checked_add(size as usize) {
                Some(end) if end <= self.buf.len() => end,
                _ => break,
            };
            let mut cur = match bin.checked_add(HBIN_HEAD) {
                Some(cur) => cur,
                None => break,
            };
            while cur < bin_end {
                let Ok(raw) = self.read_i32(cur, "cell size") else {
                    break;
                };
                if raw == 0 {
                    break;
                }
                let cap = raw.unsigned_abs() as usize;
                if cap < MIN_CELL
                    || !cap.is_multiple_of(CELL_ROUND)
                    || cur.checked_add(cap).is_none()
                {
                    break;
                }
                if raw > 0 {
                    total = total.saturating_add(cap);
                }
                match cur.checked_add(cap) {
                    Some(next) => cur = next,
                    None => break,
                }
            }
            bin = bin_end;
        }
        total
    }

    /// Grow the list cell at file offset `file` (current total
    /// `old_total`) to `new_total` bytes using the free cell right
    /// after it. Returns `true` when the cell now holds `new_total`
    /// bytes (the absorbed region is zeroed; the caller rewrites the
    /// entries themselves); `false` means the caller must allocate a
    /// bigger list elsewhere. Used for both value lists and tag-bearing
    /// subkey lists.
    pub(crate) fn try_grow_in_place(
        &mut self,
        file: usize,
        old_total: usize,
        new_total: usize,
    ) -> Result<bool> {
        if new_total <= old_total {
            return Ok(true);
        }
        let extra = new_total.saturating_sub(old_total);
        if extra == 0 {
            return Ok(true);
        }
        let (_, bin_end) = self.bin_bounds(file)?;
        let next = file.checked_add(old_total).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd list at file offset {file:#x} overflows growing"
            ))
        })?;
        if next >= bin_end {
            return Ok(false);
        }
        let raw = self.read_i32(next, "neighbour cell size")?;
        if raw <= 0 {
            return Ok(false);
        }
        let free = raw as usize;
        if free < extra {
            return Ok(false);
        }
        let rest = free.saturating_sub(extra);
        if rest != 0 && rest < MIN_CELL {
            return Ok(false);
        }
        let grown = i32::try_from(new_total).map_err(|_| {
            CoreError::invalid(format!(
                "registry hive has no room for a {new_total}-byte list"
            ))
        })?;
        self.store_at(file, &(-grown).to_le_bytes(), "grown list size")?;
        let absorbed = file.checked_add(old_total).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd list at file offset {file:#x} overflows zeroing"
            ))
        })?;
        self.zero_range(absorbed, extra)?;
        if rest == 0 {
            return Ok(true);
        }
        let free_file = next.checked_add(extra).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd list at file offset {file:#x} overflows splitting"
            ))
        })?;
        let rest_size = i32::try_from(rest).map_err(|_| {
            CoreError::invalid(format!(
                "registry hive has no room for a {rest}-byte free cell"
            ))
        })?;
        self.store_at(free_file, &rest_size.to_le_bytes(), "free cell size")?;
        self.zero_body(free_file, rest.saturating_sub(4))?;
        Ok(true)
    }

    /// Append one 4 KiB hive bin and account its size in the header.
    pub(crate) fn append_hbin(&mut self) -> Result<()> {
        let at = self.buf.len();
        if at < BIN_BASE || !at.is_multiple_of(BIN_SIZE) {
            return Err(CoreError::invalid(format!(
                "registry hive of {at} bytes cannot take an appended hive bin"
            )));
        }
        let end = at.checked_add(BIN_SIZE).ok_or_else(|| {
            CoreError::invalid("registry hive has no room for another 4 KiB hive bin".to_string())
        })?;
        self.buf.resize(end, 0);
        self.store_at(at, b"hbin", "appended hive bin magic")?;
        let prev = u32::try_from(at.saturating_sub(BIN_SIZE)).map_err(|_| {
            CoreError::invalid(format!(
                "registry hive offset {at:#x} does not fit the appended bin header"
            ))
        })?;
        self.store_u32(at + 4, prev, "appended hive bin offset")?;
        self.store_u32(at + 8, BIN_SIZE as u32, "appended hive bin size")?;
        let free = at.checked_add(HBIN_HEAD).ok_or_else(|| {
            CoreError::invalid(format!(
                "registry hive offset {at:#x} overflows the appended bin"
            ))
        })?;
        self.store_at(
            free,
            &(HBIN_USABLE as i32).to_le_bytes(),
            "appended bin free cell size",
        )?;
        let old_len = self.read_u32(HDR_BIN_LENGTH, "header hive-bin length")?;
        let new_len = old_len.checked_add(BIN_SIZE as u32).ok_or_else(|| {
            CoreError::invalid(
                "registry hive hive-bin length overflows appending a bin".to_string(),
            )
        })?;
        self.store_u32(HDR_BIN_LENGTH, new_len, "header hive-bin length")?;
        Ok(())
    }

    /// Release the data cell at `cell` back to free space, merging with
    /// free neighbours so the hive does not fragment.
    pub(crate) fn free_cell(&mut self, cell: usize) -> Result<()> {
        let mut file = Self::cell_file(cell, "free cell")?;
        let raw = self.read_i32(file, "free cell size")?;
        if raw < 0 {
            self.store_at(file, &(-raw).to_le_bytes(), "free cell size")?;
        }
        let (bin, bin_end) = self.bin_bounds(file)?;
        let mut total = self.read_i32(file, "free cell size")?.unsigned_abs() as usize;
        let mut start = file;
        let mut cur = bin.checked_add(HBIN_HEAD).ok_or_else(|| {
            CoreError::invalid(format!(
                "registry hive hive bin at offset {bin:#x} overflows the template"
            ))
        })?;
        let mut prev: Option<(usize, usize)> = None;
        while cur < bin_end {
            let cur_raw = self.read_i32(cur, "free cell size")?;
            let cur_total = cur_raw.unsigned_abs() as usize;
            if cur == start {
                break;
            }
            let next = cur.checked_add(cur_total).ok_or_else(|| {
                CoreError::invalid(format!(
                    "registry hive cell at offset {cur:#x} overflows the template"
                ))
            })?;
            if next == start {
                prev = Some((cur, cur_total));
                break;
            }
            cur = next;
            if cur_total == 0 {
                return Err(CoreError::invalid(format!(
                    "registry hive has a zero-size cell at offset {cur:#x}"
                )));
            }
        }
        if let Some((prev_file, prev_total)) = prev {
            let prev_raw = self.read_i32(prev_file, "free cell size")?;
            if prev_raw > 0 {
                let merged = prev_total.checked_add(total).ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd free cell at offset {prev_file:#x} overflows merging"
                    ))
                })?;
                let merged_i32 = i32::try_from(merged).map_err(|_| {
                    CoreError::invalid(format!(
                        "registry hive has no room for a {merged}-byte free cell"
                    ))
                })?;
                self.store_at(prev_file, &merged_i32.to_le_bytes(), "free cell size")?;
                start = prev_file;
                total = merged;
                file = prev_file;
            }
        }
        let next = start.checked_add(total).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd free cell at offset {start:#x} overflows merging"
            ))
        })?;
        if next < bin_end {
            let next_raw = self.read_i32(next, "neighbour cell size")?;
            if next_raw > 0 {
                let next_total = next_raw as usize;
                let merged = total.checked_add(next_total).ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd free cell at offset {start:#x} overflows merging"
                    ))
                })?;
                let merged_i32 = i32::try_from(merged).map_err(|_| {
                    CoreError::invalid(format!(
                        "registry hive has no room for a {merged}-byte free cell"
                    ))
                })?;
                self.store_at(start, &merged_i32.to_le_bytes(), "free cell size")?;
                let _ = file;
            }
        }
        Ok(())
    }

    /// Allocate a data cell holding `data`.
    pub(crate) fn new_data_cell(&mut self, data: &[u8]) -> Result<usize> {
        let body_len = data.len();
        u32::try_from(body_len).map_err(|_| {
            CoreError::invalid(format!(
                "registry hive has no room for a {body_len}-byte value"
            ))
        })?;
        let cell = self.alloc(body_len)?;
        let file = Self::cell_file(cell, "value data")?;
        self.store_at(
            file.checked_add(4).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd data cell at offset {cell:#x} overflows writing"
                ))
            })?,
            data,
            "value data",
        )?;
        Ok(cell)
    }

    /// Allocate a `vk` cell for `name` (must be ASCII) with `vtype`/`data`.
    pub(crate) fn new_vk(&mut self, name: &[u8], vtype: u32, data: &[u8]) -> Result<usize> {
        if !name.is_ascii() {
            return Err(CoreError::invalid(
                "bcd value names must stay plain ASCII".to_string(),
            ));
        }
        u32::try_from(data.len()).map_err(|_| {
            CoreError::invalid(format!(
                "registry hive has no room for a {}-byte value",
                data.len()
            ))
        })?;
        let cell = self.alloc(VK_FIXED + name.len())?;
        let file = Self::cell_file(cell, "value cell")?;
        let body = file.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!("bcd value at offset {cell:#x} overflows writing"))
        })?;
        self.store_at(body, b"vk", "value tag")?;
        self.store_u16(
            body.checked_add(0x02).ok_or_else(|| {
                CoreError::invalid(format!("bcd value at offset {cell:#x} overflows"))
            })?,
            name.len() as u16,
            "value name length",
        )?;
        if data.len() <= 4 {
            let mut inline = [0u8; 4];
            for (slot, byte) in inline.iter_mut().zip(data.iter()) {
                *slot = *byte;
            }
            let size = (data.len() as u32) | INLINE_FLAG;
            self.store_u32(
                body.checked_add(0x04).ok_or_else(|| {
                    CoreError::invalid(format!("bcd value at offset {cell:#x} overflows"))
                })?,
                size,
                "inline value data size",
            )?;
            self.store_at(
                body.checked_add(0x08).ok_or_else(|| {
                    CoreError::invalid(format!("bcd value at offset {cell:#x} overflows"))
                })?,
                &inline,
                "inline value data",
            )?;
        } else {
            let data_cell = u32::try_from(self.new_data_cell(data)?).map_err(|_| {
                CoreError::invalid(format!(
                    "bcd data cell at offset {cell:#x} does not fit the template"
                ))
            })?;
            self.store_u32(
                body.checked_add(0x04).ok_or_else(|| {
                    CoreError::invalid(format!("bcd value at offset {cell:#x} overflows"))
                })?,
                data.len() as u32,
                "value data size",
            )?;
            self.store_at(
                body.checked_add(0x08).ok_or_else(|| {
                    CoreError::invalid(format!("bcd value at offset {cell:#x} overflows"))
                })?,
                &data_cell.to_le_bytes(),
                "value data offset",
            )?;
        }
        self.store_u32(
            body.checked_add(0x0C).ok_or_else(|| {
                CoreError::invalid(format!("bcd value at offset {cell:#x} overflows"))
            })?,
            vtype,
            "value type",
        )?;
        self.store_u16(
            body.checked_add(0x10).ok_or_else(|| {
                CoreError::invalid(format!("bcd value at offset {cell:#x} overflows"))
            })?,
            VK_LATIN1,
            "value flags",
        )?;
        self.store_at(
            body.checked_add(VK_FIXED).ok_or_else(|| {
                CoreError::invalid(format!("bcd value at offset {cell:#x} overflows"))
            })?,
            name,
            "value name",
        )?;
        Ok(cell)
    }

    /// Overwrite the data of the value at `vk`: in place when the new
    /// data fits the old cell, inline (freeing the old cell) when it
    /// fits 4 bytes, otherwise a fresh data cell.
    pub(crate) fn set_value_data(&mut self, vk: usize, vtype: u32, data: &[u8]) -> Result<()> {
        u32::try_from(data.len()).map_err(|_| {
            CoreError::invalid(format!(
                "registry hive has no room for a {}-byte value",
                data.len()
            ))
        })?;
        let file = Self::cell_file(vk, "value")?;
        let body = file
            .checked_add(4)
            .ok_or_else(|| CoreError::invalid(format!("bcd value at offset {vk:#x} overflows")))?;
        let at = |field: usize| {
            body.checked_add(field)
                .ok_or_else(|| CoreError::invalid(format!("bcd value at offset {vk:#x} overflows")))
        };
        let raw_size = self.read_u32(at(0x04)?, "value data size")?;
        let was_inline = raw_size & INLINE_FLAG != 0;
        let old_cell = self.read_u32(at(0x08)?, "value data offset")? as usize;
        let old_cap = if was_inline {
            4
        } else {
            let old_file = Self::cell_file(old_cell, "old value data")?;
            Self::capacity(self.read_i32(old_file, "old value data size")?)
        };
        if data.len() <= 4 {
            let mut inline = [0u8; 4];
            for (slot, byte) in inline.iter_mut().zip(data.iter()) {
                *slot = *byte;
            }
            self.store_u32(
                at(0x04)?,
                (data.len() as u32) | INLINE_FLAG,
                "value data size",
            )?;
            self.store_at(at(0x08)?, &inline, "inline value data")?;
            self.store_u32(at(0x0C)?, vtype, "value type")?;
            if !was_inline {
                self.free_cell(old_cell)?;
            }
            return Ok(());
        }
        if !was_inline && data.len() <= old_cap {
            self.store_u32(at(0x04)?, data.len() as u32, "value data size")?;
            // The data offset field is unchanged: the data stays in its cell.
            let data_file = Self::cell_file(old_cell, "value data")?;
            let dest = data_file.checked_add(4).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd value at offset {vk:#x} overflows writing data"
                ))
            })?;
            self.store_at(dest, data, "value data")?;
            let pad = old_cap.saturating_sub(data.len());
            if pad > 0 {
                let pad_at = dest.checked_add(data.len()).ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd value at offset {vk:#x} overflows zeroing padding"
                    ))
                })?;
                self.store_at(pad_at, &vec![0u8; pad], "value padding")?;
            }
            self.store_u32(at(0x0C)?, vtype, "value type")?;
            return Ok(());
        }
        let cell = self.new_data_cell(data)?;
        let cell_u32 = u32::try_from(cell).map_err(|_| {
            CoreError::invalid(format!(
                "bcd data cell at offset {cell:#x} does not fit the template"
            ))
        })?;
        self.store_u32(at(0x04)?, data.len() as u32, "value data size")?;
        self.store_at(at(0x08)?, &cell_u32.to_le_bytes(), "value data offset")?;
        self.store_u32(at(0x0C)?, vtype, "value type")?;
        if !was_inline {
            self.free_cell(old_cell)?;
        }
        Ok(())
    }

    /// Add a new value `name` under `key`; refuses when it exists.
    pub(crate) fn add_value(
        &mut self,
        key: usize,
        name: &[u8],
        vtype: u32,
        data: &[u8],
    ) -> Result<usize> {
        if self.find_value(key, name)?.is_some() {
            let display = String::from_utf8_lossy(name);
            return Err(CoreError::invalid(format!(
                "bcd key at offset {key:#x} already has a value {display}"
            )));
        }
        let vk = self.new_vk(name, vtype, data)?;
        let nval = self.nk_u32(key, 0x24, "value count")?;
        if nval == 0 {
            let list = self.alloc(4)?;
            let file = Self::cell_file(list, "value list")?;
            let vk_u32 = u32::try_from(vk).map_err(|_| {
                CoreError::invalid(format!(
                    "bcd value at offset {vk:#x} does not fit the template"
                ))
            })?;
            self.store_at(
                file.checked_add(4).ok_or_else(|| {
                    CoreError::invalid(format!("bcd value list at offset {list:#x} overflows"))
                })?,
                &vk_u32.to_le_bytes(),
                "value list entry",
            )?;
            self.store_u32_cell(key, 0x24, 1, "value count")?;
            self.store_u32_cell(
                key,
                0x28,
                u32::try_from(list).map_err(|_| {
                    CoreError::invalid(format!(
                        "bcd value list at offset {list:#x} does not fit the template"
                    ))
                })?,
                "value list",
            )?;
            return Ok(vk);
        }
        let new_nval = nval.checked_add(1).ok_or_else(|| {
            CoreError::invalid(format!("bcd key at offset {key:#x} counts too many values"))
        })?;
        let new_total = Self::cell_total((new_nval as usize).checked_mul(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd key at offset {key:#x} counts {new_nval} values that overflow"
            ))
        })?)?;
        let old_list = self.nk_u32(key, 0x28, "value list")? as usize;
        let old_file = Self::cell_file(old_list, "value list")?;
        let old_raw = self.read_i32(old_file, "value list size")?;
        let old_total = old_raw.unsigned_abs() as usize;
        let entries = self.value_list(key)?;
        if !self.try_grow_in_place(old_file, old_total, new_total)? {
            let list = self.alloc((new_nval as usize).saturating_mul(4))?;
            let file = Self::cell_file(list, "value list")?;
            let mut at = file.checked_add(4).ok_or_else(|| {
                CoreError::invalid(format!("bcd value list at offset {list:#x} overflows"))
            })?;
            for entry in entries {
                let entry_u32 = u32::try_from(entry).map_err(|_| {
                    CoreError::invalid(format!(
                        "bcd value at offset {entry:#x} does not fit the template"
                    ))
                })?;
                self.store_at(at, &entry_u32.to_le_bytes(), "value list entry")?;
                at = at.checked_add(4).ok_or_else(|| {
                    CoreError::invalid(format!("bcd value list at offset {list:#x} overflows"))
                })?;
            }
            let vk_u32 = u32::try_from(vk).map_err(|_| {
                CoreError::invalid(format!(
                    "bcd value at offset {vk:#x} does not fit the template"
                ))
            })?;
            self.store_at(at, &vk_u32.to_le_bytes(), "value list entry")?;
            self.store_u32_cell(key, 0x24, new_nval, "value count")?;
            self.store_u32_cell(
                key,
                0x28,
                u32::try_from(list).map_err(|_| {
                    CoreError::invalid(format!(
                        "bcd value list at offset {list:#x} does not fit the template"
                    ))
                })?,
                "value list",
            )?;
            self.free_cell(old_list)?;
        } else {
            let slot = old_file
                .checked_add(4)
                .and_then(|base| {
                    (nval as usize)
                        .checked_mul(4)
                        .and_then(|n| base.checked_add(n))
                })
                .ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd value list at offset {old_list:#x} entry {nval} overflows"
                    ))
                })?;
            let vk_u32 = u32::try_from(vk).map_err(|_| {
                CoreError::invalid(format!(
                    "bcd value at offset {vk:#x} does not fit the template"
                ))
            })?;
            self.store_at(slot, &vk_u32.to_le_bytes(), "value list entry")?;
            self.store_u32_cell(key, 0x24, new_nval, "value count")?;
        }
        Ok(vk)
    }

    /// Store a `u32` `nk` field at tag-relative `field`.
    pub(crate) fn store_u32_cell(
        &mut self,
        cell: usize,
        field: usize,
        value: u32,
        what: &str,
    ) -> Result<()> {
        let file = Self::cell_file(cell, what)?;
        let body = file.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd cell offset {cell:#x} overflows writing {what}"
            ))
        })?;
        let at = body.checked_add(field).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd cell offset {cell:#x} overflows writing {what}"
            ))
        })?;
        self.store_u32(at, value, what)
    }

    /// Add a subkey `name` under `parent`, cloning the fixed `nk` image
    /// of `model` when given (security descriptor and spare fields
    /// included) and inserting the entry sorted into the subkey list.
    pub(crate) fn add_child_key(
        &mut self,
        parent: usize,
        name: &[u8],
        model: Option<usize>,
    ) -> Result<usize> {
        if !name.is_ascii() || name.is_empty() {
            return Err(CoreError::invalid(
                "bcd key names must stay non-empty plain ASCII".to_string(),
            ));
        }
        if name.len() > u16::MAX as usize {
            return Err(CoreError::invalid(format!(
                "bcd key name is {} bytes, longer than the 16-bit length",
                name.len()
            )));
        }
        let mut fixed = [0u8; NK_FIXED];
        let mut sk = NONE;
        if let Some(model) = model {
            let model_file = Self::cell_file(model, "model key")?;
            fixed = self.read_at(
                model_file.checked_add(4).ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd model key at offset {model:#x} overflows reading"
                    ))
                })?,
                "model key image",
            )?;
            sk = self.nk_u32(model, 0x2C, "model key security")?;
        } else {
            write_field(&mut fixed, 0x00, b"nk", "key tag")?;
            write_field(&mut fixed, 0x02, &NK_COMPRESSED.to_le_bytes(), "key flags")?;
        }
        // Patch the identity fields; timestamps stay zeroed for fresh
        // keys so repeated builds are byte-deterministic. New names are
        // always ASCII (checked above), so pin the latin-1 flag instead of
        // inheriting the model sibling's flags byte.
        write_field(&mut fixed, 0x02, &NK_COMPRESSED.to_le_bytes(), "key flags")?;
        let parent_u32 = u32::try_from(parent).map_err(|_| {
            CoreError::invalid(format!(
                "bcd parent key at offset {parent:#x} does not fit the template"
            ))
        })?;
        write_field(&mut fixed, 0x04, &[0; 8], "key timestamp")?;
        write_field(&mut fixed, 0x10, &parent_u32.to_le_bytes(), "key parent")?;
        write_field(&mut fixed, 0x14, &0u32.to_le_bytes(), "subkey count")?;
        write_field(&mut fixed, 0x1C, &NONE.to_le_bytes(), "subkey list")?;
        write_field(&mut fixed, 0x24, &0u32.to_le_bytes(), "value count")?;
        write_field(&mut fixed, 0x28, &NONE.to_le_bytes(), "value list")?;
        write_field(&mut fixed, 0x2C, &sk.to_le_bytes(), "key security")?;
        write_field(
            &mut fixed,
            NK_NAMELEN,
            &(name.len() as u16).to_le_bytes(),
            "key name length",
        )?;
        let cell = self.alloc(NK_FIXED + name.len())?;
        let file = Self::cell_file(cell, "new key")?;
        self.store_at(
            file.checked_add(4).ok_or_else(|| {
                CoreError::invalid(format!("bcd key at offset {cell:#x} overflows writing"))
            })?,
            &fixed,
            "new key image",
        )?;
        self.store_at(
            file.checked_add(4 + NK_NAME).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd key at offset {cell:#x} overflows writing its name"
                ))
            })?,
            name,
            "new key name",
        )?;
        self.list_insert(parent, cell, name)?;
        Ok(cell)
    }

    /// Every entry of subkey list `list` (flattened through `ri` index
    /// cells) plus the list cells the flattening passed through, so a
    /// rewrite can release the index cells it replaces.
    fn subkey_entries(&self, list: usize) -> Result<(Vec<SubkeyEntry>, Vec<usize>)> {
        let flat = self.subkey_list(list)?;
        let mut entries = Vec::with_capacity(flat.leaves.len());
        for leaf in flat.leaves {
            let offset = u32::try_from(leaf).map_err(|_| {
                CoreError::invalid(format!(
                    "bcd subkey at offset {leaf:#x} does not fit the template"
                ))
            })?;
            let (name, latin1) = self.nk_name(leaf)?;
            entries.push(SubkeyEntry {
                name,
                latin1,
                offset,
            });
        }
        Ok((entries, flat.cells))
    }

    /// Order subkey-list entries the way the registry does: by the
    /// case-insensitive name comparison [`name_cmp`] that
    /// [`Self::find_child`] searches with. Names that fold together keep a
    /// total order via the raw bytes, the encoding flag and the child
    /// offset, so a rewrite is byte-deterministic.
    fn sort_entries(entries: &mut [SubkeyEntry]) {
        entries.sort_by(|a, b| {
            name_cmp(&a.name, a.latin1, &b.name, b.latin1)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.latin1.cmp(&b.latin1))
                .then_with(|| a.offset.cmp(&b.offset))
        });
    }

    /// Insert `child` into the subkey list of `parent`, sorted by name,
    /// growing the list in place when the neighbour cell allows it.
    ///
    /// The list keeps its own tag (`lf`/`lh`/`li`), so its hash convention
    /// is preserved and every entry is hashed the way that tag requires;
    /// an `ri` index root is rewritten as one flat `lf` list because regf
    /// accepts any of the four tags and a flat list needs no index cells.
    /// The `ri` index cells are then released, so no orphaned cells stay
    /// allocated behind the parent.
    pub(crate) fn list_insert(&mut self, parent: usize, child: usize, name: &[u8]) -> Result<()> {
        let nsub = self.nk_u32(parent, 0x14, "subkey count")?;
        let old_list = self.nk_u32(parent, 0x1C, "subkey list")?;
        let mut entries = Vec::new();
        let mut old_cells = Vec::new();
        let mut tag = *b"lf";
        if nsub > 0 {
            if old_list == NONE {
                return Err(CoreError::invalid(format!(
                    "bcd key at offset {parent:#x} counts {nsub} subkeys but has no subkey list"
                )));
            }
            let list = old_list as usize;
            let existing = self.cell_tag(list)?;
            tag = if existing == *b"ri" { *b"lf" } else { existing };
            let (flattened, cells) = self.subkey_entries(list)?;
            if flattened.len() != nsub as usize {
                return Err(CoreError::invalid(format!(
                    "bcd key at offset {parent:#x} counts {nsub} subkeys but its list holds {}",
                    flattened.len()
                )));
            }
            entries = flattened;
            old_cells = cells;
        }
        entries.push(SubkeyEntry {
            name: name.to_vec(),
            // Every name this writer creates is ASCII (see
            // `add_child_key`) and is stored with the latin-1 flag.
            latin1: true,
            offset: u32::try_from(child).map_err(|_| {
                CoreError::invalid(format!(
                    "bcd subkey at offset {child:#x} does not fit the template"
                ))
            })?,
        });
        Self::sort_entries(&mut entries);
        let entry_size = if tag == *b"lf" || tag == *b"lh" { 8 } else { 4 };
        let new_nsub = nsub.checked_add(1).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd key at offset {parent:#x} counts too many subkeys"
            ))
        })?;
        let body_len = (new_nsub as usize)
            .checked_mul(entry_size)
            .and_then(|n| n.checked_add(LIST_ENTRIES))
            .ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd key at offset {parent:#x} subkey list overflows"
                ))
            })?;
        let new_total = Self::cell_total(body_len)?;
        // A flat list (one list cell) grows in place when its neighbour is
        // free; an `ri` tree cannot, because the flat rewrite is wider
        // than the index cell it replaces.
        if old_cells.len() == 1 {
            let list = old_list as usize;
            let file = Self::cell_file(list, "subkey list")?;
            let old_raw = self.read_i32(file, "subkey list size")?;
            let old_total = old_raw.unsigned_abs() as usize;
            if self.try_grow_subkey_list(file, old_total, new_total)? {
                self.write_subkey_list(file, &tag, &entries)?;
                self.store_u32_cell(parent, 0x14, new_nsub, "subkey count")?;
                return Ok(());
            }
        }
        let list = self.alloc(body_len)?;
        let file = Self::cell_file(list, "subkey list")?;
        self.write_subkey_list(file, &tag, &entries)?;
        self.store_u32_cell(parent, 0x14, new_nsub, "subkey count")?;
        self.store_u32_cell(
            parent,
            0x1C,
            u32::try_from(list).map_err(|_| {
                CoreError::invalid(format!(
                    "bcd subkey list at offset {list:#x} does not fit the template"
                ))
            })?,
            "subkey list",
        )?;
        for cell in old_cells {
            self.free_cell(cell)?;
        }
        Ok(())
    }

    /// Unlink the subkey `name` from `parent` and release its `nk` cell.
    ///
    /// Returns `false` when `parent` has no such subkey, which is a
    /// no-op. The subkey list keeps its own tag (`lf`/`lh`/`li`) and is
    /// rewritten in place with the matching entry removed: remaining
    /// entries are compacted toward the front and the list `count` (and
    /// the parent's subkey count) is decremented. Removing an entry always
    /// leaves the used bytes smaller than the cell, so a flat list keeps
    /// its allocated size and needs no grow path. An `ri` index root is
    /// rewritten as one flat `lf` list in a fresh cell (the flat list is
    /// wider than the index cell), and the index cells are then released.
    /// Entries are read with [`Self::subkey_entries`], so nested `ri`
    /// lists are followed, and rewritten with [`Self::write_subkey_list`],
    /// which hashes each entry the way the tag requires.
    pub(crate) fn remove_child(&mut self, parent: usize, name: &[u8]) -> Result<bool> {
        let Some(child) = self.find_child(parent, name)? else {
            return Ok(false);
        };
        let nsub = self.nk_u32(parent, 0x14, "subkey count")?;
        let list = self.nk_u32(parent, 0x1C, "subkey list")?;
        if nsub == 0 || list == NONE {
            return Err(CoreError::invalid(format!(
                "bcd key at offset {parent:#x} counts {nsub} subkeys but has no subkey list"
            )));
        }
        let list = list as usize;
        let existing = self.cell_tag(list)?;
        let tag = if existing == *b"ri" { *b"lf" } else { existing };
        let (mut entries, old_cells) = self.subkey_entries(list)?;
        if entries.len() != nsub as usize {
            return Err(CoreError::invalid(format!(
                "bcd key at offset {parent:#x} counts {nsub} subkeys but its list holds {}",
                entries.len()
            )));
        }
        entries.retain(|entry| entry.offset as usize != child);
        let new_nsub = nsub.checked_sub(1).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd key at offset {parent:#x} has no subkey to remove"
            ))
        })?;
        // A list that repeats this leaf would drop more entries than the
        // one count we decrement, leaving a hive whose count and list
        // disagree. Refuse rather than write that inconsistency.
        if entries.len() != new_nsub as usize {
            return Err(CoreError::invalid(format!(
                "bcd key at offset {parent:#x} lists its subkey at {child:#x} more than once"
            )));
        }
        Self::sort_entries(&mut entries);
        let entry_size = if tag == *b"lf" || tag == *b"lh" { 8 } else { 4 };
        let written = entries
            .len()
            .checked_mul(entry_size)
            .and_then(|n| n.checked_add(LIST_ENTRIES))
            .ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd subkey list at offset {list:#x} overflows written size"
                ))
            })?;
        if new_nsub == 0 {
            self.store_u32_cell(parent, 0x1C, NONE, "subkey list")?;
            for cell in old_cells {
                self.free_cell(cell)?;
            }
        } else if old_cells.len() > 1 {
            // `ri` root: allocate the flat replacement, repoint the parent,
            // then release every index cell the old tree used.
            let body_len = (new_nsub as usize)
                .checked_mul(entry_size)
                .and_then(|n| n.checked_add(LIST_ENTRIES))
                .ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd key at offset {parent:#x} subkey list overflows"
                    ))
                })?;
            let replacement = self.alloc(body_len)?;
            let file = Self::cell_file(replacement, "subkey list")?;
            self.write_subkey_list(file, &tag, &entries)?;
            self.store_u32_cell(
                parent,
                0x1C,
                u32::try_from(replacement).map_err(|_| {
                    CoreError::invalid(format!(
                        "bcd subkey list at offset {replacement:#x} does not fit the template"
                    ))
                })?,
                "subkey list",
            )?;
            for cell in old_cells {
                self.free_cell(cell)?;
            }
        } else {
            let file = Self::cell_file(list, "subkey list")?;
            self.write_subkey_list(file, &tag, &entries)?;
            let old_raw = self.read_i32(file, "subkey list size")?;
            let old_total = old_raw.unsigned_abs() as usize;
            let body_len = old_total.saturating_sub(4);
            if written < body_len {
                let slack_start = file
                    .checked_add(4)
                    .and_then(|b| b.checked_add(written))
                    .ok_or_else(|| {
                        CoreError::invalid(format!(
                            "bcd subkey list at offset {list:#x} overflows slack zeroing"
                        ))
                    })?;
                self.zero_range(slack_start, body_len - written)?;
            }
        }
        self.store_u32_cell(parent, 0x14, new_nsub, "subkey count")?;
        self.free_cell(child)?;
        Ok(true)
    }

    /// Grow a tag-bearing subkey list in place (same neighbour rules
    /// as value lists).
    pub(crate) fn try_grow_subkey_list(
        &mut self,
        file: usize,
        old_total: usize,
        new_total: usize,
    ) -> Result<bool> {
        if new_total <= old_total {
            return Ok(true);
        }
        let extra = new_total.saturating_sub(old_total);
        if extra == 0 {
            return Ok(true);
        }
        let (_, bin_end) = self.bin_bounds(file)?;
        let next = file.checked_add(old_total).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd subkey list at file offset {file:#x} overflows growing"
            ))
        })?;
        if next >= bin_end {
            return Ok(false);
        }
        let raw = self.read_i32(next, "neighbour cell size")?;
        if raw <= 0 {
            return Ok(false);
        }
        let free = raw as usize;
        if free < extra {
            return Ok(false);
        }
        let rest = free.saturating_sub(extra);
        if rest != 0 && rest < MIN_CELL {
            return Ok(false);
        }
        let grown = i32::try_from(new_total).map_err(|_| {
            CoreError::invalid(format!(
                "registry hive has no room for a {new_total}-byte subkey list"
            ))
        })?;
        self.store_at(file, &(-grown).to_le_bytes(), "grown subkey list size")?;
        let absorbed = file.checked_add(old_total).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd subkey list at file offset {file:#x} overflows zeroing"
            ))
        })?;
        self.zero_range(absorbed, extra)?;
        if rest == 0 {
            return Ok(true);
        }
        let free_file = next.checked_add(extra).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd subkey list at file offset {file:#x} overflows splitting"
            ))
        })?;
        let rest_size = i32::try_from(rest).map_err(|_| {
            CoreError::invalid(format!(
                "registry hive has no room for a {rest}-byte free cell"
            ))
        })?;
        self.store_at(free_file, &rest_size.to_le_bytes(), "free cell size")?;
        self.zero_body(free_file, rest.saturating_sub(4))?;
        Ok(true)
    }

    /// Write a full subkey list body (tag, count, sorted entries).
    ///
    /// Each hash is recomputed from the entry's stored name with the
    /// convention the tag names — `lf_hash` for `lf`, [`lh_hash`] for
    /// `lh` — so a list can never mix the two, and an `lh` list that
    /// previously carried `lf` hashes is repaired by the next rewrite.
    pub(crate) fn write_subkey_list(
        &mut self,
        file: usize,
        tag: &[u8; 2],
        entries: &[SubkeyEntry],
    ) -> Result<()> {
        let count = u16::try_from(entries.len()).map_err(|_| {
            CoreError::invalid(format!(
                "bcd subkey list at file offset {file:#x} counts too many entries"
            ))
        })?;
        let hashed = tag == b"lf" || tag == b"lh";
        let body = file.checked_add(4).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd subkey list at file offset {file:#x} overflows writing"
            ))
        })?;
        self.store_at(body, tag, "subkey list tag")?;
        self.store_u16(
            body.checked_add(LIST_COUNT).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd subkey list at file offset {file:#x} overflows"
                ))
            })?,
            count,
            "subkey list count",
        )?;
        let mut at = body.checked_add(LIST_ENTRIES).ok_or_else(|| {
            CoreError::invalid(format!(
                "bcd subkey list at file offset {file:#x} overflows"
            ))
        })?;
        for entry in entries {
            self.store_u32(at, entry.offset, "subkey list entry")?;
            at = at.checked_add(4).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bcd subkey list at file offset {file:#x} overflows"
                ))
            })?;
            if hashed {
                let hash = if tag == b"lf" {
                    lf_hash(&entry.name)
                } else {
                    lh_hash(&entry.name, entry.latin1)
                };
                self.store_u32(at, hash, "subkey list hash")?;
                at = at.checked_add(4).ok_or_else(|| {
                    CoreError::invalid(format!(
                        "bcd subkey list at file offset {file:#x} overflows"
                    ))
                })?;
            }
        }
        Ok(())
    }

    /// Ensure the `Elements\{id}` subkey exists, cloning the first
    /// sibling element as the `nk` model when there is one.
    pub(crate) fn ensure_element(&mut self, elements: usize, id: u32) -> Result<usize> {
        let name = element_name(id);
        if let Some(found) = self.find_child(elements, &name)? {
            return Ok(found);
        }
        let model = self.first_child(elements)?;
        let cell = self.add_child_key(elements, &name, model)?;
        Ok(cell)
    }

    /// Set one BCD element: ensure the `Elements\{id}` subkey, then
    /// set or add its `Element` value.
    pub(crate) fn set_element(
        &mut self,
        elements: usize,
        id: u32,
        vtype: u32,
        data: &[u8],
    ) -> Result<()> {
        let key = self.ensure_element(elements, id)?;
        match self.find_value(key, b"Element")? {
            Some(vk) => self.set_value_data(vk, vtype, data),
            None => {
                self.add_value(key, b"Element", vtype, data)?;
                Ok(())
            }
        }
    }

    /// Set a `REG_SZ` element from text.
    pub(crate) fn set_element_sz(&mut self, elements: usize, id: u32, text: &str) -> Result<()> {
        let data = utf16_nul(text);
        self.set_element(elements, id, REG_SZ, &data)
    }

    /// Set a `REG_MULTI_SZ` element from GUID strings.
    pub(crate) fn set_element_multisz(
        &mut self,
        elements: usize,
        id: u32,
        items: &[&str],
    ) -> Result<()> {
        let data = utf16_multisz(items);
        self.set_element(elements, id, REG_MULTI_SZ, &data)
    }

    /// Set a `REG_BINARY` element from raw bytes.
    pub(crate) fn set_element_binary(
        &mut self,
        elements: usize,
        id: u32,
        data: &[u8],
    ) -> Result<()> {
        self.set_element(elements, id, REG_BINARY, data)
    }

    /// Recompute the header checksum over the current bytes.
    pub(crate) fn update_checksum(&mut self) -> Result<()> {
        let computed = Self::header_checksum(&self.buf).ok_or_else(|| {
            CoreError::invalid("registry hive ends before the header checksum".to_string())
        })?;
        self.store_u32(HDR_CHECKSUM, computed, "header checksum")
    }

    /// Consume the hive into its bytes.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Borrow the hive bytes without consuming.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        self.buf.clone()
    }

    /// Find a key by a path of names from the root, one `find_child`
    /// step per part. An empty path names the root itself.
    pub(crate) fn find_path(&self, path: &[&[u8]]) -> Result<Option<usize>> {
        let mut current = self.root();
        for part in path.iter().copied() {
            let Some(next) = self.find_child(current, part)? else {
                return Ok(None);
            };
            current = next;
        }
        Ok(Some(current))
    }

    /// Read one named value under `key`: the (`type`, bytes) pair,
    /// following the data cell unless the value is inline.
    pub(crate) fn read_value(&self, key: usize, name: &[u8]) -> Result<Option<(u32, Vec<u8>)>> {
        let Some(vk) = self.find_value(key, name)? else {
            return Ok(None);
        };
        Ok(Some(self.value_data(vk)?))
    }

    /// Overwrite the data of an existing named value under `key`.
    /// Refuses with `InvalidInput` naming the value when it is absent;
    /// callers that create-on-absent use `add_value` for that path.
    pub(crate) fn set_value(
        &mut self,
        key: usize,
        name: &[u8],
        vtype: u32,
        data: &[u8],
    ) -> Result<()> {
        let Some(vk) = self.find_value(key, name)? else {
            let display = String::from_utf8_lossy(name);
            return Err(CoreError::invalid(format!(
                "bcd key at offset {key:#x} has no value {display} to update"
            )));
        };
        self.set_value_data(vk, vtype, data)
    }
}

/// Write `bytes` at `at` inside a fixed `nk` image under construction.
pub(crate) fn write_field<const N: usize>(
    image: &mut [u8; N],
    at: usize,
    bytes: &[u8],
    what: &str,
) -> Result<()> {
    let end = at
        .checked_add(bytes.len())
        .ok_or_else(|| CoreError::invalid(format!("bcd key image overflows writing {what}")))?;
    if end > N {
        return Err(CoreError::invalid(format!(
            "bcd key image is {N} bytes, too short for {what} at offset {at:#x}"
        )));
    }
    let Some(window) = image.get_mut(at..end) else {
        return Err(CoreError::invalid(format!(
            "bcd key image window vanished writing {what}"
        )));
    };
    window.copy_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// A valid hive with trailing zero padding (like a real `SYSTEM` hive)
    /// must parse at its declared bin extent, not at the padded buffer
    /// length, so a later `append_hbin` lands right after the bins.
    #[test]
    fn padded_hive_parses_at_declared_extent_and_appends_without_hole() {
        // Minimal two-bin hive with a `ROOT` root, mirroring the `to_go`
        // fixtures: header declares 0x2000 bytes of bins, buffer is 0x3000.
        let mut buf = vec![0u8; 0x200];
        buf[0..4].copy_from_slice(b"regf");
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf[8..12].copy_from_slice(&1u32.to_le_bytes());
        buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        buf[0x18..0x1C].copy_from_slice(&3u32.to_le_bytes());
        buf[HDR_ROOT..HDR_ROOT + 4].copy_from_slice(&0x20u32.to_le_bytes());
        buf[HDR_BIN_LENGTH..HDR_BIN_LENGTH + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        buf.resize(0x3000, 0);
        buf[0x1000..0x1004].copy_from_slice(b"hbin");
        buf[0x1004..0x1008].copy_from_slice(&0u32.to_le_bytes());
        buf[0x1008..0x100C].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[0x2000..0x2004].copy_from_slice(b"hbin");
        buf[0x2004..0x2008].copy_from_slice(&0u32.to_le_bytes());
        buf[0x2008..0x200C].copy_from_slice(&0x1000u32.to_le_bytes());
        let root_file = 0x1020usize;
        buf[root_file..root_file + 4].copy_from_slice(&(-88i32).to_le_bytes());
        buf[root_file + 4..root_file + 6].copy_from_slice(b"nk");
        buf[root_file + 6..root_file + 8].copy_from_slice(&NK_COMPRESSED.to_le_bytes());
        buf[root_file + 0x14..root_file + 0x18].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x20..root_file + 0x24].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x2C..root_file + 0x30].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x34..root_file + 0x38].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x4C..root_file + 0x4E].copy_from_slice(&4u16.to_le_bytes());
        buf[root_file + 0x50..root_file + 0x54].copy_from_slice(b"ROOT");
        let free_file = root_file + 88;
        let free_size = 0x1000u32 - 0x20 - 88;
        buf[free_file..free_file + 4].copy_from_slice(&(free_size as i32).to_le_bytes());
        let free2 = 0x2020usize;
        buf[free2..free2 + 4].copy_from_slice(&(HBIN_USABLE as i32).to_le_bytes());
        let checksum = Hive::header_checksum(&buf).expect("fixture header must checksum");
        buf[HDR_CHECKSUM..HDR_CHECKSUM + 4].copy_from_slice(&checksum.to_le_bytes());

        // Trailing zero padding past the declared bins, like the real
        // `SYSTEM` hive's 242 176 bytes of zeros.
        let mut padded = buf.clone();
        padded.extend_from_slice(&vec![0u8; 8192]);
        assert!(padded.len() > BIN_BASE + 0x2000);

        let mut hive = Hive::parse(&padded).expect("padded hive must parse");
        // The in-memory extent is the declared bins, not the padded buffer.
        assert_eq!(hive.to_bytes().len(), BIN_BASE + 0x2000);
        assert_eq!(
            hive.read_u32(HDR_BIN_LENGTH, "header hive-bin length")
                .expect("bin length must read"),
            0x2000
        );
        assert!(hive.free_space() > 0);
        hive.check_bins().expect("declared bins must tile");

        // Appending must land right after the declared bins, leaving no hole.
        hive.append_hbin().expect("append must succeed");
        let out = hive.to_bytes();
        assert_eq!(out.len(), BIN_BASE + 0x3000);
        assert_eq!(&out[0x3000..0x3004], b"hbin");
        assert_eq!(
            u32::from_le_bytes(
                out[HDR_BIN_LENGTH..HDR_BIN_LENGTH + 4]
                    .try_into()
                    .expect("len")
            ),
            0x3000
        );
        hive.update_checksum().expect("checksum must store");
        Hive::parse(&hive.to_bytes()).expect("appended hive must re-parse");
    }

    /// Removing subkeys leaves the allocated subkey list cell with
    /// spare capacity; a subsequent child insertion where the new
    /// requirement is <= the existing cell size must succeed in place
    /// rather than refusing with "cannot shrink". Removing all children
    /// must release the list cell and reset the subkey list pointer to
    /// `NONE`.
    #[test]
    fn subkey_list_retains_capacity_and_allows_reinsert_after_removal() {
        let mut buf = vec![0u8; 0x200];
        buf[0..4].copy_from_slice(b"regf");
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf[8..12].copy_from_slice(&1u32.to_le_bytes());
        buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        buf[0x18..0x1C].copy_from_slice(&3u32.to_le_bytes());
        buf[HDR_ROOT..HDR_ROOT + 4].copy_from_slice(&0x20u32.to_le_bytes());
        buf[HDR_BIN_LENGTH..HDR_BIN_LENGTH + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        buf.resize(0x3000, 0);
        buf[0x1000..0x1004].copy_from_slice(b"hbin");
        buf[0x1004..0x1008].copy_from_slice(&0u32.to_le_bytes());
        buf[0x1008..0x100C].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[0x2000..0x2004].copy_from_slice(b"hbin");
        buf[0x2004..0x2008].copy_from_slice(&0u32.to_le_bytes());
        buf[0x2008..0x200C].copy_from_slice(&0x1000u32.to_le_bytes());
        let root_file = 0x1020usize;
        buf[root_file..root_file + 4].copy_from_slice(&(-88i32).to_le_bytes());
        buf[root_file + 4..root_file + 6].copy_from_slice(b"nk");
        buf[root_file + 6..root_file + 8].copy_from_slice(&NK_COMPRESSED.to_le_bytes());
        buf[root_file + 0x14..root_file + 0x18].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x20..root_file + 0x24].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x2C..root_file + 0x30].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x34..root_file + 0x38].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x4C..root_file + 0x4E].copy_from_slice(&4u16.to_le_bytes());
        buf[root_file + 0x50..root_file + 0x54].copy_from_slice(b"ROOT");
        let free_file = root_file + 88;
        let free_size = 0x1000u32 - 0x20 - 88;
        buf[free_file..free_file + 4].copy_from_slice(&(free_size as i32).to_le_bytes());
        let free2 = 0x2020usize;
        buf[free2..free2 + 4].copy_from_slice(&(HBIN_USABLE as i32).to_le_bytes());
        let checksum = Hive::header_checksum(&buf).expect("fixture header must checksum");
        buf[HDR_CHECKSUM..HDR_CHECKSUM + 4].copy_from_slice(&checksum.to_le_bytes());
        let mut hive = Hive::parse(&buf).expect("hand-built fixture must parse");

        let root = hive.root();
        // Add 5 children so the subkey list is allocated for 5 entries.
        for name in [b"sub1", b"sub2", b"sub3", b"sub4", b"sub5"] {
            hive.add_child_key(root, name, None).expect("add child");
        }
        assert_eq!(hive.nk_u32(root, 0x14, "nsub").expect("nsub"), 5);

        // Remove two children so count is 3. The allocated list cell size
        // stays sized for 5 entries.
        assert!(hive.remove_child(root, b"sub2").expect("remove sub2"));
        assert!(hive.remove_child(root, b"sub4").expect("remove sub4"));
        assert_eq!(hive.nk_u32(root, 0x14, "nsub").expect("nsub"), 3);

        // Inserting a new child (nsub 3 -> 4) needs fewer bytes than the
        // cell already holds (sized for 5). This previously raised "cannot shrink".
        hive.add_child_key(root, b"sub6", None)
            .expect("insert sub6 into shrunk list");
        assert_eq!(hive.nk_u32(root, 0x14, "nsub").expect("nsub"), 4);

        assert!(hive.find_child(root, b"sub1").expect("find").is_some());
        assert!(hive.find_child(root, b"sub2").expect("find").is_none());
        assert!(hive.find_child(root, b"sub3").expect("find").is_some());
        assert!(hive.find_child(root, b"sub4").expect("find").is_none());
        assert!(hive.find_child(root, b"sub5").expect("find").is_some());
        assert!(hive.find_child(root, b"sub6").expect("find").is_some());

        // Remove all remaining children: list must be released to NONE.
        for name in [b"sub1", b"sub3", b"sub5", b"sub6"] {
            assert!(hive.remove_child(root, name).expect("remove"));
        }
        assert_eq!(hive.nk_u32(root, 0x14, "nsub").expect("nsub"), 0);
        assert_eq!(hive.nk_u32(root, 0x1C, "list").expect("list"), NONE);

        // Can insert again from 0 subkeys.
        hive.add_child_key(root, b"fresh", None)
            .expect("add fresh child");
        assert_eq!(hive.nk_u32(root, 0x14, "nsub").expect("nsub"), 1);
        assert!(hive.find_child(root, b"fresh").expect("find").is_some());

        hive.update_checksum().expect("checksum");
        let bytes = hive.to_bytes();
        let reparsed = Hive::parse(&bytes).expect("reparse");
        reparsed.check_bins().expect("bins tile");
    }

    /// Allocate a subkey-list cell tagged `tag` holding `entries`, written
    /// by the same writer production uses.
    fn alloc_list(hive: &mut Hive, tag: &[u8; 2], entries: &[SubkeyEntry]) -> usize {
        let entry_size = if tag == b"lf" || tag == b"lh" { 8 } else { 4 };
        let body = entries
            .len()
            .checked_mul(entry_size)
            .and_then(|n| n.checked_add(LIST_ENTRIES))
            .expect("subkey list body does not overflow");
        let cell = hive.alloc(body).expect("subkey list cell");
        let file = Hive::cell_file(cell, "subkey list").expect("cell file");
        hive.write_subkey_list(file, tag, entries)
            .expect("subkey list body");
        cell
    }

    /// Allocate an `ri` index cell whose entries are `offsets`.
    fn alloc_index(hive: &mut Hive, offsets: &[u32]) -> usize {
        let body = offsets
            .len()
            .checked_mul(4)
            .and_then(|n| n.checked_add(LIST_ENTRIES))
            .expect("index body does not overflow");
        let cell = hive.alloc(body).expect("index cell");
        let file = Hive::cell_file(cell, "index cell").expect("cell file");
        hive.store_at(file + 4, b"ri", "index tag").expect("tag");
        hive.store_u16(
            file + 4 + LIST_COUNT,
            u16::try_from(offsets.len()).expect("index count fits"),
            "index count",
        )
        .expect("count");
        for (index, offset) in offsets.iter().enumerate() {
            hive.store_u32(file + 4 + LIST_ENTRIES + index * 4, *offset, "index entry")
                .expect("index entry");
        }
        cell
    }

    /// Point entry `index` of the `ri` cell at `cell` at `offset`.
    fn set_index_entry(hive: &mut Hive, cell: usize, index: usize, offset: usize) {
        let file = Hive::cell_file(cell, "index cell").expect("cell file");
        hive.store_u32(
            file + 4 + LIST_ENTRIES + index * 4,
            u32::try_from(offset).expect("index offset fits"),
            "index entry",
        )
        .expect("index entry");
    }

    /// Re-tag `parent`'s subkey list as a two-level `ri` tree: a root `ri`
    /// pointing at a nested `ri` (which holds the first `first_group`
    /// leaves in one `lf` list) and at a second `lf` list for the rest.
    /// Returns the root index cell; leaves and the parent's subkey count
    /// are unchanged.
    fn make_two_level_ri(hive: &mut Hive, parent: usize, first_group: usize) -> usize {
        let nsub = hive
            .nk_u32(parent, 0x14, "subkey count")
            .expect("subkey count");
        let list = hive
            .nk_u32(parent, 0x1C, "subkey list")
            .expect("subkey list") as usize;
        let (mut entries, cells) = hive.subkey_entries(list).expect("subkey entries");
        assert_eq!(cells.len(), 1, "fixture list starts flat");
        assert_eq!(entries.len(), nsub as usize, "fixture count agrees");
        let tail = entries.split_off(first_group);
        let head_list = alloc_list(hive, b"lf", &entries);
        let tail_list = alloc_list(hive, b"lf", &tail);
        let nested = alloc_index(hive, &[u32::try_from(head_list).expect("offset fits")]);
        let root = alloc_index(
            hive,
            &[
                u32::try_from(nested).expect("offset fits"),
                u32::try_from(tail_list).expect("offset fits"),
            ],
        );
        hive.store_u32_cell(
            parent,
            0x1C,
            u32::try_from(root).expect("offset fits"),
            "subkey list",
        )
        .expect("repoint the parent");
        hive.free_cell(list).expect("release the old flat list");
        root
    }

    /// The documented `lh` hash, computed independently of the
    /// implementation: start at 0 and run `hash = hash * 37 + upper(unit)`
    /// with ASCII-only upper-casing.
    fn reference_lh(units: impl Iterator<Item = u16>) -> u32 {
        let mut hash = 0u32;
        for unit in units {
            let upper = if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) {
                unit - u16::from(b'a' - b'A')
            } else {
                unit
            };
            hash = hash.wrapping_mul(37).wrapping_add(u32::from(upper));
        }
        hash
    }

    /// Tags of every allocated cell, walked the way `check_bins` does.
    fn allocated_tags(hive: &Hive) -> Vec<[u8; 2]> {
        let mut tags = Vec::new();
        let mut bin = BIN_BASE;
        while bin < hive.buf.len() {
            let size = hive.read_i32(bin + 8, "hive bin size").expect("bin size") as usize;
            let bin_end = bin + size;
            let mut cur = bin + HBIN_HEAD;
            while cur < bin_end {
                let raw = hive.read_i32(cur, "cell size").expect("cell size");
                if raw < 0 {
                    tags.push(hive.cell_tag(cur - CELL_BASE).expect("cell tag"));
                }
                cur += raw.unsigned_abs() as usize;
            }
            bin = bin_end;
        }
        tags
    }

    /// The child names of `parent` in stored list order.
    fn ordered_names(hive: &Hive, parent: usize) -> Vec<Vec<u8>> {
        let nsub = hive
            .nk_u32(parent, 0x14, "subkey count")
            .expect("subkey count");
        if nsub == 0 {
            return Vec::new();
        }
        let list = hive
            .nk_u32(parent, 0x1C, "subkey list")
            .expect("subkey list") as usize;
        hive.list_leaves(list)
            .expect("subkey leaves")
            .into_iter()
            .map(|child| hive.nk_name(child).expect("child name").0)
            .collect()
    }

    /// Re-store the `nk` at `key` with its name widened to UTF-16LE and the
    /// `NK_COMPRESSED` flag cleared, repoint `parent`'s list at the copy
    /// and release the original: the shape a key whose name is not latin-1
    /// carries. Returns the new key cell.
    fn widen_name(hive: &mut Hive, parent: usize, key: usize) -> usize {
        let (name, latin1) = hive.nk_name(key).expect("key name");
        assert!(latin1, "fixture key starts latin-1");
        let mut widened = Vec::with_capacity(name.len().saturating_mul(2));
        for byte in &name {
            widened.extend_from_slice(&u16::from(*byte).to_le_bytes());
        }
        let key_file = Hive::cell_file(key, "key").expect("cell file");
        let image: [u8; NK_FIXED] = hive.read_at(key_file + 4, "key image").expect("key image");
        let cell = hive.alloc(NK_FIXED + widened.len()).expect("key copy");
        let file = Hive::cell_file(cell, "key copy").expect("cell file");
        hive.store_at(file + 4, &image, "key image")
            .expect("key image");
        hive.store_u16(file + 4 + 0x02, 0, "key flags")
            .expect("key flags");
        hive.store_u16(
            file + 4 + NK_NAMELEN,
            u16::try_from(widened.len()).expect("name fits"),
            "key name length",
        )
        .expect("key name length");
        hive.store_at(file + 4 + NK_NAME, &widened, "key name")
            .expect("key name");

        let list = hive
            .nk_u32(parent, 0x1C, "subkey list")
            .expect("subkey list") as usize;
        let (mut entries, cells) = hive.subkey_entries(list).expect("subkey entries");
        assert_eq!(cells.len(), 1, "fixture list stays flat");
        let entry = entries
            .iter_mut()
            .find(|entry| entry.offset as usize == key)
            .expect("entry for the key");
        entry.name = widened;
        entry.latin1 = false;
        entry.offset = u32::try_from(cell).expect("offset fits");
        let file = Hive::cell_file(list, "subkey list").expect("cell file");
        hive.write_subkey_list(file, b"lf", &entries)
            .expect("rewrite the list");
        hive.free_cell(key).expect("release the original key");
        cell
    }

    /// Windows indexes a key with many subkeys as `ri` index cells whose
    /// entries point at other subkey lists, not at keys. Reading every
    /// entry as an `nk` rejected those hives outright.
    #[test]
    fn ri_index_lists_are_followed_when_looking_up_keys() {
        let mut hive = two_bin_hive();
        let root = hive.root();
        for name in [b"Aaa", b"Bbb", b"Ccc", b"Ddd", b"Eee", b"Fff"] {
            hive.add_child_key(root, name, None).expect("add child");
        }
        let root_index = make_two_level_ri(&mut hive, root, 3);
        assert_eq!(
            hive.nk_u32(root, 0x1C, "subkey list").expect("list"),
            u32::try_from(root_index).expect("offset fits"),
            "the parent points at the ri root"
        );
        assert_eq!(hive.cell_tag(root_index).expect("tag"), *b"ri");
        // Only the list shape changed: the parent still counts its subkeys.
        assert_eq!(hive.nk_u32(root, 0x14, "subkey count").expect("nsub"), 6);

        let names: [&[u8]; 6] = [b"Aaa", b"Bbb", b"Ccc", b"Ddd", b"Eee", b"Fff"];
        let leaves = hive.list_leaves(root_index).expect("flattened leaves");
        assert_eq!(leaves.len(), 6);
        for (index, name) in names.iter().enumerate() {
            assert_eq!(
                hive.nk_name(leaves[index]).expect("child name").0,
                name.to_vec(),
                "leaf {index} keeps its order"
            );
            assert!(
                hive.find_child(root, name).expect("find child").is_some(),
                "find_child must reach {name:?} behind the nested ri"
            );
        }
        assert!(
            hive.find_child(root, b"Ggg").expect("find child").is_none(),
            "a missing key stays missing"
        );
        assert_eq!(
            hive.first_child(root).expect("first child"),
            Some(leaves[0]),
            "first_child returns the first flattened leaf"
        );
        assert_eq!(
            hive.list_child(root_index, 5).expect("entry"),
            Some(leaves[5]),
            "index-addressed enumeration flattens too"
        );
        assert_eq!(hive.list_child(root_index, 6).expect("entry"), None);

        hive.update_checksum().expect("checksum");
        let bytes = hive.to_bytes();
        Hive::parse(&bytes).expect("ri-rooted hive must re-parse");
    }

    /// Favourites of a hostile hive: a list that reaches itself would loop
    /// forever, and an unbounded `ri` chain would recurse until the stack
    /// died. Both must surface as `InvalidInput`, not as a hang or panic.
    #[test]
    fn ri_cycles_and_excess_depth_are_refused() {
        let mut hive = two_bin_hive();
        let root = hive.root();
        hive.add_child_key(root, b"Only", None).expect("add child");
        let list = hive.nk_u32(root, 0x1C, "subkey list").expect("subkey list") as usize;
        let (entries, _) = hive.subkey_entries(list).expect("subkey entries");
        let leaf_list = alloc_list(&mut hive, b"lf", &entries);

        // A root `ri` whose only entry is itself.
        let cyclic = alloc_index(&mut hive, &[0]);
        set_index_entry(&mut hive, cyclic, 0, cyclic);
        hive.store_u32_cell(
            root,
            0x1C,
            u32::try_from(cyclic).expect("offset fits"),
            "subkey list",
        )
        .expect("repoint the parent");
        let err = hive
            .find_child(root, b"Only")
            .expect_err("a cycle must be refused");
        assert!(matches!(err, CoreError::InvalidInput { .. }), "{err}");
        assert!(err.to_string().contains("cycle"), "{err}");
        assert!(
            hive.first_child(root).is_err(),
            "first_child must refuse the cycle"
        );
        assert!(
            hive.add_child_key(root, b"Other", None).is_err(),
            "an insert must refuse to rewrite a cyclic list"
        );
        // The refusal is a read-side guard: the cells still tile and parse.
        hive.update_checksum().expect("checksum");
        Hive::parse(&hive.to_bytes()).expect("cyclic hive still parses");

        // A chain deeper than the bound.
        let mut chain = Vec::new();
        for _ in 0..LIST_MAX_DEPTH + 2 {
            chain.push(alloc_index(&mut hive, &[0]));
        }
        for pair in chain.windows(2) {
            set_index_entry(&mut hive, pair[0], 0, pair[1]);
        }
        set_index_entry(&mut hive, chain[chain.len() - 1], 0, leaf_list);
        hive.store_u32_cell(
            root,
            0x1C,
            u32::try_from(chain[0]).expect("offset fits"),
            "subkey list",
        )
        .expect("repoint the parent");
        let err = hive
            .find_child(root, b"Only")
            .expect_err("an over-deep chain must be refused");
        assert!(matches!(err, CoreError::InvalidInput { .. }), "{err}");
        assert!(err.to_string().contains("deep"), "{err}");
    }

    /// The `lh` hash is the documented multiply-by-37 fold over the whole
    /// name, not the `lf` first-four-bytes word.
    #[test]
    fn lh_hash_follows_the_documented_multiply_by_37_convention() {
        let latin1_names: [&[u8]; 6] = [
            b"System",
            b"Description",
            b"Elements",
            b"a",
            b"PnpManager",
            b"~!@#",
        ];
        for name in latin1_names {
            let expected = reference_lh(name.iter().copied().map(u16::from));
            assert_eq!(lh_hash(name, true), expected, "latin-1 {name:?}");
        }
        for text in ["System", "Description", "\u{c9}l\u{e9}ments"] {
            let units: Vec<u16> = text.encode_utf16().collect();
            let mut bytes = Vec::with_capacity(units.len().saturating_mul(2));
            for unit in &units {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            let expected = reference_lh(units.iter().copied());
            assert_eq!(lh_hash(&bytes, false), expected, "utf-16 {text:?}");
        }
        // The two conventions are genuinely different, so a list that mixes
        // them is a bug these values can catch.
        assert_eq!(lf_hash(b"System"), u32::from_le_bytes(*b"Syst"));
        assert_ne!(lh_hash(b"System", true), lf_hash(b"System"));
    }

    /// A list tagged `lh` must carry the whole-name hash: `list_insert`
    /// rewrites every entry with the tag's own convention instead of
    /// stamping `lf` hashes into an `lh` list.
    #[test]
    fn lh_tagged_lists_store_the_multiply_by_37_hash() {
        let mut hive = two_bin_hive();
        let root = hive.root();
        hive.add_child_key(root, b"Alpha", None).expect("add child");
        hive.add_child_key(root, b"Beta", None).expect("add child");

        // Re-tag the existing list as `lh`, as a real hive may ship it.
        let list = hive.nk_u32(root, 0x1C, "subkey list").expect("subkey list") as usize;
        let (entries, cells) = hive.subkey_entries(list).expect("subkey entries");
        assert_eq!(cells.len(), 1, "fixture list stays flat");
        let lh = alloc_list(&mut hive, b"lh", &entries);
        hive.store_u32_cell(root, 0x1C, u32::try_from(lh).expect("fits"), "subkey list")
            .expect("repoint the parent");
        hive.free_cell(list).expect("release the old lf list");

        // An insert keeps the `lh` tag and must not mix conventions.
        hive.add_child_key(root, b"System", None)
            .expect("insert into an lh list");
        let list = hive.nk_u32(root, 0x1C, "subkey list").expect("subkey list") as usize;
        assert_eq!(hive.cell_tag(list).expect("tag"), *b"lh");
        let (count, entry_size, entries_off, hashed) = hive.list_head(list).expect("list head");
        assert!(hashed, "an lh list carries hashes");
        assert_eq!(entry_size, 8);
        assert_eq!(count, 3);
        for index in 0..count {
            let at = entries_off + (index as usize) * 8;
            let child = hive.read_u32(at, "entry").expect("entry") as usize;
            let stored = hive.read_u32(at + 4, "hash").expect("hash");
            let (name, latin1) = hive.nk_name(child).expect("child name");
            assert!(latin1, "child names stay latin-1");
            let expected = reference_lh(name.iter().copied().map(u16::from));
            assert_eq!(stored, expected, "lh hash for {name:?}");
            assert_ne!(
                stored,
                lf_hash(&name),
                "an lh list must never store the lf hash"
            );
        }
    }

    /// Registry key names are case-insensitive: a stored `Description`
    /// answers to `description`, and a UTF-16LE name answers to an ASCII
    /// want in any case.
    #[test]
    fn key_lookup_ignores_ascii_case_in_both_encodings() {
        let mut hive = two_bin_hive();
        let root = hive.root();
        let description = hive
            .add_child_key(root, b"Description", None)
            .expect("add child");
        let elements = hive
            .add_child_key(root, b"Elements", None)
            .expect("add child");

        assert_eq!(
            hive.find_child(root, b"description").expect("find"),
            Some(description)
        );
        assert_eq!(
            hive.find_child(root, b"DESCRIPTION").expect("find"),
            Some(description)
        );

        let widened = widen_name(&mut hive, root, elements);
        assert_eq!(
            hive.find_child(root, b"ELEMENTS").expect("find"),
            Some(widened),
            "a UTF-16LE name matches an uppercased ASCII want"
        );
        assert_eq!(
            hive.find_child(root, b"elements").expect("find"),
            Some(widened)
        );

        assert!(hive.find_child(root, b"Element").expect("find").is_none());
        assert!(
            hive.find_child(root, b"Descriptio")
                .expect("find")
                .is_none()
        );
    }

    /// New subkeys land in the order the registry itself keeps: the
    /// case-insensitive comparison, not raw byte order (which would put
    /// every uppercase name before every lowercase one).
    #[test]
    fn list_insert_orders_names_case_insensitively() {
        let mut hive = two_bin_hive();
        let root = hive.root();
        for name in [b"beta".as_slice(), b"Alpha", b"gamma", b"Delta"] {
            hive.add_child_key(root, name, None).expect("add child");
        }
        let expected = vec![
            b"Alpha".to_vec(),
            b"beta".to_vec(),
            b"Delta".to_vec(),
            b"gamma".to_vec(),
        ];
        assert_eq!(ordered_names(&hive, root), expected);

        // A case-insensitive removal keeps the same order on re-insert.
        assert!(hive.remove_child(root, b"delta").expect("remove"));
        assert_eq!(
            ordered_names(&hive, root),
            vec![b"Alpha".to_vec(), b"beta".to_vec(), b"gamma".to_vec()]
        );
        // `add_child_key` stores the name it is handed verbatim, so the
        // re-added key keeps its lowercase spelling while still sorting
        // where `Delta` did: the order follows `name_cmp`, not the bytes.
        let readded = hive.add_child_key(root, b"delta", None).expect("re-add");
        assert_eq!(
            ordered_names(&hive, root),
            vec![
                b"Alpha".to_vec(),
                b"beta".to_vec(),
                b"delta".to_vec(),
                b"gamma".to_vec()
            ]
        );
        // And a differently cased query still reaches the stored name.
        assert_eq!(
            hive.find_child(root, b"DELTA").expect("find"),
            Some(readded)
        );
    }

    /// Removing from an `ri`-rooted parent flattens the list, drops only
    /// the named leaf and releases every index cell it replaced.
    #[test]
    fn remove_child_flattens_an_ri_root_and_spares_other_leaves() {
        let mut hive = two_bin_hive();
        let root = hive.root();
        for name in [b"Aaa", b"Bbb", b"Ccc", b"Ddd", b"Eee"] {
            hive.add_child_key(root, name, None).expect("add child");
        }
        make_two_level_ri(&mut hive, root, 2);

        assert!(
            hive.remove_child(root, b"Ddd").expect("remove child"),
            "the leaf behind the tail list is removed"
        );
        assert_eq!(hive.nk_u32(root, 0x14, "subkey count").expect("nsub"), 4);
        let list = hive.nk_u32(root, 0x1C, "subkey list").expect("subkey list") as usize;
        assert_eq!(
            hive.cell_tag(list).expect("tag"),
            *b"lf",
            "an ri root is rewritten as one flat lf list"
        );
        assert_eq!(hive.list_head(list).expect("list head").0, 4);
        let expected: BTreeSet<Vec<u8>> = [b"Aaa", b"Bbb", b"Ccc", b"Eee"]
            .iter()
            .map(|name| name.to_vec())
            .collect();
        assert_eq!(child_names(&hive, root), expected);
        assert!(hive.find_child(root, b"Ddd").expect("find").is_none());
        assert!(
            !allocated_tags(&hive).iter().any(|tag| tag == b"ri"),
            "the replaced index cells must be released, not orphaned"
        );

        // A missing name is a no-op that leaves the hive untouched.
        let before = hive.to_bytes();
        assert!(!hive.remove_child(root, b"Ddd").expect("remove missing"));
        assert_eq!(hive.to_bytes(), before, "a miss must not write");

        hive.update_checksum().expect("checksum");
        let bytes = hive.to_bytes();
        let reparsed = Hive::parse(&bytes).expect("flattened hive must re-parse");
        reparsed.check_bins().expect("bins tile");
    }

    /// A corrupt list that names the same leaf twice would lose two entries
    /// while only one count is decremented, leaving a count/list mismatch.
    /// The removal refuses before writing anything.
    #[test]
    fn remove_child_refuses_a_list_that_repeats_a_leaf() {
        let mut hive = two_bin_hive();
        let root = hive.root();
        let alpha = hive.add_child_key(root, b"Alpha", None).expect("add child");
        hive.add_child_key(root, b"Beta", None).expect("add child");
        let list = hive.nk_u32(root, 0x1C, "subkey list").expect("subkey list") as usize;
        let (entries, _) = hive.subkey_entries(list).expect("subkey entries");
        let alpha = entries
            .iter()
            .find(|entry| entry.offset as usize == alpha)
            .expect("entry for Alpha");
        // Count (2) still matches the list; the corruption is the repeat.
        let duplicated = [
            SubkeyEntry {
                name: alpha.name.clone(),
                latin1: alpha.latin1,
                offset: alpha.offset,
            },
            SubkeyEntry {
                name: alpha.name.clone(),
                latin1: alpha.latin1,
                offset: alpha.offset,
            },
        ];
        let file = Hive::cell_file(list, "subkey list").expect("cell file");
        hive.write_subkey_list(file, b"lf", &duplicated)
            .expect("rewrite the corrupt list");
        assert_eq!(hive.nk_u32(root, 0x14, "subkey count").expect("nsub"), 2);

        let before = hive.to_bytes();
        let err = hive
            .remove_child(root, b"Alpha")
            .expect_err("a repeated leaf must be refused");
        assert!(matches!(err, CoreError::InvalidInput { .. }), "{err}");
        assert!(err.to_string().contains("more than once"), "{err}");
        assert_eq!(hive.to_bytes(), before, "a refusal must not write");
    }

    /// Deterministic xorshift64* stream. No OS, thread, clock or address
    /// entropy is read, so a fixed seed yields the exact same operations and
    /// payload bytes on every run.
    struct Rng(u64);

    impl Rng {
        fn new(seed: u64) -> Self {
            assert_ne!(seed, 0, "xorshift seed must be non-zero");
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: u64) -> u64 {
            debug_assert!(n > 0);
            self.next_u64() % n
        }

        fn range(&mut self, lo: usize, hi: usize) -> usize {
            lo + self.below((hi - lo + 1) as u64) as usize
        }
    }

    /// A data cell may not span hive bins: `alloc` refuses a cell whose
    /// total exceeds `HBIN_USABLE`. 4056 B is the largest payload that fits
    /// one 4 KiB page with a granule of margin, so payloads are varied from
    /// 4 B up to this ceiling and many of them (plus explicit bin appends)
    /// force allocations across bin boundaries.
    const MAX_PAYLOAD: usize = HBIN_USABLE - 8;

    fn payload(rng: &mut Rng) -> Vec<u8> {
        let len = match rng.below(4) {
            0 => rng.range(4, 8),
            1 => rng.range(9, 256),
            2 => rng.range(257, 2048),
            _ => rng.range(2049, MAX_PAYLOAD),
        };
        let mut data = Vec::with_capacity(len);
        for _ in 0..len {
            data.push(rng.next_u64() as u8);
        }
        data
    }

    /// The same two-bin synthetic fixture used by the tests above, returned
    /// as a freshly parsed hive rooted at `ROOT`.
    fn two_bin_hive() -> Hive {
        let mut buf = vec![0u8; HDR_MIN_LEN];
        buf[0..4].copy_from_slice(b"regf");
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf[8..12].copy_from_slice(&1u32.to_le_bytes());
        buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        buf[0x18..0x1C].copy_from_slice(&3u32.to_le_bytes());
        buf[HDR_ROOT..HDR_ROOT + 4].copy_from_slice(&0x20u32.to_le_bytes());
        buf[HDR_BIN_LENGTH..HDR_BIN_LENGTH + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        buf.resize(BIN_BASE + 0x2000, 0);
        buf[0x1000..0x1004].copy_from_slice(b"hbin");
        buf[0x1008..0x100C].copy_from_slice(&(BIN_SIZE as u32).to_le_bytes());
        buf[0x2000..0x2004].copy_from_slice(b"hbin");
        buf[0x2008..0x200C].copy_from_slice(&(BIN_SIZE as u32).to_le_bytes());
        let root_file = BIN_BASE + HBIN_HEAD;
        buf[root_file..root_file + 4].copy_from_slice(&(-88i32).to_le_bytes());
        buf[root_file + 4..root_file + 6].copy_from_slice(b"nk");
        buf[root_file + 6..root_file + 8].copy_from_slice(&NK_COMPRESSED.to_le_bytes());
        buf[root_file + 0x14..root_file + 0x18].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x20..root_file + 0x24].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x2C..root_file + 0x30].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x34..root_file + 0x38].copy_from_slice(&NONE.to_le_bytes());
        buf[root_file + 0x4C..root_file + 0x4E].copy_from_slice(&4u16.to_le_bytes());
        buf[root_file + 0x50..root_file + 0x54].copy_from_slice(b"ROOT");
        let tail = root_file + 88;
        buf[tail..tail + 4].copy_from_slice(&((HBIN_USABLE - 88) as i32).to_le_bytes());
        let tail2 = BIN_BASE + BIN_SIZE + HBIN_HEAD;
        buf[tail2..tail2 + 4].copy_from_slice(&(HBIN_USABLE as i32).to_le_bytes());
        let checksum = Hive::header_checksum(&buf).expect("fixture header must checksum");
        buf[HDR_CHECKSUM..HDR_CHECKSUM + 4].copy_from_slice(&checksum.to_le_bytes());
        Hive::parse(&buf).expect("two-bin synthetic hive must parse")
    }

    fn child_names(hive: &Hive, parent: usize) -> BTreeSet<Vec<u8>> {
        let mut out = BTreeSet::new();
        let nsub = hive
            .nk_u32(parent, 0x14, "subkey count")
            .expect("subkey count");
        if nsub == 0 {
            return out;
        }
        let list = hive
            .nk_u32(parent, 0x1C, "subkey list")
            .expect("subkey list") as usize;
        for index in 0..nsub {
            let child = hive
                .list_child(list, index)
                .expect("list entry")
                .expect("child must exist");
            let (name, _) = hive.nk_name(child).expect("child name");
            out.insert(name);
        }
        out
    }

    fn value_names(hive: &Hive, key: usize) -> BTreeSet<Vec<u8>> {
        let mut out = BTreeSet::new();
        for vk in hive.value_list(key).expect("value list") {
            let file = Hive::cell_file(vk, "value name").expect("cell file") + 4;
            let len = hive
                .read_u16(file + 2, "value name length")
                .expect("name len") as usize;
            let flags = hive
                .read_u16(file + 0x10, "value flags")
                .expect("value flags");
            assert_ne!(flags & VK_LATIN1, 0, "test value names stay latin-1");
            let at = file + VK_FIXED;
            let name = hive
                .buf
                .get(at..at + len)
                .expect("value name bytes")
                .to_vec();
            out.insert(name);
        }
        out
    }

    fn pick(rng: &mut Rng, set: &BTreeSet<Vec<u8>>) -> Option<Vec<u8>> {
        if set.is_empty() {
            return None;
        }
        set.iter()
            .nth(rng.below(set.len() as u64) as usize)
            .cloned()
    }

    fn pick_element(rng: &mut Rng, elements: &BTreeMap<u32, Vec<u8>>) -> Option<u32> {
        if elements.is_empty() {
            return None;
        }
        elements
            .keys()
            .nth(rng.below(elements.len() as u64) as usize)
            .copied()
    }

    /// Expected contents of the seeded key/value tree.
    #[derive(Default)]
    struct Shadow {
        root_keys: BTreeSet<Vec<u8>>,
        nested_keys: BTreeSet<Vec<u8>>,
        churn_keys: BTreeSet<Vec<u8>>,
        elements: BTreeMap<u32, Vec<u8>>,
        values: BTreeMap<Vec<u8>, (u32, Vec<u8>)>,
    }

    const FIXED_ROOT_KEYS: [&[u8]; 4] = [b"Elements", b"Values", b"Apps", b"Churn"];

    /// Full post-step check: checksum, structural parse, idempotent
    /// round-trip and agreement with the shadow model on a fresh re-parse.
    fn verify(hive: &mut Hive, shadow: &Shadow) {
        hive.update_checksum().expect("checksum must update");
        let bytes = hive.to_bytes();
        let reparsed = Hive::parse(&bytes).expect("hive must re-parse after mutation");
        reparsed.check_bins().expect("reparsed bins must tile");
        assert_eq!(
            reparsed
                .read_u32(HDR_CHECKSUM, "header checksum")
                .expect("stored checksum"),
            Hive::header_checksum(&bytes).expect("computed checksum"),
            "stored header checksum must equal recomputed checksum"
        );
        Hive::parse(&reparsed.to_bytes()).expect("idempotent round-trip must re-parse");

        let root = reparsed.root();
        let mut expected_root: BTreeSet<Vec<u8>> =
            FIXED_ROOT_KEYS.iter().map(|name| name.to_vec()).collect();
        expected_root.extend(shadow.root_keys.iter().cloned());
        assert_eq!(
            child_names(&reparsed, root),
            expected_root,
            "root children disagree with shadow"
        );
        for name in FIXED_ROOT_KEYS {
            assert!(
                reparsed
                    .find_child(root, name)
                    .expect("find fixed key")
                    .is_some(),
                "fixed root key {:?} vanished",
                name
            );
        }
        for name in &shadow.root_keys {
            assert!(
                reparsed
                    .find_child(root, name)
                    .expect("find root key")
                    .is_some(),
                "tracked root key {:?} vanished",
                name
            );
        }

        let apps = reparsed
            .find_child(root, b"Apps")
            .expect("find Apps")
            .expect("Apps present");
        assert_eq!(
            child_names(&reparsed, apps),
            shadow.nested_keys,
            "nested children disagree with shadow"
        );
        let churn = reparsed
            .find_child(root, b"Churn")
            .expect("find Churn")
            .expect("Churn present");
        assert_eq!(
            child_names(&reparsed, churn),
            shadow.churn_keys,
            "churn children disagree with shadow"
        );

        let elements_cell = reparsed
            .find_child(root, b"Elements")
            .expect("find Elements")
            .expect("Elements present");
        let expected_elements: BTreeSet<Vec<u8>> = shadow
            .elements
            .keys()
            .map(|id| element_name(*id).to_vec())
            .collect();
        assert_eq!(
            child_names(&reparsed, elements_cell),
            expected_elements,
            "element keys disagree with shadow"
        );
        for (&id, data) in &shadow.elements {
            let got = reparsed
                .element_value(elements_cell, id)
                .expect("element_value");
            assert_eq!(
                got.as_ref()
                    .map(|(vtype, bytes)| (*vtype, bytes.as_slice())),
                Some((REG_BINARY, data.as_slice())),
                "element {id:#010x} bytes disagree"
            );
        }

        let values_cell = reparsed
            .find_child(root, b"Values")
            .expect("find Values")
            .expect("Values present");
        assert_eq!(
            value_names(&reparsed, values_cell),
            shadow.values.keys().cloned().collect(),
            "value names disagree with shadow"
        );
        for (name, &(vtype, ref data)) in &shadow.values {
            assert!(
                reparsed
                    .find_value(values_cell, name)
                    .expect("find value")
                    .is_some(),
                "tracked value {:?} vanished",
                name
            );
            let got = reparsed.read_value(values_cell, name).expect("read_value");
            assert_eq!(
                got.as_ref().map(|(kind, bytes)| (*kind, bytes.as_slice())),
                Some((vtype, data.as_slice())),
                "value {:?} bytes disagree",
                name
            );
        }
    }

    /// 500 deterministic sequences of randomized key/value/element mutations
    /// on a two-bin hive. Every single step is followed by a checksum update,
    /// a parse + `check_bins` + idempotent round-trip, and a shadow-model
    /// comparison that catches silent data loss as well as structural damage.
    #[test]
    fn prop_hive_mutations() {
        const SEQUENCES: usize = 500;
        const OPS: usize = 20;
        const SEED: u64 = 0x243F_6A88_85A3_08D3;
        const ROOT_NAMES: [&[u8]; 8] = [b"k0", b"k1", b"k2", b"k3", b"k4", b"k5", b"k6", b"k7"];
        const NESTED_NAMES: [&[u8]; 8] = [b"n0", b"n1", b"n2", b"n3", b"n4", b"n5", b"n6", b"n7"];
        const CHURN_NAMES: [&[u8]; 4] = [b"c0", b"c1", b"c2", b"c3"];
        const ELEMENT_IDS: [u32; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

        let mut rng = Rng::new(SEED);
        let mut steps = 0usize;
        let mut max_bins = 0usize;

        for seq in 0..SEQUENCES {
            let mut hive = two_bin_hive();
            let root = hive.root();
            let elements = hive
                .add_child_key(root, b"Elements", None)
                .expect("Elements key");
            let values = hive
                .add_child_key(root, b"Values", None)
                .expect("Values key");
            let apps = hive.add_child_key(root, b"Apps", None).expect("Apps key");
            let churn = hive.add_child_key(root, b"Churn", None).expect("Churn key");
            hive.add_value(values, b"blob", REG_BINARY, &[0xA5; 4])
                .expect("initial blob value");

            let mut shadow = Shadow::default();
            shadow
                .values
                .insert(b"blob".to_vec(), (REG_BINARY, vec![0xA5; 4]));
            verify(&mut hive, &shadow);

            for _ in 0..OPS {
                match rng.below(10) {
                    0 => {
                        // Add a key directly under the root, with a model on
                        // some steps and `None` on others.
                        let name = ROOT_NAMES[rng.below(ROOT_NAMES.len() as u64) as usize];
                        if !shadow.root_keys.contains(name) {
                            let model = if shadow.root_keys.is_empty() {
                                None
                            } else {
                                Some(apps)
                            };
                            hive.add_child_key(root, name, model).expect("add root key");
                            shadow.root_keys.insert(name.to_vec());
                        }
                    }
                    1 => {
                        // Remove a root key, or prove a missing one is a no-op.
                        if let Some(name) = pick(&mut rng, &shadow.root_keys) {
                            assert!(
                                hive.remove_child(root, &name).expect("remove root key"),
                                "remove_child must report a removed root key"
                            );
                            shadow.root_keys.remove(&name);
                        } else {
                            assert!(!hive.remove_child(root, b"absent").expect("remove absent"));
                        }
                    }
                    2 => {
                        // Add a nested key under Apps.
                        let name = NESTED_NAMES[rng.below(NESTED_NAMES.len() as u64) as usize];
                        if !shadow.nested_keys.contains(name) {
                            let model = if shadow.nested_keys.is_empty() {
                                None
                            } else {
                                Some(apps)
                            };
                            hive.add_child_key(apps, name, model)
                                .expect("add nested key");
                            shadow.nested_keys.insert(name.to_vec());
                        }
                    }
                    3 => {
                        // Remove a nested key (or assert the absent no-op).
                        if let Some(name) = pick(&mut rng, &shadow.nested_keys) {
                            assert!(
                                hive.remove_child(apps, &name).expect("remove nested key"),
                                "remove_child must report a removed nested key"
                            );
                            shadow.nested_keys.remove(&name);
                        } else {
                            assert!(!hive.remove_child(apps, b"absent").expect("remove absent"));
                        }
                    }
                    4 => {
                        // Create or overwrite an element with a payload that
                        // ranges from 4 B to nearly a whole hbin page.
                        let id = ELEMENT_IDS[rng.below(ELEMENT_IDS.len() as u64) as usize];
                        let data = payload(&mut rng);
                        hive.set_element(elements, id, REG_BINARY, &data)
                            .expect("set element");
                        shadow.elements.insert(id, data);
                    }
                    5 => {
                        // Overwrite an existing element with a tiny payload so
                        // the inline-data and shrink-in-place paths are hit.
                        if let Some(id) = pick_element(&mut rng, &shadow.elements) {
                            let len = rng.range(4, 8);
                            let mut data = Vec::with_capacity(len);
                            for _ in 0..len {
                                data.push(rng.next_u64() as u8);
                            }
                            hive.set_element(elements, id, REG_BINARY, &data)
                                .expect("overwrite element");
                            shadow.elements.insert(id, data);
                        }
                    }
                    6 => {
                        // Remove an element subkey; the returned bool must
                        // agree with the shadow exactly.
                        let id = ELEMENT_IDS[rng.below(ELEMENT_IDS.len() as u64) as usize];
                        let expected = shadow.elements.remove(&id).is_some();
                        let removed = hive
                            .remove_child(elements, &element_name(id))
                            .expect("remove element");
                        assert_eq!(
                            removed, expected,
                            "remove_child bool for element {id:#010x}"
                        );
                    }
                    7 => {
                        // Overwrite the seeded value with a fresh payload.
                        let data = payload(&mut rng);
                        hive.set_value(values, b"blob", REG_BINARY, &data)
                            .expect("overwrite value");
                        shadow.values.insert(b"blob".to_vec(), (REG_BINARY, data));
                    }
                    8 => {
                        // Force whole-bin growth explicitly as well as via
                        // the allocator's own append path.
                        hive.append_hbin().expect("append hbin");
                    }
                    _ => {
                        // Churn a dedicated child list, alternating between
                        // modelled and unmodelled inserts.
                        let name = CHURN_NAMES[rng.below(CHURN_NAMES.len() as u64) as usize];
                        if shadow.churn_keys.contains(name) {
                            assert!(
                                hive.remove_child(churn, name).expect("remove churn"),
                                "remove_child must report a removed churn key"
                            );
                            shadow.churn_keys.remove(name);
                        } else {
                            let model = if seq % 2 == 0 { Some(apps) } else { None };
                            hive.add_child_key(churn, name, model)
                                .expect("add churn key");
                            shadow.churn_keys.insert(name.to_vec());
                        }
                    }
                }
                verify(&mut hive, &shadow);
                steps += 1;
                max_bins = max_bins.max(hive.buf.len() / BIN_SIZE - 1);
            }

            // Shrink the churn subkey list to zero and re-insert, reusing the
            // shape of `subkey_list_retains_capacity_and_allows_reinsert_after_removal`.
            for &name in &CHURN_NAMES {
                if shadow.churn_keys.contains(name) {
                    assert!(hive.remove_child(churn, name).expect("drain churn"));
                    shadow.churn_keys.remove(name);
                    verify(&mut hive, &shadow);
                }
            }
            assert_eq!(
                hive.nk_u32(churn, 0x14, "churn subkey count")
                    .expect("churn subkey count"),
                0,
                "sequence {seq}: churn list must be empty"
            );
            assert_eq!(
                hive.nk_u32(churn, 0x1C, "churn subkey list")
                    .expect("churn list"),
                NONE,
                "sequence {seq}: empty churn list must be released"
            );
            hive.add_child_key(churn, b"c0", None)
                .expect("re-insert into emptied churn list");
            shadow.churn_keys.insert(b"c0".to_vec());
            verify(&mut hive, &shadow);
        }

        assert!(
            steps >= SEQUENCES * OPS,
            "every mutation step must be verified"
        );
        eprintln!(
            "prop_hive_mutations: {SEQUENCES} sequences, {steps} verified steps, max {max_bins} hbin bins"
        );
    }
}
