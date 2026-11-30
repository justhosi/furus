//! The Rufus 4.16 `md5sum.txt` media-validation record format (S40,
//! slice 5 part a).
//!
//! With UEFI media validation enabled, the media carries a `md5sum.txt`
//! list of MD5 digests that the pinned uefi-md5sum EFI loader verifies
//! on every boot (upstream `pbatard/uefi-md5sum`, shipped as Rufus
//! resources 601-608). The format is the classic `md5sum` text layout
//! with one Rufus extension, taken from Rufus 4.16's own
//! `UpdateMD5Sum` (decompiled `0x140045a90`, upstream `src/hash.c`)
//! and the loader's documented reader:
//!
//! ```text
//! # md5sum_totalbytes = 0x1234abcd
//! <32 lowercase hex>  ./relative/path
//! ```
//!
//! * the header comment is optional for the loader but Rufus writes it
//!   whenever the accumulated byte total is nonzero; the loader parses
//!   it (hexadecimal only, position anywhere in the file) for accurate
//!   progress reporting. It is the sum of the sizes of the files the
//!   list references.
//! * one `<digest>` SP SP `./<path>` line per file, Unix `/` separators,
//!   no leading slash — exactly the layout Rufus's extraction writes
//!   (`src/iso.c`: `fprintf(fd_md5sum, "%02x...  ./%s\n")`).
//! * malformed lines are skipped, never fatal: Rufus's own update pass
//!   rejects any entry whose line does not start with 32 hex
//!   characters (`Invalid MD5 sum entry - Ignored`), and the loader
//!   tolerates garbage the same way, so a hostile ISO cannot turn a
//!   bad line into a crash or a trust decision.
//!
//! This module holds the pure format layer: the record type, the
//! deterministic renderer, the tolerant parser and the MD5 helpers.
//! The pipeline wiring that builds the record from a copied tree and
//! installs the uefi-md5sum loaders lives in
//! [`crate::pipeline::write`].

use std::io::Read;
use std::path::Path;

use md5::Md5;
use sha2::Digest;

use crate::error::CoreError;
use crate::error::Result;

/// One `md5sum.txt` record: a media-relative path, the byte size the
/// digest was computed over, and the 16-byte MD5 digest.
///
/// `path` is relative to the data-partition root, uses `/` separators
/// and carries no leading `./` — the renderer adds the `./` prefix the
/// format expects. `size` is the file size the digest covers; it is
/// what the header's `md5sum_totalbytes` sums up. The parser cannot
/// recover a size from the text (the format does not carry one), so
/// parsed entries arrive with `size` 0 and the caller fills sizes from
/// the actual media tree before rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Md5Entry {
    /// Media-relative path, `/` separators, no leading `./`.
    pub path: String,
    /// Size in bytes of the file the digest covers.
    pub size: u64,
    /// MD5 digest of the file's bytes.
    pub digest: [u8; 16],
}

/// The `md5sum_totalbytes` header line prefix Rufus writes (upstream
/// `src/hash.c`: `snprintf(..., "# md5sum_totalbytes = 0x%llx\n",
/// md5sum_totalbytes)`); the value follows as lowercase hexadecimal
/// with no padding.
pub const TOTALBYTES_HEADER: &str = "# md5sum_totalbytes = 0x";

/// Rufus refuses a record file larger than this (upstream
/// `UpdateMD5Sum`: `if (md5_size == 0 || md5_size > 64 * MB) return;`),
/// so an absurd record never sits in memory. Callers mirror the cap.
pub const MAX_RECORD_BYTES: u64 = 64 * 1024 * 1024;

/// Hash buffer for [`md5_file_digest`] (256 KiB, the pipeline's
/// [`CHUNK`](crate::pipeline::write::CHUNK)): bounded memory, a file of
/// any size streams through it.
const HASH_CHUNK: usize = 256 * 1024;

/// MD5 over a byte slice: the 16 raw digest bytes.
///
/// Convenience wrapper over the `md-5` crate (already a workspace
/// dependency, used by [`crate::hash`]); a slice this small is only
/// ever a test fixture or a record round-trip, never a media file —
/// files stream through [`md5_file_digest`] instead.
#[must_use]
pub fn md5_digest(bytes: &[u8]) -> [u8; 16] {
    Md5::digest(bytes).into()
}

/// Stream MD5 over the file at `path`, checking `cancelled` between
/// reads. Returns the 16 raw digest bytes and the number of bytes
/// hashed (the file's size, which the caller records in the entry).
///
/// Cancellation reports bare [`CoreError::Cancelled`] (the pipeline's
/// mid-step convention: the step wrapper adds the step name). I/O
/// failures keep `path` in [`CoreError::Io`].
pub fn md5_file_digest(path: &Path, cancelled: &dyn Fn() -> bool) -> Result<([u8; 16], u64)> {
    let mut file = std::fs::File::open(path).map_err(|source| CoreError::io(path, source))?;
    let mut hasher = Md5::new();
    let mut buf = vec![0u8; HASH_CHUNK];
    let mut done = 0u64;
    loop {
        if cancelled() {
            return Err(CoreError::Cancelled);
        }
        let read = file
            .read(&mut buf)
            .map_err(|source| CoreError::io(path, source))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        done += read as u64;
    }
    Ok((hasher.finalize().into(), done))
}

/// Render the record text: deterministic (paths sorted), with the
/// `md5sum_totalbytes` header whenever the summed sizes are nonzero —
/// Rufus omits the header when the total is zero (upstream
/// `UpdateMD5Sum`: `if (md5sum_totalbytes != 0)`).
///
/// Each entry renders as `<32 lowercase hex>` SP SP `./<path>` LF, in
/// ascending path order; duplicate paths render as duplicate lines in
/// that order (the parser tolerates them the same way, so a round trip
/// is stable). No trailing newline beyond the last line's own LF.
#[must_use]
pub fn render_md5sum(entries: &[Md5Entry]) -> String {
    let mut sorted: Vec<&Md5Entry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let total: u64 = sorted.iter().map(|entry| entry.size).sum();
    let mut out = String::new();
    if total != 0 {
        out.push_str(TOTALBYTES_HEADER);
        out.push_str(&format!("{total:x}"));
        out.push('\n');
    }
    for entry in sorted {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in entry.digest {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0xf) as usize] as char);
        }
        out.push_str("  ./");
        out.push_str(&entry.path);
        out.push('\n');
    }
    out
}

/// Sum of the entry sizes — the number the header names, i.e. the sum
/// of the file sizes the list references (the loader's progress basis).
#[must_use]
pub fn total_bytes(entries: &[Md5Entry]) -> u64 {
    entries.iter().map(|entry| entry.size).sum()
}

/// Parse a record text tolerantly, returning the entries the lines
/// describe (sizes 0; the format carries no sizes).
///
/// Tolerated and skipped, per Rufus's own reader (decompiled
/// `0x140045a90` rejects any line whose first 32 characters are not hex
/// with `Invalid MD5 sum entry - Ignored`; the loader is equally
/// forgiving): CRLF line endings, blank lines, comment lines
/// (`#`-prefixed, the header included), garbage lines, short or
/// non-hex digests and lines with no path. The digest region is
/// checked over bytes before any `&str` slicing, so a line whose
/// first 32 bytes are not all ASCII hex (a multi-byte character
/// striding byte 32, such as a lossy `U+FFFD`) is skipped like any
/// other garbage, never a panic. Uppercase hex is accepted
/// and normalised to lowercase, and the RFC binary marker (`*` after
/// the digest) is accepted.
///
/// Rejected outright, so a hostile ISO cannot address outside the
/// media: absolute paths, any `..` or `.` path component, backslash
/// separators (Rufus rewrites its own entries to `/`; a backslash in a
/// foreign list is not a media-relative path we will honour), and
/// empty path components. Rejections are per line: one bad line never
/// fails the parse, it is just skipped.
#[must_use]
pub fn parse_md5sum(text: &str) -> Vec<Md5Entry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() < 33 {
            continue;
        }
        // The digest region is validated over bytes first: a
        // multi-byte character striding byte 32 (a lossy `U+FFFD`
        // from `String::from_utf8_lossy`, a stray `é`) would make
        // `&line[..32]` panic on a non-boundary. Once bytes 0..32
        // are all ASCII each is one char wide, so byte 32 is a char
        // boundary and the `&str` slices below are safe.
        if !line.as_bytes()[..32]
            .iter()
            .all(|byte| byte.is_ascii_hexdigit())
        {
            continue;
        }
        let hex_part = &line[..32];
        let Ok(digest) = decode_hex(hex_part) else {
            continue;
        };
        let rest = &line[32..];
        // Standard layout is two spaces (text mode) or space-asterisk
        // (binary mode); anything else separator-shaped is tolerated
        // the same way Rufus's writer output must round-trip.
        let path = rest.trim_start_matches([' ', '*']);
        let path = path.strip_prefix("./").unwrap_or(path);
        if path.is_empty() {
            continue;
        }
        if path.starts_with('/') || path.contains('\\') {
            continue;
        }
        if path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        {
            continue;
        }
        entries.push(Md5Entry {
            path: path.to_string(),
            size: 0,
            digest,
        });
    }
    entries
}

/// Decode 32 hex characters (either case) into 16 bytes.
fn decode_hex(hex: &str) -> std::result::Result<[u8; 16], ()> {
    let mut out = [0u8; 16];
    let nibble = |byte: u8| -> std::result::Result<u8, ()> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 0xa),
            b'A'..=b'F' => Ok(byte - b'A' + 0xa),
            _ => Err(()),
        }
    };
    for (index, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        out[index] = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 1321 vectors, through the slice helper.
    #[test]
    fn md5_digest_matches_the_rfc_vectors() {
        assert_eq!(
            md5_digest(b""),
            [
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e,
            ]
        );
        let abc = md5_digest(b"abc");
        assert_eq!(crate::hash::hex(&abc), "900150983cd24fb0d6963f7d28e17f72");
    }

    /// A file streams to the same digest as the slice helper, and the
    /// byte count is the file size.
    #[test]
    fn md5_file_digest_streams_to_the_same_digest() {
        let scratch = tempfile::tempdir().expect("scratch fits");
        let file = scratch.path().join("data.bin");
        std::fs::write(&file, b"abc").expect("fixture writes");
        let (digest, size) = md5_file_digest(&file, &|| false).expect("the file hashes");
        assert_eq!(digest, md5_digest(b"abc"));
        assert_eq!(size, 3);
    }

    /// A set cancellation probe refuses before the first read.
    #[test]
    fn md5_file_digest_honours_cancellation() {
        let scratch = tempfile::tempdir().expect("scratch fits");
        let file = scratch.path().join("data.bin");
        std::fs::write(&file, b"abc").expect("fixture writes");
        let error = md5_file_digest(&file, &|| true).expect_err("cancelled hashing refuses");
        assert!(matches!(error, CoreError::Cancelled), "{error:?}");
    }

    /// The renderer: header format (`0x` + lowercase hex, no padding),
    /// sorted paths, `  ./` separator, lowercase digest.
    #[test]
    fn render_md5sum_formats_the_header_and_lines_like_rufus() {
        let entries = [
            Md5Entry {
                path: "b/second.txt".to_string(),
                size: 6,
                digest: md5_digest(b"nested"),
            },
            Md5Entry {
                path: "a_first.txt".to_string(),
                size: 7,
                digest: md5_digest(b"top-txt"),
            },
        ];
        let text = render_md5sum(&entries);
        let mut lines = text.lines();
        let header = lines.next().expect("the header renders");
        assert_eq!(header, "# md5sum_totalbytes = 0xd", "13 bytes: {header}");
        let first = lines.next().expect("sorted first entry");
        assert_eq!(
            first,
            format!(
                "{}  ./a_first.txt",
                crate::hash::hex(&md5_digest(b"top-txt"))
            ),
            "paths sort before sizes are looked at: {text}"
        );
        let second = lines.next().expect("sorted second entry");
        assert_eq!(
            second,
            format!(
                "{}  ./b/second.txt",
                crate::hash::hex(&md5_digest(b"nested"))
            ),
            "{text}"
        );
        assert_eq!(lines.next(), None, "exactly one line per entry: {text}");
        assert!(text.ends_with('\n'), "the last line carries its LF: {text}");
    }

    /// A zero total omits the header, exactly like Rufus's
    /// `if (md5sum_totalbytes != 0)`.
    #[test]
    fn render_md5sum_omits_the_header_for_a_zero_total() {
        let entries = [Md5Entry {
            path: "empty".to_string(),
            size: 0,
            digest: md5_digest(b""),
        }];
        let text = render_md5sum(&entries);
        assert!(
            !text.contains(TOTALBYTES_HEADER),
            "no header for a zero total: {text}"
        );
        assert!(
            text.starts_with(&format!("{}  ./empty", crate::hash::hex(&md5_digest(b"")))),
            "{text}"
        );
    }

    /// Render then parse round-trips path and digest; sizes stay a
    /// render-only input (the text format does not carry them, so the
    /// parse hands back zeros the caller refills).
    #[test]
    fn render_then_parse_round_trips_paths_and_digests() {
        let entries = [
            Md5Entry {
                path: "boot/grub/grub.cfg".to_string(),
                size: 123,
                digest: md5_digest(b"one"),
            },
            Md5Entry {
                path: "top.txt".to_string(),
                size: 456,
                digest: md5_digest(b"two"),
            },
        ];
        let text = render_md5sum(&entries);
        let parsed = parse_md5sum(&text);
        let paths: Vec<&str> = parsed.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(paths, ["boot/grub/grub.cfg", "top.txt"], "{text}");
        for entry in &parsed {
            assert_eq!(entry.size, 0, "the format carries no sizes: {entry:?}");
        }
        assert_eq!(parsed[0].digest, md5_digest(b"one"));
        assert_eq!(parsed[1].digest, md5_digest(b"two"));
        // Re-rendering the parsed (size-refilled) list is stable.
        let refilled: Vec<Md5Entry> = parsed
            .iter()
            .zip(entries.iter().map(|entry| entry.size))
            .map(|(parsed, size)| Md5Entry {
                size,
                ..parsed.clone()
            })
            .collect();
        assert_eq!(render_md5sum(&refilled), text, "the round trip is stable");
    }

    /// CRLF endings, blank lines, comments, the header and garbage
    /// lines are all tolerated; only real entries come back.
    #[test]
    fn parse_md5sum_tolerates_crlf_comments_and_garbage() {
        let text = "# md5sum_totalbytes = 0x13\r\n\
                    \r\n\
                    900150983cd24fb0d6963f7d28e17f72  ./abc\r\n\
                    \r\n\
                    this is not an md5 line at all\r\n\
                    # a comment mid-file\r\n\
                    d41d8cd98f00b204e9800998ecf8427e  ./empty\r\n\
                    short0123456789abcdef  ./truncated\r\n\
                    0000000000000000000000000000000  ./thirty-one-hex\r\n\
                    zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  ./not-hex\r\n\
                    900150983cd24fb0d6963f7d28e17f72 ./no-double-space\r\n";
        let parsed = parse_md5sum(text);
        let paths: Vec<&str> = parsed.iter().map(|entry| entry.path.as_str()).collect();
        // The no-double-space line is the RFC single-space form: the
        // separator run is whitespace, so it parses too.
        assert_eq!(paths, ["abc", "empty", "no-double-space"], "{parsed:?}");
        assert_eq!(parsed[0].digest, md5_digest(b"abc"));
        assert_eq!(parsed[1].digest, md5_digest(b""));
        assert!(parsed.iter().all(|entry| entry.size == 0));
    }

    /// Uppercase hex parses and normalises to lowercase; the RFC binary
    /// asterisk marker is tolerated.
    #[test]
    fn parse_md5sum_accepts_uppercase_and_binary_marker() {
        let parsed = parse_md5sum("900150983CD24FB0D6963F7D28E17F72 *./abc\n");
        assert_eq!(parsed.len(), 1, "{parsed:?}");
        assert_eq!(parsed[0].path, "abc");
        assert_eq!(parsed[0].digest, md5_digest(b"abc"));
    }

    /// A multi-byte character striding byte 32 of the digest region
    /// (31 ASCII hex bytes plus `é`) is skipped over bytes, never a
    /// `&str` slice panic; a valid neighbour still parses.
    #[test]
    fn parse_md5sum_skips_a_multibyte_char_striding_the_digest() {
        let text = concat!(
            "900150983cd24fb0d6963f7d28e17f7é  ./accent\n",
            "900150983cd24fb0d6963f7d28e17f72  ./ok.txt\n",
        );
        let parsed = parse_md5sum(text);
        let paths: Vec<&str> = parsed.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(paths, ["ok.txt"], "{parsed:?}");
        assert_eq!(parsed[0].digest, md5_digest(b"abc"));
    }

    /// Same for the lossy replacement character `String::from_utf8_lossy`
    /// produces — a foreign record with a stray non-UTF-8 byte in the
    /// digest region is garbage on that line, never a panic.
    #[test]
    fn parse_md5sum_skips_a_lossy_replacement_char_in_the_digest() {
        let text = format!(
            "900150983cd24fb0d6963f7d28e17f7\u{FFFD}  ./bad\n{}  ./ok.txt\n",
            crate::hash::hex(&md5_digest(b"abc"))
        );
        let parsed = parse_md5sum(&text);
        let paths: Vec<&str> = parsed.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(paths, ["ok.txt"], "{parsed:?}");
        assert_eq!(parsed[0].digest, md5_digest(b"abc"));
    }

    /// Absolute paths, `..`, `.` and backslash components are
    /// rejected: a hostile ISO must not be able to address outside the
    /// media through the record.
    #[test]
    fn parse_md5sum_rejects_escaping_paths() {
        let text = concat!(
            "900150983cd24fb0d6963f7d28e17f72  /etc/passwd\n",
            "900150983cd24fb0d6963f7d28e17f72  ../top.txt\n",
            "900150983cd24fb0d6963f7d28e17f72  a/../../escape.txt\n",
            "900150983cd24fb0d6963f7d28e17f72  .\\windows\\path\n",
            "900150983cd24fb0d6963f7d28e17f72  a//b.txt\n",
            "900150983cd24fb0d6963f7d28e17f72  ./\n",
            "900150983cd24fb0d6963f7d28e17f72  ./ok.txt\n",
        );
        let parsed = parse_md5sum(text);
        let paths: Vec<&str> = parsed.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(
            paths,
            ["ok.txt"],
            "only the plain entry survives: {parsed:?}"
        );
    }
}
