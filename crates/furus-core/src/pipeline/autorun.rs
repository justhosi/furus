//! The extended-label pass (S40, slice 6 part a): Rufus 4.16's
//! `IDC_EXTENDED_LABEL` option, ported from `SetAutorun` /
//! `ExtractAppIcon` (`src/icon.c`).
//!
//! Upstream writes two files at the media root when the option is on:
//! an `autorun.inf` whose `label =` line carries the volume label (so
//! Windows shows a label a FAT/NTFS volume could not store verbatim)
//! plus an `icon  = autorun.ico` line, and the `autorun.ico` itself,
//! assembled from the executable's own icon resources: the
//! `RT_GROUP_ICON` directory (resource 120) becomes a real ICONDIR —
//! each 14-byte `GRPICONDIRENTRY` loses its trailing resource id and
//! gains a 4-byte file offset — and the five `RT_ICON` payloads
//! (resources 1-5) are written whole, in entry order. This port reads
//! the same six payloads from the pinned assets, so the bytes an
//! `extended_label` media carries are the bytes Rufus ships.
//!
//! Two deliberate deviations, both noted where they happen: a label
//! that survives sanitising is capped at 32 characters (upstream
//! `SetAutorun` writes the UI label verbatim; the 32-character figure
//! is `ToValidLabel`'s NTFS cap, the only label limit upstream
//! documents), and a shipped file is skipped per file rather than the
//! whole pass dying on an existing `autorun.inf` — upstream keeps an
//! existing `autorun.inf` and touches nothing else; this port extends
//! the same "never overwrite a shipped file" rule to the icon.

use std::path::Path;

use crate::boot::Payload;
use crate::boot::Resource;
use crate::error::CoreError;
use crate::error::Result;
use crate::pipeline::event::Event;
use crate::pipeline::event::Reporter;
use crate::windows::safe_paths::find_case_insensitive;
use crate::windows::safe_paths::refuse_symlink_chain;

/// The `autorun.inf` file name, as upstream writes it.
pub(crate) const AUTORUN_NAME: &str = "autorun.inf";

/// The icon file name, as upstream's `.inf` -> `.ico` rename produces.
pub(crate) const ICON_NAME: &str = "autorun.ico";

/// The longest label the pass will write.
///
/// Upstream `SetAutorun` writes the label box's text verbatim — no
/// documented cap exists for the `autorun.inf` line itself. The only
/// label limit upstream documents is `ToValidLabel`'s
/// (`src/format.c`): an NTFS label is cut at 32 characters (FAT at
/// 11), and the box the label comes from is validated against that.
/// This port adopts the 32-character figure as a defensive cap rather
/// than writing an unbounded line into a filesystem-independent file.
pub(crate) const MAX_LABEL_CHARS: usize = 32;

/// The most bytes one icon image may claim, 256 x 256 x 4: the largest
/// uncompressed 32-bpp image an ICO entry can describe. Parsed group
/// data is untrusted-sized until this bound holds.
const MAX_ICON_IMAGE_BYTES: u32 = 256 * 256 * 4;

/// Upstream refuses a group with more than 64 entries
/// (`icon.c`: `assert(icondir != NULL && icondir->idCount <= 64)`).
const MAX_ICON_IMAGES: usize = 64;

/// The icon resources in entry order: the pinned group directory and
/// the five members its entries point at (ids 1..5).
const ICON_RESOURCES: [Resource; 6] = [
    Resource::AppIconGroup,
    Resource::Icon1,
    Resource::Icon2,
    Resource::Icon3,
    Resource::Icon4,
    Resource::Icon5,
];

/// Sanitise a label for the `autorun.inf` `label =` line.
///
/// The line is read back by Windows' .inf parser and rendered as the
/// Explorer label, so control characters and the .inf section syntax
/// must not reach it: `\r`, `\n`, `\0` and the square brackets are
/// stripped outright, surrounding whitespace is trimmed, interior runs
/// of whitespace collapse to one space, and the result is cut to
/// [`MAX_LABEL_CHARS`] characters (character-wise, so multi-byte
/// Unicode labels stay intact). An empty result — nothing to show —
/// yields `None` and the caller writes no file.
#[must_use]
pub(crate) fn sanitise_label(label: &str) -> Option<String> {
    let stripped: String = label
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0' | '[' | ']'))
        .collect();
    // `split_whitespace` both trims and collapses interior runs (any
    // whitespace kind), which is the whole remaining contract.
    let collapsed = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    let truncated: String = collapsed.chars().take(MAX_LABEL_CHARS).collect();
    if truncated.is_empty() {
        None
    } else {
        Some(truncated)
    }
}

/// Render the exact `autorun.inf` body: upstream's two comment lines,
/// the `[autorun]` section and the aligned `icon` / `label` lines,
/// each newline-terminated (`SetAutorun`, `src/icon.c`).
///
/// `label` must already be sanitised ([`sanitise_label`]) — this
/// function is the pure byte renderer and never sanitises itself.
/// `icon_name` is a bare file name produced by the caller (upstream's
/// fixed `autorun.ico`); it is written between `icon  = ` and the
/// newline, never interpolated as image data.
#[must_use]
pub(crate) fn render_autorun(label: &str, icon_name: &str) -> String {
    format!(
        "; Created by {}\n; https://rufus.ie\n[autorun]\nicon  = {icon_name}\nlabel = {label}\n",
        crate::version::user_agent()
    )
}

/// Encode `text` the way upstream writes the file: UTF-16 little-endian
/// with a byte-order mark (`fopen(..., "w, ccs=UTF-16LE")`, which emits
/// the BOM and encodes every character). Newlines are written as `\n`:
/// unlike the CRT's text mode there is no `\r\n` translation, which
/// Windows' own .inf reader accepts.
#[must_use]
pub(crate) fn encode_autorun(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + text.len() * 2);
    out.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Assemble the `.ico` exactly as upstream's `ExtractAppIcon` does:
/// `group` is the pinned `RT_GROUP_ICON` directory (`GRPICON_120.bin`),
/// `images` are the pinned `RT_ICON` payloads in the group's entry
/// order. The output is a valid `.ico` file: a 6-byte ICONDIR, one
/// 16-byte `ICONDIRENTRY` per image (the group entry's first 12 bytes
/// plus the image's offset in the file), then the image bytes whole.
///
/// Every input is bounds-checked, never trusted: the group must parse
/// (reserved 0, type 1, 1-64 entries per upstream's assert), `images`
/// must match the entry count, each declared `dwBytesInRes` must equal
/// the actual payload length and stay within [`MAX_ICON_IMAGE_BYTES`],
/// and offset arithmetic is checked — a malformed or oversized input
/// refuses by name instead of panicking or writing a corrupt icon.
pub(crate) fn build_icon(group: &[u8], images: &[&[u8]]) -> Result<Vec<u8>> {
    let group = parse_group(group)?;
    if images.len() != group.entries.len() {
        return Err(CoreError::invalid(format!(
            "the icon group declares {} image(s) but {} payload(s) were supplied",
            group.entries.len(),
            images.len()
        )));
    }
    for (index, (entry, image)) in group.entries.iter().zip(images).enumerate() {
        if entry.bytes_in_res > MAX_ICON_IMAGE_BYTES {
            return Err(CoreError::invalid(format!(
                "icon image #{index} declares {bytes} bytes, above the {MAX_ICON_IMAGE_BYTES} byte cap",
                bytes = entry.bytes_in_res
            )));
        }
        if entry.bytes_in_res as usize != image.len() {
            return Err(CoreError::invalid(format!(
                "icon image #{index} declares {declared} bytes but its payload holds {actual}",
                declared = entry.bytes_in_res,
                actual = image.len()
            )));
        }
    }

    // Header: the group's own ICONDIR prefix (reserved, type, count).
    let mut out = Vec::new();
    out.extend_from_slice(&group.header);

    // Directory: each entry's 12 leading bytes (width, height, color
    // count, reserved, planes, bit count, bytes-in-res) followed by the
    // 4-byte file offset upstream computes and patches in.
    let mut offset = 6 + group.entries.len() * 16;
    for (index, _) in group.entries.iter().enumerate() {
        out.extend_from_slice(&group.raw_entry(index)?[..12]);
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset = offset
            .checked_add(images[index].len())
            .ok_or_else(|| CoreError::invalid("icon offsets overflow".to_string()))?;
    }

    // Image data, whole and in entry order.
    for image in images {
        out.extend_from_slice(image);
    }
    Ok(out)
}

/// One parsed `GRPICONDIRENTRY`: the field build_icon checks
/// (the entry's own 14 raw bytes are re-read from the group buffer via
/// [`IconGroup::raw_entry`]).
struct GroupEntry {
    bytes_in_res: u32,
}

/// The parsed group directory: the 6-byte ICONDIR header, the entries
/// in order, and the whole raw byte buffer they came from.
struct IconGroup {
    header: [u8; 6],
    entries: Vec<GroupEntry>,
    raw: Vec<u8>,
}

impl IconGroup {
    /// The raw 14 bytes of entry `index` (bounds-checked; the parse
    /// guarantees the range, so the error is a named refusal, not a
    /// panic path a malformed caller could reach).
    fn raw_entry(&self, index: usize) -> Result<&[u8]> {
        let start = 6 + index * 14;
        let end = start + 14;
        self.raw
            .get(start..end)
            .ok_or_else(|| CoreError::invalid("icon group entry out of range".to_string()))
    }
}

/// Parse `bytes` as a `GRPICONDIR` (`#pragma pack(2)`: 6-byte header,
/// then `idCount` 14-byte entries ending in the resource id this port
/// ignores — the caller supplies the images in entry order).
fn parse_group(bytes: &[u8]) -> Result<IconGroup> {
    if bytes.len() < 6 {
        return Err(CoreError::invalid(format!(
            "the icon group is {} bytes, shorter than the 6-byte ICONDIR header",
            bytes.len()
        )));
    }
    let reserved = u16::from_le_bytes([bytes[0], bytes[1]]);
    let kind = u16::from_le_bytes([bytes[2], bytes[3]]);
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    if reserved != 0 || kind != 1 {
        return Err(CoreError::invalid(format!(
            "the icon group header reads reserved={reserved}, type={kind}; expected 0 and 1"
        )));
    }
    if count == 0 || count > MAX_ICON_IMAGES {
        return Err(CoreError::invalid(format!(
            "the icon group declares {count} image(s); expected 1..={MAX_ICON_IMAGES}"
        )));
    }
    let table = 6 + count * 14;
    if bytes.len() < table {
        return Err(CoreError::invalid(format!(
            "the icon group is {} bytes, shorter than the {} bytes its {count} entries need",
            bytes.len(),
            table
        )));
    }
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let start = 6 + index * 14;
        let entry = bytes
            .get(start..start + 14)
            .ok_or_else(|| CoreError::invalid("icon group entry out of range".to_string()))?;
        let bytes_in_res = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
        entries.push(GroupEntry { bytes_in_res });
    }
    Ok(IconGroup {
        header: [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]],
        entries,
        raw: bytes.to_vec(),
    })
}

/// Load the pinned icon payloads through `payloads` and assemble the
/// `.ico` from them. Production passes [`crate::boot::load`]; tests
/// inject a directory loader, so no production seam knows a path.
fn app_icon(payloads: &dyn Fn(Resource) -> Result<Payload>) -> Result<Vec<u8>> {
    let mut loaded = Vec::with_capacity(ICON_RESOURCES.len());
    for resource in ICON_RESOURCES {
        loaded.push(payloads(resource)?);
    }
    let group = &loaded[0];
    let images: Vec<&[u8]> = loaded[1..].iter().map(|payload| payload.bytes()).collect();
    build_icon(group.bytes(), &images)
}

/// True when `resolved` (a [`find_case_insensitive`] answer under
/// `root`) is an existing regular file: a shipped file the pass must
/// not overwrite. A missing path is not shipped; a metadata error is
/// real and surfaces.
fn shipped_file(resolved: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(resolved) {
        Ok(meta) => Ok(meta.is_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(CoreError::io(resolved, error)),
    }
}

/// Write one media-root file through the shared guards: resolve its
/// name case-insensitively (a symlinked leaf refuses there), re-check
/// the chain from the root down, then write the bytes whole.
fn write_root_file(root: &Path, name: &str, bytes: &[u8], what: &str) -> Result<()> {
    let path = find_case_insensitive(root, name)?;
    refuse_symlink_chain(root, &path, "write", what)?;
    std::fs::write(&path, bytes).map_err(|error| CoreError::io(&path, error))?;
    Ok(())
}

/// Run the extended-label pass over the copied media at `root`.
///
/// The plan already decided the feature is on (the caller checks
/// `extended_label`); this function decides whether anything lands:
///
/// * `label` — the plan's effective volume label (`options.label`, the
///   same text the mkfs step stored). Sanitised here; `None` or a
///   label that sanitises to nothing writes nothing.
/// * each file — skipped silently when the destination already holds
///   a file of that name (case-insensitive): a shipped `autorun.inf`
///   or `autorun.ico` is the image's own content and is never
///   overwritten. Upstream stops the whole pass at an existing
///   `autorun.inf`; this port applies the never-overwrite rule per
///   file instead.
/// * `payloads` — the pinned-icon seam: production passes
///   [`crate::boot::load`], tests inject a directory loader.
///
/// A refusal anywhere (unreadable destination, symlink in the chain,
/// failed icon build) is a real error — the caller tears the mount
/// down. Returns the media-relative paths written (`/` separators),
/// which the caller folds into the media-validation `modified` list so
/// a shipped `md5sum.txt` records their fresh bytes.
pub(crate) fn apply(
    root: &Path,
    label: Option<&str>,
    payloads: &dyn Fn(Resource) -> Result<Payload>,
    reporter: &mut dyn Reporter,
) -> Result<Vec<String>> {
    let Some(label) = label.and_then(sanitise_label) else {
        return Ok(Vec::new());
    };

    let mut written = Vec::new();
    let autorun = find_case_insensitive(root, AUTORUN_NAME)?;
    if shipped_file(&autorun)? {
        reporter.event(Event::Message {
            level: "info",
            text: format!("extended label: {AUTORUN_NAME} already exists - keeping it"),
        });
    } else {
        let text = render_autorun(&label, ICON_NAME);
        write_root_file(root, AUTORUN_NAME, &encode_autorun(&text), AUTORUN_NAME)?;
        written.push(AUTORUN_NAME.to_string());
        reporter.event(Event::Message {
            level: "info",
            text: format!("extended label: wrote /{AUTORUN_NAME} (label '{label}')"),
        });
    }

    let icon = find_case_insensitive(root, ICON_NAME)?;
    if shipped_file(&icon)? {
        reporter.event(Event::Message {
            level: "info",
            text: format!("extended label: {ICON_NAME} already exists - keeping it"),
        });
    } else {
        let bytes = app_icon(payloads)?;
        write_root_file(root, ICON_NAME, &bytes, "the autorun icon")?;
        written.push(ICON_NAME.to_string());
        reporter.event(Event::Message {
            level: "info",
            text: format!("extended label: wrote /{ICON_NAME}"),
        });
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::pipeline::event::VecReporter;

    /// `assets/resources/` next to the workspace root: the real pinned
    /// payloads, without asset-dir resolution (which depends on the
    /// environment no test may depend on).
    fn resources_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../assets/resources"
        ))
    }

    /// The production-shaped seam over the real pinned payloads.
    fn real_payloads(resource: Resource) -> Result<Payload> {
        crate::boot::load_from(&resources_dir(), resource)
    }

    /// A seam that refuses everything: a caller that writes no icon
    /// must never touch payloads either.
    fn refusing_payloads(resource: Resource) -> Result<Payload> {
        Err(CoreError::invalid(format!(
            "no payload for {} in this test",
            resource.label()
        )))
    }

    /// The `.ico` the real pinned payloads assemble into.
    fn real_icon() -> Vec<u8> {
        app_icon(&real_payloads).expect("the pinned icon payloads assemble")
    }

    #[test]
    fn render_matches_upstream_shape_byte_for_byte() {
        // The exact body upstream's fwprintf_s format strings produce
        // (with our user agent in the first comment line): the two
        // comment lines, the lowercase section, the two-space-aligned
        // `icon  = `, `label = `, every line newline-terminated.
        let text = render_autorun("UBUNTU", "autorun.ico");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5, "five lines: {text:?}");
        assert!(lines[0].starts_with("; Created by "), "{text:?}");
        assert_eq!(lines[1], "; https://rufus.ie");
        assert_eq!(lines[2], "[autorun]");
        assert_eq!(lines[3], "icon  = autorun.ico");
        assert_eq!(lines[4], "label = UBUNTU");
        assert!(text.ends_with("label = UBUNTU\n"), "trailing newline");
        // A different icon name rides through verbatim.
        assert!(render_autorun("x", "other.ico").contains("icon  = other.ico"));
    }

    #[test]
    fn sanitise_label_strips_controls_brackets_and_whitespace() {
        // The matrix: control characters and section syntax stripped,
        // whitespace trimmed and collapsed, Unicode kept.
        let cases: [(&str, Option<&str>); 8] = [
            ("a\r\nb", Some("ab")),
            ("x\0y", Some("xy")),
            ("[foo]", Some("foo")),
            ("plain", Some("plain")),
            ("  spaced  out  ", Some("spaced out")),
            ("a\t\tb", Some("a b")),
            ("   ", None),
            ("", None),
        ];
        for (input, want) in cases {
            assert_eq!(
                sanitise_label(input),
                want.map(str::to_string),
                "sanitising {input:?}"
            );
        }
    }

    #[test]
    fn sanitise_label_caps_at_32_characters_keeping_unicode() {
        // 40 ASCII characters: cut to 32.
        let long = "a".repeat(40);
        let got = sanitise_label(&long).expect("a non-empty label survives");
        assert_eq!(got.chars().count(), MAX_LABEL_CHARS);
        assert!(got.chars().all(|c| c == 'a'));

        // A multi-byte Unicode label survives whole below the cap and
        // is cut character-wise above it (no split code points).
        let unicode = "\u{1F600}".repeat(40); // 40 emoji, 4 bytes each
        let got = sanitise_label(&unicode).expect("a non-empty label survives");
        assert_eq!(got.chars().count(), MAX_LABEL_CHARS);
        assert!(got.chars().all(|c| c == '\u{1F600}'));

        // Control characters inside a Unicode label still strip.
        assert_eq!(
            sanitise_label("\u{e9}llo\r\nworld"),
            Some("\u{e9}lloworld".to_string())
        );
    }

    #[test]
    fn encode_autorun_is_utf16le_with_bom() {
        // Upstream writes via `fopen(..., "w, ccs=UTF-16LE")`: a BOM
        // then each character little-endian. ASCII stays 2 bytes per
        // character; a non-ASCII label encodes as its UTF-16 units.
        assert_eq!(encode_autorun("A"), vec![0xFF, 0xFE, 0x41, 0x00]);
        let text = render_autorun("\u{e9}", "autorun.ico");
        let bytes = encode_autorun(&text);
        assert_eq!(&bytes[..2], &[0xFF, 0xFE], "the BOM leads");
        assert_eq!(bytes.len() % 2, 0, "whole UTF-16 units");
        // Round-trip: decode the units back to the same text.
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        assert_eq!(String::from_utf16(&units).expect("valid UTF-16"), text);
    }

    #[test]
    fn build_icon_assembles_a_valid_ico_from_the_pinned_payloads() {
        let group = crate::boot::load_from(&resources_dir(), Resource::AppIconGroup)
            .expect("the pinned group loads");
        let images: Vec<Vec<u8>> = [
            Resource::Icon1,
            Resource::Icon2,
            Resource::Icon3,
            Resource::Icon4,
            Resource::Icon5,
        ]
        .iter()
        .map(|r| {
            crate::boot::load_from(&resources_dir(), *r)
                .expect("the pinned member loads")
                .bytes()
                .to_vec()
        })
        .collect();
        let refs: Vec<&[u8]> = images.iter().map(|image| image.as_slice()).collect();
        let ico = build_icon(group.bytes(), &refs).expect("the icon assembles");

        // ICONDIR: reserved 0, type 1, count 5.
        assert!(ico.len() >= 6, "header fits: {} bytes", ico.len());
        assert_eq!(&ico[0..4], &[0x00, 0x00, 0x01, 0x00]);
        let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
        assert_eq!(count, 5);
        assert_eq!(
            ico.len(),
            6 + count * 16 + images.iter().map(|i| i.len()).sum::<usize>()
        );

        // Every entry is in bounds and describes its own image.
        for (index, image) in images.iter().enumerate() {
            let base = 6 + index * 16;
            let offset = u32::from_le_bytes([
                ico[base + 12],
                ico[base + 13],
                ico[base + 14],
                ico[base + 15],
            ]) as usize;
            let size =
                u32::from_le_bytes([ico[base + 8], ico[base + 9], ico[base + 10], ico[base + 11]])
                    as usize;
            assert!(offset >= 6 + count * 16, "entry {index} offset {offset}");
            assert!(
                offset.checked_add(size).is_some_and(|end| end <= ico.len()),
                "entry {index} spans {offset}..{} of {}",
                offset + size,
                ico.len()
            );
            assert_eq!(size, image.len(), "entry {index} size");
            assert_eq!(
                &ico[offset..offset + size],
                image.as_slice(),
                "entry {index} carries its payload whole"
            );
            // The 12 leading bytes are the group's own (planes 1,
            // bit count 32 per the pinned directory).
            assert_eq!(u16::from_le_bytes([ico[base + 4], ico[base + 5]]), 1);
            assert_eq!(u16::from_le_bytes([ico[base + 6], ico[base + 7]]), 32);
        }
        // Offsets are consecutive.
        for (index, image) in images.iter().enumerate().take(count - 1) {
            let at = |i: usize| {
                let base = 6 + i * 16;
                u32::from_le_bytes([
                    ico[base + 12],
                    ico[base + 13],
                    ico[base + 14],
                    ico[base + 15],
                ]) as usize
            };
            assert_eq!(at(index) + image.len(), at(index + 1));
        }
    }

    #[test]
    fn build_icon_refuses_malformed_groups_and_mismatched_payloads() {
        let valid = real_icon();
        let group = crate::boot::load_from(&resources_dir(), Resource::AppIconGroup)
            .expect("the pinned group loads");
        // The real five payloads in entry order: the mutants below must
        // be the only deliberate wrongness, so the closing "still
        // valid" assembly compares against `real_icon()`.
        let members: Vec<Payload> = [
            Resource::Icon1,
            Resource::Icon2,
            Resource::Icon3,
            Resource::Icon4,
            Resource::Icon5,
        ]
        .iter()
        .map(|resource| {
            crate::boot::load_from(&resources_dir(), *resource).expect("the pinned member loads")
        })
        .collect();
        let five: Vec<&[u8]> = members.iter().map(Payload::bytes).collect();

        // Mutated groups, each refusing by name.
        let mut wrong_type = group.bytes().to_vec();
        wrong_type[2] = 2;
        let mut zero_count = group.bytes().to_vec();
        zero_count[4] = 0;
        let mut oversized_count = group.bytes().to_vec();
        oversized_count[4] = 65;
        let mut bad_size = group.bytes().to_vec();
        bad_size[14] = 0xFF; // first entry's bytesInRes low byte (6-byte header + entry offset 8)
        let mut oversized_image = group.bytes().to_vec();
        oversized_image[14..18].copy_from_slice(&(MAX_ICON_IMAGE_BYTES + 1).to_le_bytes());
        for (tag, group_bytes) in [
            ("short", group.bytes().get(..4)),
            ("wrong type", Some(wrong_type.as_slice())),
            ("zero count", Some(zero_count.as_slice())),
            ("oversized count", Some(oversized_count.as_slice())),
            (
                "truncated table",
                Some(group.bytes().get(..40).unwrap_or_default()),
            ),
        ] {
            let Some(group_bytes) = group_bytes else {
                panic!("{tag} has bytes to test");
            };
            let error = build_icon(group_bytes, &five).expect_err(tag);
            assert!(!error.to_string().is_empty(), "{tag} names itself");
        }

        // Count/payload mismatch.
        let error = build_icon(group.bytes(), &five[..4]).expect_err("four of five");
        assert!(error.to_string().contains("4"), "{error}");

        // A declared size that disagrees with the payload bytes.
        let error = build_icon(&bad_size, &five).expect_err("size mismatch");
        assert!(
            error.to_string().contains("declares"),
            "the mismatch names both counts: {error}"
        );

        // An oversized declared image refuses before any byte is read.
        let error = build_icon(&oversized_image, &five).expect_err("oversized");
        assert!(error.to_string().contains("cap"), "{error}");

        // And the valid inputs still assemble (the mutants above never
        // mutated the original slice).
        assert_eq!(
            build_icon(group.bytes(), &five).expect("still valid"),
            valid
        );
    }

    #[test]
    fn apply_writes_both_files_and_reports_their_relative_paths() {
        let scratch = tempfile::tempdir().expect("scratch fits");
        let mut reporter = VecReporter::new();
        let written = apply(
            scratch.path(),
            Some("Fancy Label"),
            &real_payloads,
            &mut reporter,
        )
        .expect("the pass writes");
        assert_eq!(written, vec![AUTORUN_NAME, ICON_NAME]);

        let autorun = scratch.path().join(AUTORUN_NAME);
        let bytes = std::fs::read(&autorun).expect("autorun.inf reads back");
        // The file is UTF-16LE with a BOM, decoding to the exact body.
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        assert_eq!(
            String::from_utf16(&units).expect("valid UTF-16"),
            render_autorun("Fancy Label", ICON_NAME)
        );
        // The icon is the assembled `.ico`, byte-identical.
        assert_eq!(
            std::fs::read(scratch.path().join(ICON_NAME)).expect("icon reads back"),
            real_icon()
        );
    }

    #[test]
    fn apply_skips_everything_when_the_label_sanitises_to_nothing() {
        let scratch = tempfile::tempdir().expect("scratch fits");
        let mut reporter = VecReporter::new();
        for label in [None, Some(""), Some("   "), Some("[\r\n]")] {
            let written = apply(scratch.path(), label, &refusing_payloads, &mut reporter)
                .expect("an empty label writes nothing");
            assert!(written.is_empty(), "{label:?} wrote {written:?}");
            assert!(
                !scratch.path().join(AUTORUN_NAME).exists(),
                "{label:?} wrote no autorun.inf"
            );
            assert!(
                !scratch.path().join(ICON_NAME).exists(),
                "{label:?} wrote no icon"
            );
        }
    }

    #[test]
    fn apply_skips_a_shipped_file_per_file_and_never_overwrites() {
        // A destination that already carries both files: the pass
        // writes neither, and the shipped bytes survive byte-for-byte.
        let scratch = tempfile::tempdir().expect("scratch fits");
        let shipped_autorun = b"shipped autorun";
        let shipped_icon = b"shipped icon";
        std::fs::write(scratch.path().join("AUTORUN.INF"), shipped_autorun)
            .expect("the shipped autorun writes");
        std::fs::write(scratch.path().join("autorun.ico"), shipped_icon)
            .expect("the shipped icon writes");
        let mut reporter = VecReporter::new();
        let written = apply(
            scratch.path(),
            Some("Label"),
            &refusing_payloads,
            &mut reporter,
        )
        .expect("both files shipped means nothing to do");
        assert!(written.is_empty(), "nothing written: {written:?}");
        assert_eq!(
            std::fs::read(scratch.path().join("AUTORUN.INF")).expect("autorun survives"),
            shipped_autorun
        );
        assert_eq!(
            std::fs::read(scratch.path().join("autorun.ico")).expect("icon survives"),
            shipped_icon
        );

        // Only the autorun shipped: the icon is still written (the
        // per-file rule), and the shipped autorun keeps its bytes.
        let scratch = tempfile::tempdir().expect("scratch fits");
        std::fs::write(scratch.path().join("autorun.inf"), shipped_autorun)
            .expect("the shipped autorun writes");
        let mut reporter = VecReporter::new();
        let written = apply(scratch.path(), Some("Label"), &real_payloads, &mut reporter)
            .expect("the icon still lands");
        assert_eq!(written, vec![ICON_NAME], "only the icon was written");
        assert_eq!(
            std::fs::read(scratch.path().join("autorun.inf")).expect("shipped autorun survives"),
            shipped_autorun
        );
        assert_eq!(
            std::fs::read(scratch.path().join(ICON_NAME)).expect("icon lands"),
            real_icon()
        );

        // Only the icon shipped: the autorun.inf lands and points at
        // the shipped icon's name; the shipped icon keeps its bytes.
        let scratch = tempfile::tempdir().expect("scratch fits");
        std::fs::write(scratch.path().join(ICON_NAME), shipped_icon)
            .expect("the shipped icon writes");
        let mut reporter = VecReporter::new();
        let written = apply(
            scratch.path(),
            Some("Label"),
            &refusing_payloads,
            &mut reporter,
        )
        .expect("the autorun still lands");
        assert_eq!(written, vec![AUTORUN_NAME], "only the autorun was written");
        assert_eq!(
            std::fs::read(scratch.path().join(ICON_NAME)).expect("shipped icon survives"),
            shipped_icon
        );
        // The payload seam was never consulted for the skipped icon —
        // `refusing_payloads` would have failed the call if it were.
    }

    #[test]
    fn apply_finds_a_mixed_case_shipped_file_case_insensitively() {
        // The case-insensitive rule covers both names at the root.
        let scratch = tempfile::tempdir().expect("scratch fits");
        std::fs::write(scratch.path().join("AutoRun.Inf"), b"shipped")
            .expect("the shipped autorun writes");
        let mut reporter = VecReporter::new();
        let written = apply(scratch.path(), Some("Label"), &real_payloads, &mut reporter)
            .expect("the shipped autorun is found");
        // The icon still writes (per-file rule); the autorun did not.
        assert_eq!(written, vec![ICON_NAME]);
        assert_eq!(
            std::fs::read(scratch.path().join("AutoRun.Inf")).expect("shipped bytes survive"),
            b"shipped"
        );
        assert!(
            !scratch.path().join("autorun.inf").exists(),
            "no second spelling of the shipped name"
        );
    }

    #[test]
    fn apply_refuses_when_the_path_is_a_symlink() {
        // A crafted tree pointing `autorun.inf` at a symlink: the pass
        // refuses (a real error), never writes through the link.
        let scratch = tempfile::tempdir().expect("scratch fits");
        let target = scratch.path().join("outside.txt");
        std::fs::write(&target, b"do not touch").expect("the link target writes");
        std::os::unix::fs::symlink(&target, scratch.path().join(AUTORUN_NAME))
            .expect("the symlink links");
        let mut reporter = VecReporter::new();
        let error = apply(
            scratch.path(),
            Some("Label"),
            &refusing_payloads,
            &mut reporter,
        )
        .expect_err("a symlinked autorun.inf refuses");
        assert!(
            error.to_string().contains("symlink"),
            "the refusal names the symlink: {error}"
        );
        assert_eq!(
            std::fs::read(&target).expect("the link target survives"),
            b"do not touch"
        );

        // Same for a symlinked icon.
        let scratch = tempfile::tempdir().expect("scratch fits");
        let target = scratch.path().join("outside.ico");
        std::fs::write(&target, b"do not touch").expect("the link target writes");
        std::os::unix::fs::symlink(&target, scratch.path().join(ICON_NAME))
            .expect("the symlink links");
        let mut reporter = VecReporter::new();
        let error = apply(scratch.path(), Some("Label"), &real_payloads, &mut reporter)
            .expect_err("a symlinked icon refuses");
        assert!(
            error.to_string().contains("symlink"),
            "the refusal names the symlink: {error}"
        );
        assert_eq!(
            std::fs::read(&target).expect("the link target survives"),
            b"do not touch"
        );
    }
}
