//! The read-only device save request (S40 4.16 slice 9b): the wire types
//! the front ends (CLI, GUI) hand to the helper's `StartSave` method and
//! the helper parses back.
//!
//! The save request is deliberately *not* a [`crate::Plan`]: a save is a
//! single read-only stream (device → image file), not a plan of write
//! steps, and its confirm-hash machinery would be dead weight. What does
//! cross the boundary is the container format ([`SaveFormat`]), kept as
//! one shared enum so the CLI's flag, the D-Bus argument and the helper's
//! parser cannot drift apart. The rest of the request travels as plain
//! D-Bus arguments (`device: String`, `format: String`, `length: u64`,
//! the destination as an already-open file descriptor) — parsed and
//! validated by the helper's `furus-helper::save` module, which owns the
//! refusal messages.
//!
//! Trust boundary: the source device string is caller-supplied text and
//! is sanitised (`device_text`) by the helper before it is echoed into
//! any event or refusal, like every device-derived string.

use std::fmt;

/// The image container a save produces. The wire tags are the lowercase
/// strings the `StartSave` `format` argument accepts; the CLI's
/// `--format` flag and its `.vhd`-extension default both land here, so
/// there is exactly one spelling of each format in the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveFormat {
    /// A byte-identical raw image (no container, no footer).
    Raw,
    /// A Fixed-VHD image: the source bytes plus the 512-byte `conectix`
    /// footer (the same container `furus-core::image::open_image` reads
    /// back and the one Rufus writes).
    Vhd,
}

impl SaveFormat {
    /// Lowercase wire tag, e.g. `"vhd"`.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Vhd => "vhd",
        }
    }

    /// Parse a `StartSave` `format` argument (or a CLI `--format` value):
    /// ASCII case-insensitive against the two wire tags. Anything else
    /// (including an empty string) is `None` — the caller turns that into
    /// its refusal, so unknown formats never reach a device.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.eq_ignore_ascii_case("raw") {
            Some(Self::Raw)
        } else if text.eq_ignore_ascii_case("vhd") {
            Some(Self::Vhd)
        } else {
            None
        }
    }
}

impl fmt::Display for SaveFormat {
    /// Lowercase wire tag (same as [`SaveFormat::as_str`]).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_tags_are_lowercase_and_round_trip() {
        for (format, tag) in [(SaveFormat::Raw, "raw"), (SaveFormat::Vhd, "vhd")] {
            assert_eq!(format.as_str(), tag);
            assert_eq!(format.to_string(), tag);
            assert_eq!(
                serde_json::to_string(&tag).expect("a plain string serialises"),
                format!(r#""{tag}""#)
            );
            assert_eq!(SaveFormat::parse(tag), Some(format));
        }
    }

    #[test]
    fn parse_is_ascii_case_insensitive_and_refuses_everything_else() {
        assert_eq!(SaveFormat::parse("RAW"), Some(SaveFormat::Raw));
        assert_eq!(SaveFormat::parse("VHD"), Some(SaveFormat::Vhd));
        assert_eq!(SaveFormat::parse("Vhd"), Some(SaveFormat::Vhd));
        for junk in ["", " ", "qcow2", "iso", "raw ", "vhd2", "0", "výhd"] {
            assert_eq!(SaveFormat::parse(junk), None, "{junk:?} must refuse");
        }
    }
}
