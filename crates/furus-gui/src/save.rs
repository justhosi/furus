//! Pure decisions for the GUI "Save drive to image" action (S40 4.16
//! slice 9/9 part c, Rufus 4.16's drive export).
//!
//! Everything that decides *what will happen* lives here as a pure
//! function, so the Slint side only mirrors it and the click handler in
//! `main.rs` only executes it:
//!
//! * [`format_from_extension`] — `.vhd` (ASCII case-insensitive) means
//!   a Fixed-VHD container, everything else a byte-identical raw
//!   image, the same default the CLI's `furus save` applies to its
//!   output name;
//! * [`default_save_filename`] — the suggested dialog name
//!   `<device-basename>-<YYYYMMDD>.vhd`, sanitised to a portable stem;
//! * [`save_button_enabled`] / [`save_disabled_reason`] — the
//!   enablement matrix (a device, no run, no busy dialog) and the
//!   status-line sentence for each disabled case;
//! * [`overwrite_policy`] — an existing destination is only replaced
//!   when the save dialog itself confirmed the replacement (the XDG
//!   portal save mode, `zenity --confirm-overwrite` and
//!   `kdialog --getsavefilename` all do); without that confirmation
//!   the open is refused instead of silently truncating.
//!
//! The date comes from [`current_date_compact`], which reuses
//! `furus_core::log::format_timestamp`'s civil calendar so no second
//! date conversion is written. It is a **UTC** date (std has no local
//! timezone database); the filename is a suggestion, so a UTC today is
//! honest and never wrong by more than a day boundary.

use std::path::Path;

use furus_proto::SaveFormat;

/// The container a save produces when the dialog's name decides: a
/// `.vhd` extension (ASCII case-insensitive) means Fixed VHD, anything
/// else — `.img`, no extension, a multi-suffix name — is raw. Pure so
/// the default is testable.
#[must_use]
pub fn format_from_extension(path: &Path) -> SaveFormat {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("vhd") => SaveFormat::Vhd,
        _ => SaveFormat::Raw,
    }
}

/// The suggested save-dialog name for a device: its path basename
/// (anything that is not ASCII alphanumeric, `-`, `_` or `.` becomes
/// `_`, and a name whose sanitised stem is empty or all underscores
/// degrades to `device`), the compact UTC date and the `.vhd` default
/// extension. `date_compact` is injected so the shape is testable
/// without a clock.
#[must_use]
pub fn default_save_filename(device_path: &str, date_compact: &str) -> String {
    let stem = std::path::Path::new(device_path)
        .file_name()
        .and_then(|name| name.to_str())
        .map_or_else(|| "device".to_string(), sanitize_filename_stem);
    let stem = if stem.is_empty() || stem.bytes().all(|byte| byte == b'_') {
        "device"
    } else {
        stem.as_str()
    };
    format!("{stem}-{date_compact}.vhd")
}

/// Keep ASCII alphanumerics, `-`, `_` and `.`; every other character —
/// separators, spaces, control bytes, non-ASCII — becomes `_`.
fn sanitize_filename_stem(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

/// Today's date as `YYYYMMDD` (UTC), derived from the shared core
/// timestamp so the calendar arithmetic has one source of truth.
#[must_use]
pub fn current_date_compact() -> String {
    furus_core::log::format_timestamp(std::time::SystemTime::now())
        .split('T')
        .next()
        .unwrap_or_default()
        .replace('-', "")
}

/// Whether the SAVE button may open the save dialog: a device must be
/// selected, no run (write *or* save) may be in flight, and no save
/// dialog may already be open. Pure; `main.rs` supplies the three
/// facts.
#[must_use]
pub fn save_button_enabled(has_device: bool, run_active: bool, busy: bool) -> bool {
    save_disabled_reason(has_device, run_active, busy).is_none()
}

/// The status-line sentence for a disabled SAVE button, first blocking
/// reason wins. `None` when the button may open the dialog.
#[must_use]
pub fn save_disabled_reason(
    has_device: bool,
    run_active: bool,
    busy: bool,
) -> Option<&'static str> {
    if !has_device {
        Some("select a device first")
    } else if run_active {
        Some("a run is in flight; wait for it to finish or cancel it")
    } else if busy {
        Some("a save dialog is already open")
    } else {
        None
    }
}

/// The overwrite decision for the chosen destination: `confirmed` is
/// the save dialog's own replacement confirmation (all three backends
/// confirm before they return a selection). An existing file without
/// that confirmation is refused with a note instead of being opened
/// for truncation; a new file needs no confirmation.
///
/// The existence probe is `symlink_metadata`, the same rule
/// `furus_core::export::open_output` applies (a dangling symlink
/// exists and refuses, before `open_output` refuses the link again).
pub fn overwrite_policy(confirmed: bool, path: &Path) -> Result<bool, String> {
    if confirmed {
        return Ok(true);
    }
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "refusing to overwrite {} without a replacement confirmation",
            path.display()
        ));
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use furus_proto::SaveFormat;

    use super::{
        current_date_compact, default_save_filename, format_from_extension, overwrite_policy,
        sanitize_filename_stem, save_button_enabled, save_disabled_reason,
    };

    // -- format default ------------------------------------------------------

    #[test]
    fn a_vhd_extension_defaults_the_format_to_vhd() {
        for name in ["out.vhd", "OUT.VHD", "/x/y/disk.Vhd", "a.b.vhd"] {
            assert_eq!(
                format_from_extension(Path::new(name)),
                SaveFormat::Vhd,
                "{name}"
            );
        }
    }

    #[test]
    fn every_other_extension_defaults_to_raw() {
        for name in [
            "out.img",
            "out",
            "out.vhd.gz",
            "out.iso",
            "out.raw",
            "a.b.vhdx",
            "",
        ] {
            assert_eq!(
                format_from_extension(Path::new(name)),
                SaveFormat::Raw,
                "{name}"
            );
        }
    }

    // -- default filename ----------------------------------------------------

    #[test]
    fn the_default_name_is_device_basename_date_and_vhd() {
        assert_eq!(
            default_save_filename("/dev/sdz", "20261201"),
            "sdz-20261201.vhd"
        );
        assert_eq!(
            default_save_filename("/dev/mapper/usb-stick", "20260102"),
            "usb-stick-20260102.vhd"
        );
    }

    #[test]
    fn strange_device_names_are_sanitised_and_never_empty() {
        // A basename with a control byte and a space keeps only
        // portable characters.
        assert_eq!(
            default_save_filename("/dev/sd\u{1}a b", "20261201"),
            "sd_a_b-20261201.vhd"
        );
        // The basename is the path's last component: a trailing
        // segment is dropped, like any file name would be.
        assert_eq!(
            default_save_filename("/dev/x/c", "20261201"),
            "c-20261201.vhd"
        );
        // A basename whose bytes carry nothing usable degrades to
        // `device` instead of an empty stem.
        assert_eq!(
            default_save_filename("/dev/\u{fffd}", "20261201"),
            "device-20261201.vhd"
        );
        // A device path with no basename at all degrades the same way.
        assert_eq!(default_save_filename("", "20261201"), "device-20261201.vhd");
    }

    #[test]
    fn today_is_a_compact_utc_date() {
        let today = current_date_compact();
        assert_eq!(today.len(), 8, "{today}");
        assert!(today.bytes().all(|byte| byte.is_ascii_digit()), "{today}");
        let year: u32 = today[..4].parse().expect("a four-digit year");
        assert!((2024..=2100).contains(&year), "{today}");
    }

    #[test]
    fn the_stem_sanitiser_maps_everything_unportable_to_underscore() {
        assert_eq!(sanitize_filename_stem("sdz"), "sdz");
        assert_eq!(sanitize_filename_stem("a-b_c.d"), "a-b_c.d");
        assert_eq!(sanitize_filename_stem("a/b"), "a_b");
        assert_eq!(sanitize_filename_stem("a b"), "a_b");
        assert_eq!(sanitize_filename_stem("a\u{1}b"), "a_b");
        assert_eq!(sanitize_filename_stem("ä"), "_");
    }

    // -- enablement matrix ---------------------------------------------------

    #[test]
    fn the_save_button_enables_only_with_a_device_no_run_and_no_busy_dialog() {
        // Fully available.
        assert!(save_button_enabled(true, false, false));
        // Every missing precondition disables, in every combination.
        for has_device in [false, true] {
            for run_active in [false, true] {
                for busy in [false, true] {
                    let expected = has_device && !run_active && !busy;
                    assert_eq!(
                        save_button_enabled(has_device, run_active, busy),
                        expected,
                        "device={has_device} run={run_active} busy={busy}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_disabled_reason_names_the_first_missing_precondition() {
        assert_eq!(
            save_disabled_reason(false, true, true),
            Some("select a device first")
        );
        assert_eq!(
            save_disabled_reason(true, true, true),
            Some("a run is in flight; wait for it to finish or cancel it")
        );
        assert_eq!(
            save_disabled_reason(true, false, true),
            Some("a save dialog is already open")
        );
        assert_eq!(save_disabled_reason(true, false, false), None);
    }

    // -- overwrite policy ----------------------------------------------------

    #[test]
    fn a_dialog_confirmed_replacement_always_overwrites() {
        // Even for a path that does not exist at all, the dialog's
        // confirmation is the caller's word; open_output applies its
        // own rules afterwards.
        assert_eq!(
            overwrite_policy(true, Path::new("/nonexistent/furus-save/x.vhd")),
            Ok(true)
        );
    }

    #[test]
    fn an_existing_destination_without_confirmation_is_refused() {
        let path = std::env::temp_dir().join(format!(
            "furus-gui-save-{}-existing.vhd",
            std::process::id()
        ));
        std::fs::write(&path, b"existing").expect("the fixture file creates");
        let result = overwrite_policy(false, &path);
        std::fs::remove_file(&path).expect("the fixture file removes");
        let message = result
            .expect_err("an unconfirmed overwrite refuses")
            .to_string();
        assert!(
            message.contains("without a replacement confirmation"),
            "{message}"
        );
    }

    #[test]
    fn a_new_destination_without_confirmation_opens_create_new() {
        assert_eq!(
            overwrite_policy(false, Path::new("/nonexistent/furus-save/new.vhd")),
            Ok(false)
        );
    }
}
