use furus_core::report::ImageReport;
use furus_core::uefi_sb::SecureBootFinding;
use furus_proto::{Layout, Scheme, Step};

use crate::output::{describe_step, firmware_line, report_summary, secure_boot_lines};

/// The human mkpart line prints scheme and layout in their JSON
/// spellings.
#[test]
fn describe_step_prints_mkpart_scheme_and_layout() {
    let line = describe_step(&Step::Mkpart {
        scheme: Scheme::Gpt,
        layout: Layout::UefiNtfs,
    });
    assert_eq!(line, "mkpart (scheme gpt layout uefi_ntfs)");
    let line = describe_step(&Step::Mkpart {
        scheme: Scheme::Mbr,
        layout: Layout::Single,
    });
    assert_eq!(line, "mkpart (scheme mbr layout single)");
}

fn finding(path: &str, detail: &str) -> SecureBootFinding {
    SecureBootFinding {
        code: "sbat-below-minimum".to_string(),
        path: path.to_string(),
        detail: detail.to_string(),
    }
}

fn report_with(warnings: Vec<SecureBootFinding>) -> ImageReport {
    ImageReport {
        kind: "iso".to_string(),
        has_efi: true,
        secure_boot_warnings: warnings,
        ..ImageReport::default()
    }
}

/// The summary counter joins after the boot entry: absent when clean,
/// singular for one finding, plural for more.
#[test]
fn report_summary_counts_secure_boot_warnings() {
    assert!(
        !report_summary(&report_with(vec![])).contains("secure boot"),
        "a clean audit stays out of the summary"
    );
    let one = report_summary(&report_with(vec![finding(
        "/efi/boot/bootx64.efi",
        "shim 3 below 4",
    )]));
    assert!(one.contains("boot uefi, secure boot: 1 warning"), "{one}");
    let two = report_summary(&report_with(vec![
        finding("/efi/boot/bootx64.efi", "shim 3 below 4"),
        finding("/efi/boot/grubx64.efi", "grub 4 below 5"),
    ]));
    assert!(two.ends_with("secure boot: 2 warnings"), "{two}");
}

/// The list renderer: one `secure boot:  <path>: <detail>` line per
/// finding in report order, capped at ten plus an `... and N more`
/// line, and nothing at all for a clean audit.
#[test]
fn secure_boot_lines_render_findings_with_a_ten_line_cap() {
    assert!(secure_boot_lines(&report_with(vec![])).is_empty());

    let one = secure_boot_lines(&report_with(vec![finding(
        "/efi/boot/bootx64.efi",
        "shim 3 below 4",
    )]));
    assert_eq!(
        one,
        vec!["secure boot:  /efi/boot/bootx64.efi: shim 3 below 4".to_string()]
    );

    let many: Vec<_> = (0..12)
        .map(|index| finding(&format!("/efi/boot/file{index}.efi"), "unparsable"))
        .collect();
    let lines = secure_boot_lines(&report_with(many));
    assert_eq!(lines.len(), 11, "{lines:?}");
    assert_eq!(lines[0], "secure boot:  /efi/boot/file0.efi: unparsable");
    assert_eq!(lines[9], "secure boot:  /efi/boot/file9.efi: unparsable");
    assert_eq!(lines[10], "secure boot:  ... and 2 more");
}

/// The cap boundary: exactly ten findings stay uncapped with no `... and`
/// line; the eleventh collapses into the one-line `... and 1 more` tail.
#[test]
fn secure_boot_lines_at_the_boundary_ten_stay_whole_eleven_get_a_tail() {
    let ten: Vec<_> = (0..10)
        .map(|index| finding(&format!("/efi/boot/file{index}.efi"), "unparsable"))
        .collect();
    let lines = secure_boot_lines(&report_with(ten));
    assert_eq!(lines.len(), 10, "{lines:?}");
    assert!(lines.iter().all(|line| !line.contains("more")), "{lines:?}");

    let eleven: Vec<_> = (0..11)
        .map(|index| finding(&format!("/efi/boot/file{index}.efi"), "unparsable"))
        .collect();
    let lines = secure_boot_lines(&report_with(eleven));
    assert_eq!(lines.len(), 11, "{lines:?}");
    assert_eq!(lines[10], "secure boot:  ... and 1 more");
}

/// Image-derived text never reaches the terminal raw: the path (from
/// the ISO/UDF tree index) and the detail (`.sbat` component text) both
/// route through the shared sanitiser, so an ESC sequence or an
/// embedded newline cannot split the line or inject into the terminal.
#[test]
fn secure_boot_lines_sanitise_the_image_derived_path_and_detail() {
    let lines = secure_boot_lines(&report_with(vec![finding(
        "/efi/boot/\u{1b}[2Jevil.efi",
        "shim 3 below 4\ninjected line",
    )]));
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert!(!line.contains('\u{1b}'), "{line:?}");
    assert!(!line.contains('\n'), "{line:?}");
    assert_eq!(
        line,
        "secure boot:  /efi/boot/?[2Jevil.efi: shim 3 below 4?injected line"
    );
}

/// The firmware line: absent for a report without a tag, one plain
/// line when the raw image carries one (S40 4.16 slice 8a). The tag is
/// an in-code literal (`FwKind::as_str`), never image text, so nothing
/// here sanitises.
#[test]
fn firmware_line_prints_only_when_present() {
    assert!(firmware_line(&report_with(vec![])).is_none());
    let tagged = ImageReport {
        kind: "raw".to_string(),
        firmware: Some(furus_core::fsprobe::FwKind::Uimage),
        ..ImageReport::default()
    };
    assert_eq!(firmware_line(&tagged).as_deref(), Some("firmware: uimage"));
}

/// `--json` needs no change: the field round-trips through serde, and a
/// clean report keeps the key out of the payload entirely
/// (`skip_serializing_if = "Vec::is_empty"`).
#[test]
fn image_report_json_round_trips_secure_boot_warnings() {
    let clean = serde_json::to_string(&report_with(vec![])).expect("serialize clean report");
    assert!(!clean.contains("secure_boot_warnings"), "{clean}");
    let clean: ImageReport = serde_json::from_str(&clean).expect("deserialize clean report");
    assert!(clean.secure_boot_warnings.is_empty());

    let dirty = report_with(vec![finding("/efi/boot/bootx64.efi", "shim 3 below 4")]);
    let json = serde_json::to_string(&dirty).expect("serialize dirty report");
    assert!(json.contains("secure_boot_warnings"), "{json}");
    let round: ImageReport = serde_json::from_str(&json).expect("deserialize dirty report");
    assert_eq!(round.secure_boot_warnings, dirty.secure_boot_warnings);
}
