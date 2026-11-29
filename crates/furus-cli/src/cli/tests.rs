use std::path::PathBuf;

use clap::Parser;

use crate::cli::{Cli, Command};
use crate::commands::write_options;

/// `--reset-usb` parses on `write` (absent by default) and reaches
/// [`RunOptions`](furus_core::pipeline::RunOptions) verbatim, with
/// the reference retry policy alongside: the parse half and the
/// plumbing half of the flag, without running a plan.
#[test]
fn write_reset_usb_parses_and_plumbs_to_run_options() {
    let cli = Cli::try_parse_from(["furus", "write", "--plan", "plan.json"])
        .expect("write parses without the flag");
    let Command::Write {
        plan, reset_usb, ..
    } = &cli.command
    else {
        panic!("expected the write subcommand");
    };
    assert_eq!(plan, &PathBuf::from("plan.json"));
    assert!(!*reset_usb);
    assert!(!write_options(false, false, *reset_usb).reset_usb);

    let cli = Cli::try_parse_from(["furus", "write", "--plan", "plan.json", "--reset-usb"])
        .expect("write parses with the flag");
    let Command::Write { reset_usb, .. } = &cli.command else {
        panic!("expected the write subcommand");
    };
    assert!(*reset_usb);
    let options = write_options(true, true, *reset_usb);
    assert!(options.reset_usb);
    assert!(options.verify);
    assert!(options.badblocks);
    // The reference policy (`0x140010a40`) rides along unchanged.
    assert_eq!(options.retries, 3);
    assert_eq!(options.retry_delay, std::time::Duration::from_secs(5));
}

/// `--win-image-index` parses on `plan` and `write` (S40), and `0` is a
/// parse error naming the 1-based rule: WIM image indices start at 1
/// (see `furus analyze`). Absent, the value stays `None` and the plan
/// keeps its pre-S40 shape.
#[test]
fn win_image_index_parses_on_plan_and_write_and_refuses_zero() {
    let cli = Cli::try_parse_from([
        "furus",
        "plan",
        "--image",
        "i.iso",
        "--device",
        "/dev/null",
        "--bootloader",
        "windows",
        "--win-image-index",
        "3",
    ])
    .expect("plan parses with the flag");
    let Command::Plan {
        win_image_index, ..
    } = &cli.command
    else {
        panic!("expected the plan subcommand");
    };
    assert_eq!(*win_image_index, Some(3));

    let cli = Cli::try_parse_from([
        "furus",
        "write",
        "--plan",
        "plan.json",
        "--win-image-index",
        "7",
    ])
    .expect("write parses with the flag");
    let Command::Write {
        win_image_index, ..
    } = &cli.command
    else {
        panic!("expected the write subcommand");
    };
    assert_eq!(*win_image_index, Some(7));

    let cli = Cli::try_parse_from(["furus", "write", "--plan", "plan.json"])
        .expect("write parses without the flag");
    let Command::Write {
        win_image_index, ..
    } = &cli.command
    else {
        panic!("expected the write subcommand");
    };
    assert_eq!(*win_image_index, None);

    let err = Cli::try_parse_from([
        "furus",
        "plan",
        "--image",
        "i.iso",
        "--device",
        "/dev/null",
        "--win-image-index",
        "0",
    ])
    .expect_err("index 0 is a parse error");
    assert!(
        err.to_string().contains("image indices start at 1"),
        "the refusal names the 1-based rule: {err}"
    );
}
