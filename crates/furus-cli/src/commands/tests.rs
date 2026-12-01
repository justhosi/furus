use furus_core::part::plan::LayoutKind;
use furus_core::partition::TableKind;
use furus_proto::{Layout, PLAN_VERSION, Plan, Scheme, Step, Target};

use crate::Exit;
use crate::commands::opener_table_kind;
use crate::preflight;

/// A minimal plan carrying `steps`: the opener derivation only reads
/// steps and `options.scheme`, so device/image facts stay empty.
fn derivation_plan(steps: Vec<Step>) -> Plan {
    Plan {
        version: PLAN_VERSION,
        created_by: "test".to_string(),
        device: furus_proto::DeviceRef {
            path: "/dev/null".to_string(),
            block_device: false,
            size_bytes: None,
            serial: None,
            model: None,
            sysfs: None,
        },
        image: furus_proto::ImageRef {
            path: "image.iso".to_string(),
            size_bytes: 32_780,
            sha256: "0".repeat(64),
            kind: furus_proto::ImageKind::Iso,
        },
        options: furus_proto::Options {
            scheme: Scheme::Mbr,
            target: Target::Dual,
            filesystem: furus_proto::Filesystem::Fat32,
            label: None,
            cluster_bytes: None,
            quick_format: false,
            bad_blocks: false,
            verify: false,
            persistence: false,
            show_all: false,
            confirmed_serial: None,
            msdos_dir: None,
            windows_customization: None,
            wim_image_index: None,
            runtime_validation: false,
            extended_label: false,
        },
        steps,
        confirm: String::new(),
    }
}

/// The opener derivation follows the steps, not the options: the
/// layout rides on the `Mkpart` step, defaulting to single when no
/// `Mkpart` step is present.
#[test]
fn opener_derivation_reads_table_and_layout_off_the_steps() {
    let plan = derivation_plan(vec![
        Step::Mklabel {
            scheme: Scheme::Mbr,
        },
        Step::Mkpart {
            scheme: Scheme::Mbr,
            layout: Layout::UefiNtfs,
        },
    ]);
    let (table, layout) = match opener_table_kind(&plan) {
        Ok(pair) => pair,
        Err(fail) => panic!("agreeing steps derive: {}", fail.message),
    };
    assert_eq!(table, TableKind::Mbr);
    assert_eq!(layout, LayoutKind::UefiNtfs);

    // No mkpart step at all: the table falls back to the options
    // scheme and the layout to the single default.
    let plan = derivation_plan(vec![Step::Wipe]);
    let (table, layout) = match opener_table_kind(&plan) {
        Ok(pair) => pair,
        Err(fail) => panic!("fallbacks hold: {}", fail.message),
    };
    assert_eq!(table, TableKind::Mbr);
    assert_eq!(layout, LayoutKind::Single);
}

/// Two `Mkpart` steps with different layouts refuse before touching
/// the device, naming both layouts like the scheme refusal names
/// both schemes.
#[test]
fn opener_derivation_refuses_mkpart_layout_disagreement() {
    let plan = derivation_plan(vec![
        Step::Mkpart {
            scheme: Scheme::Mbr,
            layout: Layout::Single,
        },
        Step::Mkpart {
            scheme: Scheme::Mbr,
            layout: Layout::UefiNtfs,
        },
    ]);
    let refused = match opener_table_kind(&plan) {
        Ok(_) => panic!("disagreeing layouts must refuse"),
        Err(fail) => fail,
    };
    assert_eq!(refused.exit, Exit::Usage);
    assert_eq!(refused.kind, "invalid_plan");
    assert!(
        refused.message.contains("single"),
        "names the first layout: {}",
        refused.message
    );
    assert!(
        refused.message.contains("uefi_ntfs"),
        "names the second layout: {}",
        refused.message
    );
}

// ----------------------------------------------------------------------
// Slice 7c: the preflight image gate's standalone (image-less) shape
// ----------------------------------------------------------------------

/// A standalone plan shape: the empty image placeholder the front ends
/// seal for `planner::Options::no_image` plans, no write step, and the
/// requested bootloader step. Only the image gate (`check_image`) is
/// under test here; the device/safety gates need host fixtures the
/// seam integration tests own.
fn standalone_plan(mode: furus_proto::BootloaderMode) -> Plan {
    let mut plan = derivation_plan(vec![
        Step::Wipe,
        Step::Mklabel {
            scheme: Scheme::Mbr,
        },
        Step::Mkpart {
            scheme: Scheme::Mbr,
            layout: Layout::Single,
        },
        Step::Bootloader { mode },
    ]);
    plan.steps.push(Step::Finalize);
    plan.image = furus_proto::ImageRef {
        path: String::new(),
        size_bytes: 0,
        sha256: String::new(),
        kind: furus_proto::ImageKind::Unknown,
    };
    plan
}

#[test]
fn preflight_image_skips_a_standalone_non_bootable_plan() {
    // The empty placeholder is legal for the image-less bootloaders:
    // the stat/hash checks are skipped, so nothing is opened.
    let plan = standalone_plan(furus_proto::BootloaderMode::None);
    let cancel = furus_linux::Cancel::new();
    match preflight::check_image(&plan, &cancel, false) {
        Ok(()) => {}
        Err(fail) => panic!("a standalone non-bootable plan passes: {}", fail.message),
    }
}

#[test]
fn preflight_image_skips_a_standalone_freedos_plan() {
    let plan = standalone_plan(furus_proto::BootloaderMode::Freedos);
    let cancel = furus_linux::Cancel::new();
    match preflight::check_image(&plan, &cancel, false) {
        Ok(()) => {}
        Err(fail) => panic!("a standalone FreeDOS plan passes: {}", fail.message),
    }
}

#[test]
fn preflight_image_refuses_an_empty_path_with_an_image_bound_bootloader() {
    // Fail closed, mirroring the helper's `check_image` exactly (the
    // two gates must agree on the rule and the message): an empty
    // image path with a bootloader that transfers an image is a broken
    // plan, refused instead of an empty-named open failure.
    let plan = standalone_plan(furus_proto::BootloaderMode::Grub2);
    let cancel = furus_linux::Cancel::new();
    let refused = match preflight::check_image(&plan, &cancel, false) {
        Ok(()) => panic!("an empty image path with grub2 must refuse"),
        Err(fail) => fail,
    };
    assert_eq!(refused.exit, Exit::Usage);
    assert_eq!(refused.kind, "invalid_plan");
    assert_eq!(
        refused.message,
        "the plan carries no image reference; this bootloader transfers an \
         image - rebuild the plan"
    );
}

#[test]
fn preflight_image_refuses_a_wiped_then_failed_plan_with_a_write_step() {
    // Slice 7c review fix, mirroring the helper: a hand-built plan
    // that keeps a write step behind an image-less bootloader (the
    // wiped-then-failed shape) classifies as not standalone, so the
    // empty path is refused with the pinned message before any step
    // runs — not skipped as standalone and failed only at the write.
    let mut plan = standalone_plan(furus_proto::BootloaderMode::None);
    plan.steps.insert(
        3,
        Step::Write {
            mode: furus_proto::WriteMode::Copy,
        },
    );
    let cancel = furus_linux::Cancel::new();
    let refused = match preflight::check_image(&plan, &cancel, false) {
        Ok(()) => panic!("a write step behind a no-bootloader plan must refuse"),
        Err(fail) => fail,
    };
    assert_eq!(refused.exit, Exit::Usage);
    assert_eq!(refused.kind, "invalid_plan");
    assert_eq!(
        refused.message,
        "the plan carries no image reference; this bootloader transfers an \
         image - rebuild the plan"
    );
}

// ---------------------------------------------------------------------------
// `furus list` human line and USB link diagnostics (S40.8 part b)
// ---------------------------------------------------------------------------

/// A hand-built discovery device: `list_device_line` renders the same
/// seven columns for discovered and hand-built devices alike.
fn list_device(name: &str) -> furus_linux::Device {
    furus_linux::Device {
        sysfs: format!("fixture/class/block/{name}"),
        name: name.to_string(),
        dev_path: format!("/dev/{name}"),
        size_bytes: 30_208,
        sector_size: 512,
        physical_sector_size: 512,
        removable: true,
        read_only: false,
        usb: true,
        vendor: Some("SanDisk".to_string()),
        model: Some("Extreme".to_string()),
        serial: Some("4C530001120202116584".to_string()),
        transport: furus_linux::Transport::Usb,
        partition_table: Some("dos".to_string()),
        vid_pid: Some("0781:5583".to_string()),
        port_path: None,
        partitions: Vec::new(),
        usb_version: None,
        usb_speed_mbps: None,
    }
}

/// The seven-column human line keeps its established shape, and the
/// link info is appended exactly when discovery read it.
#[test]
fn list_human_line_appends_the_usb_link_only_when_present() {
    let plain = list_device("sdb");
    let line = crate::commands::list_device_line(&plain);
    assert_eq!(
        line,
        "/dev/sdb  29.50 KiB  usb  removable  SanDisk Extreme  \
         serial=4C530001120202116584  0 partition(s)",
        "without link facts the line stays byte-identical"
    );

    let mut linked = plain.clone();
    linked.usb_version = Some("3.20".to_string());
    linked.usb_speed_mbps = Some(10000);
    let line = crate::commands::list_device_line(&linked);
    assert!(
        line.ends_with("  USB 3.2 (10 Gbps)"),
        "the link info rides the line in Rufus wording: {line}"
    );
    assert!(
        line.starts_with(
            "/dev/sdb  29.50 KiB  usb  removable  SanDisk Extreme  \
             serial=4C530001120202116584  0 partition(s)"
        ),
        "the seven established columns are untouched: {line}"
    );
}

/// A downgraded 3.x link prints its own `warning:` line in the
/// established style; a healthy link prints none.
#[test]
fn list_usb_warning_line_prints_only_for_a_downgraded_link() {
    let mut device = list_device("sdb");
    assert_eq!(crate::commands::usb_warning_line(&device), None);
    device.usb_version = Some("3.20".to_string());
    device.usb_speed_mbps = Some(480);
    assert_eq!(
        crate::commands::usb_warning_line(&device).as_deref(),
        Some(
            "warning:  USB 3.2 device running at USB 2.0 speed (480 Mbps); \
             check the cable/port"
        ),
    );
    device.usb_speed_mbps = Some(5000);
    assert_eq!(crate::commands::usb_warning_line(&device), None);
}

/// The two new `Device` fields appear in the `--json` payload only when
/// discovery read them: the serialised form never carries `null`s for
/// them, so byte-compatibility for unread links holds.
#[test]
fn list_json_carries_usb_link_fields_only_when_present() {
    let mut device = list_device("sdb");
    let without = serde_json::to_value(&device).expect("serialise");
    assert!(
        without.get("usb_version").is_none(),
        "unread version must not serialise: {without}"
    );
    assert!(
        without.get("usb_speed_mbps").is_none(),
        "unread speed must not serialise: {without}"
    );

    device.usb_version = Some("3.20".to_string());
    device.usb_speed_mbps = Some(20000);
    let with = serde_json::to_value(&device).expect("serialise");
    assert_eq!(with["usb_version"], "3.20");
    assert_eq!(with["usb_speed_mbps"], 20000);
    // `to_pretty`'s serde map sorts keys alphabetically, so the wire
    // order is not the struct order — only presence is pinned here.
    let keys: Vec<String> = with.as_object().expect("object").keys().cloned().collect();
    assert!(
        keys.contains(&"usb_version".to_string()) && keys.contains(&"usb_speed_mbps".to_string()),
        "{keys:?}"
    );
}
