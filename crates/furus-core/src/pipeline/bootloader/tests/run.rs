use super::uefi::UEFI_DISK_BYTES;
use super::uefi::prefilled_uefi_disk;
use super::uefi::uefi_image_bytes;
use super::*;

#[test]
fn run_none_reports_and_writes_nothing() {
    let partitions = Rc::new(Cell::new(0usize));
    let opener = CountingOpener {
        partitions: Rc::clone(&partitions),
    };
    let mut reporter = Recorder::default();
    let mut ctx = run_context(&opener, &mut reporter);
    run(
        &mut ctx,
        &BootloaderMode::None,
        &image_ref("missing.iso", furus_proto::ImageKind::Iso),
        &furus_proto::Filesystem::Fat32,
        None,
        None,
        None,
    )
    .expect("none always runs");
    assert_eq!(partitions.get(), 0, "the partition never opens");
    assert_eq!(reporter.events.len(), 1, "one info event at most");
}

#[test]
fn run_wired_modes_reach_the_image() {
    // `Kolibri` is wired and does read the image tree: with a bogus
    // image path the run gets past the shared gate to the image open
    // (an I/O refusal naming the path), never `NotImplemented` — and
    // the partition still never opens. `Freedos` is wired too but
    // short-circuits before the tree (see the test below), so it no
    // longer belongs in this table.
    let mode = BootloaderMode::Kolibri;
    let partitions = Rc::new(Cell::new(0usize));
    let opener = CountingOpener {
        partitions: Rc::clone(&partitions),
    };
    let mut reporter = Recorder::default();
    let mut ctx = run_context(&opener, &mut reporter);
    let error = run(
        &mut ctx,
        &mode,
        &image_ref("missing.iso", furus_proto::ImageKind::Iso),
        &furus_proto::Filesystem::Fat32,
        None,
        None,
        None,
    )
    .expect_err("a missing image refuses");
    assert!(
        !matches!(error, CoreError::NotImplemented { .. }),
        "a wired mode is never NotImplemented: {error:?}"
    );
    assert_eq!(partitions.get(), 0, "the partition never opens");
}

#[test]
fn run_uefi_ntfs_writes_the_image_and_reports_both_lines() {
    // Through the real `run` path with a bogus image path (proving
    // no image tree opens) on an NTFS plan: the image lands at the
    // 1 MiB ESP offset, the head and the data window keep the
    // prefill, the data partition never opens, the disk flushes
    // once, and both log lines report.
    seed_exe_assets();
    let (target, before) = prefilled_uefi_disk();
    let partitions = Rc::new(Cell::new(0usize));
    let opener = DiskOpener {
        target: target.clone(),
        partitions: Rc::clone(&partitions),
    };
    let mut reporter = Recorder::default();
    let mut ctx = run_context_table(&opener, &mut reporter, Some(TableKind::Mbr));
    run(
        &mut ctx,
        &BootloaderMode::UefiNtfs,
        &image_ref("missing.iso", furus_proto::ImageKind::Iso),
        &furus_proto::Filesystem::Ntfs,
        None,
        None,
        None,
    )
    .expect("the run lands");
    assert_eq!(partitions.get(), 0, "the data partition never opens");
    let texts: Vec<&str> = reporter
        .events
        .iter()
        .filter_map(|event| match event {
            crate::pipeline::event::Event::Message { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        texts.contains(&"Writing UEFI:NTFS data..."),
        "the reference line reports: {texts:?}"
    );
    assert!(
        texts.contains(&"wrote UEFI:NTFS image (1048576 bytes at offset 1048576)"),
        "the completion line names bytes and offset: {texts:?}"
    );
    let after = target.bytes().expect("the disk reads back");
    let image = uefi_image_bytes();
    assert_eq!(
        &after[1024 * 1024..2 * 1024 * 1024],
        &image[..],
        "the image lands whole at the ESP offset"
    );
    assert_eq!(
        &after[..1024 * 1024],
        &before[..1024 * 1024],
        "the head keeps the prefill"
    );
    let (data_offset, data_len) =
        crate::part::plan::data_window(LayoutKind::UefiNtfs, TableKind::Mbr, 512, UEFI_DISK_BYTES)
            .expect("the data window plans");
    assert_eq!(
        &after[data_offset as usize..(data_offset + data_len) as usize],
        &before[data_offset as usize..(data_offset + data_len) as usize],
        "the data window's bytes are untouched"
    );
    assert_eq!(target.flushes(), 1, "the run flushes the disk once");
}

#[test]
fn run_uefi_ntfs_refuses_fat32_before_any_write() {
    // A FAT32 plan refuses naming the filesystem, with the device
    // byte-identical and the partition never opened.
    seed_exe_assets();
    let (target, before) = prefilled_uefi_disk();
    let partitions = Rc::new(Cell::new(0usize));
    let opener = DiskOpener {
        target: target.clone(),
        partitions: Rc::clone(&partitions),
    };
    let mut reporter = Recorder::default();
    let mut ctx = run_context_table(&opener, &mut reporter, Some(TableKind::Mbr));
    let error = run(
        &mut ctx,
        &BootloaderMode::UefiNtfs,
        &image_ref("missing.iso", furus_proto::ImageKind::Iso),
        &furus_proto::Filesystem::Fat32,
        None,
        None,
        None,
    )
    .expect_err("a fat32 plan refuses");
    let text = error.to_string();
    assert!(text.contains("fat32"), "names the filesystem: {text}");
    assert!(text.contains("NTFS or exFAT"), "names the rule: {text}");
    assert!(text.is_ascii(), "stays ASCII: {text}");
    assert_eq!(partitions.get(), 0, "the data partition never opens");
    assert_eq!(
        target.bytes().expect("the disk reads back"),
        before,
        "no byte moved in 67108864 bytes of disk"
    );
}

#[test]
fn run_uefi_ntfs_without_a_table_refuses() {
    // No recorded table, no window: the run refuses before any
    // write, with the device byte-identical.
    seed_exe_assets();
    let (target, before) = prefilled_uefi_disk();
    let partitions = Rc::new(Cell::new(0usize));
    let opener = DiskOpener {
        target: target.clone(),
        partitions: Rc::clone(&partitions),
    };
    let mut reporter = Recorder::default();
    let mut ctx = run_context_table(&opener, &mut reporter, None);
    let error = run(
        &mut ctx,
        &BootloaderMode::UefiNtfs,
        &image_ref("missing.iso", furus_proto::ImageKind::Iso),
        &furus_proto::Filesystem::Ntfs,
        None,
        None,
        None,
    )
    .expect_err("a table-less run refuses");
    let text = error.to_string();
    assert!(
        text.contains("recorded partition table"),
        "names the missing bound: {text}"
    );
    assert!(text.is_ascii(), "stays ASCII: {text}");
    assert_eq!(partitions.get(), 0, "the data partition never opens");
    assert_eq!(
        target.bytes().expect("the disk reads back"),
        before,
        "no byte moved in 67108864 bytes of disk"
    );
}

/// An [`Opener`](crate::pipeline::opener::Opener) serving one shared
/// formatted FAT32 volume as the data partition, so a full `run`
/// can install embedded assets without a real device. Counts
/// `partition()` calls to prove the arm reached the volume.
struct FreedosOpener {
    volume: SharedVolume,
    partitions: Rc<Cell<usize>>,
}

impl crate::pipeline::opener::Opener for FreedosOpener {
    fn device(&self) -> Result<Box<dyn crate::pipeline::target::Target>> {
        Err(CoreError::invalid("test opener has no device"))
    }

    fn partition(&self) -> Result<Box<dyn Volume>> {
        self.partitions.set(self.partitions.get() + 1);
        Ok(Box::new(self.volume.clone()))
    }

    fn partition_path(&self) -> Result<std::path::PathBuf> {
        Err(CoreError::invalid("test opener has no partition node"))
    }
}

#[test]
fn run_freedos_succeeds_without_a_readable_image_tree() {
    // FreeDOS installs only embedded payloads, so a standalone plan
    // whose image is not a readable ISO/UDF tree still succeeds:
    // mirroring `MsDos`, the tree is never opened. The install lands
    // on the FAT32 partition with the embedded COMMAND.COM and the
    // summary line reported.
    seed_exe_assets();
    let volume = SharedVolume::blank(64 * 1024 * 1024);
    Fat32::format(
        Box::new(volume.clone()),
        &FormatOptions {
            volume_id: 0x1234_5678,
            ..Default::default()
        },
    )
    .expect("the volume formats");
    let partitions = Rc::new(Cell::new(0usize));
    let opener = FreedosOpener {
        volume: volume.clone(),
        partitions: Rc::clone(&partitions),
    };
    let mut reporter = Recorder::default();
    let mut ctx = run_context_table(&opener, &mut reporter, None);
    run(
        &mut ctx,
        &BootloaderMode::Freedos,
        &image_ref("not-an-iso.bin", furus_proto::ImageKind::Raw),
        &furus_proto::Filesystem::Fat32,
        None,
        None,
        None,
    )
    .expect("freedos installs without reading the image");
    assert_eq!(partitions.get(), 1, "the data partition opens once");
    let mut fat = Fat32::open(Box::new(volume.clone())).expect("the volume reopens");
    let back = fat
        .read_file("/COMMAND.COM")
        .expect("COMMAND.COM reads back");
    assert!(!back.is_empty(), "the embedded payload landed");
    let texts: Vec<&str> = reporter
        .events
        .iter()
        .filter_map(|event| match event {
            crate::pipeline::event::Event::Message { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        texts.iter().any(|text| text.contains("installed freedos")),
        "the completion line reports: {texts:?}"
    );
}
