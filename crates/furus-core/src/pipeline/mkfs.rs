//! The mkfs step: format the stamped data partition.
//!
//! The partition must exist: without a prior `Mkpart` the step refuses
//! by name before opening anything. The native engines open one
//! partition view each and drop it before returning; the tool-based
//! engines (NTFS, ext2/3/4, UDF) release the whole-disk handle first
//! (see [`RunContext::release_device`](super::steps::RunContext::release_device))
//! so the external formatter can claim the partition node itself.
//!
//! `quick == false` is a full surface format (the Furus "quick format"
//! distinction): the partition zeroes first, in cancellable 1 MiB
//! pieces with a `Message` naming the bytes; `quick == true` writes
//! metadata only. The zero pass emits no `Progress` samples: its one
//! `Message` is the whole report, and the step's `StepStarted` /
//! `StepFinished` pair frames it. Cancellation is checked before
//! zeroing, between zero pieces and before the formatter call; a
//! formatter in flight cannot be interrupted (one external tool call
//! or one tight metadata write).
//!
//! A full format does not scan for bad blocks: zeroing is all
//! `quick == false` adds. The surface scan is a separate, opt-in
//! pass — [`badblocks`](super::badblocks) — that runs at the end of
//! [`Wipe`](super::wipe::run) when
//! [`RunOptions::badblocks`](super::RunOptions::badblocks) is set,
//! before any table, partition or format step, and reports through the
//! event-level `"badblocks"` pseudo-step (`Progress` samples plus its
//! pass and summary `Message` lines). The two are independent: either
//! can run without the other, and with both the scan finishes before
//! this step starts (that order is what the destructive scan relies
//! on: mkfs rewrites the surface the last scan pass left behind).
//!
//! Engine mapping, exhaustive: FAT32 and exFAT format natively against
//! the partition volume (serial from a fresh v4 UUID, non-zero refused
//! rather than substituted; FAT32's BPB hidden-sectors field carries
//! the partition's start LBA, read back from the stamped table); NTFS,
//! ext2/3/4 and UDF drive their external tools against the partition
//! node path with a run logger whose new records mirror into the event
//! stream. Constructor
//! refusals (a non-power-of-two cluster size, a bad label) pass
//! through untouched.

use std::path::Path;

use furus_proto::Filesystem;

use crate::error::CoreError;
use crate::error::Result;
use crate::fs::Volume;
use crate::fs::exfat;
use crate::fs::ext;
use crate::fs::fat32;
use crate::fs::ntfs;
use crate::fs::udf;
use crate::log::Logger;
use crate::part::plan::data_window;
use crate::pipeline::event::Event;
use crate::pipeline::steps::RunContext;
use crate::pipeline::steps::check_cancelled;
use crate::pipeline::steps::mirror_log;

/// Zero piece for the full-surface pass (1 MiB, the wipe window).
const ZERO_PIECE: u64 = 1024 * 1024;

/// A fresh non-zero 32-bit volume serial from a v4 UUID. Shared with
/// the Windows bootloader arm, which formats the ESP through the same
/// rule: a generated zero refuses rather than shipping an unset serial.
pub(crate) fn fresh_serial(what: &str) -> Result<u32> {
    let serial = uuid::Uuid::new_v4().as_u128() as u32;
    if serial == 0 {
        return Err(CoreError::invalid(format!(
            "generated {what} volume id is zero: refusing to ship an unset serial rather than substituting one"
        )));
    }
    Ok(serial)
}

/// Zero the whole partition in [`ZERO_PIECE`] pieces, checking
/// cancellation between pieces.
fn zero_partition(ctx: &RunContext<'_>, partition: &mut dyn Volume) -> Result<()> {
    let total = partition.total_bytes();
    let zeros = vec![0u8; ZERO_PIECE as usize];
    let mut pos = 0u64;
    while pos < total {
        check_cancelled(ctx)?;
        let piece = total.saturating_sub(pos).min(ZERO_PIECE);
        let piece_len = usize::try_from(piece).map_err(|_| {
            CoreError::invalid(format!("zero window of {piece} bytes does not fit"))
        })?;
        let window = zeros
            .get(..piece_len)
            .ok_or_else(|| CoreError::invalid("zero window runs past its buffer".to_string()))?;
        partition.write_all_at(pos, window)?;
        pos = pos.saturating_add(piece);
    }
    Ok(())
}

/// The data partition's first sector, in units of the device's sector
/// size: the value the FAT32 BPB's hidden-sectors field carries and the
/// start passed to `mkntfs -p` (which lands in the NTFS VBR at 0x1C).
/// The window is the one `Mkpart` stamped ([`RunContext::partitioned`]),
/// read back through the same [`data_window`] the platform opener uses,
/// so the field cannot drift from the table on the disk. Refuses by
/// name when the start does not fit the `u32` both formats can encode.
fn partition_start_lba(ctx: &mut RunContext<'_>) -> Result<u32> {
    let (table, layout) = ctx.partitioned.ok_or_else(|| {
        CoreError::invalid("no partition was created to format (run mkpart first)")
    })?;
    let size = ctx.device()?.size();
    let sector_size = ctx.device()?.sector_size();
    let (offset, _) = data_window(layout, table, sector_size, size)?;
    let lba = offset
        .checked_div(u64::from(sector_size))
        .ok_or_else(|| CoreError::invalid("sector size is zero: no partition start lba"))?;
    u32::try_from(lba).map_err(|_| {
        CoreError::invalid(format!(
            "partition start lba {lba} does not fit the u32 hidden-sectors field (fat32 bpb / ntfs vbr)"
        ))
    })
}

/// Format through an external tool against the partition node path,
/// mirroring the run logger's new records into the event stream on both
/// paths: a failing tool's log lines are exactly what the caller needs
/// to diagnose the refusal, so they are mirrored before the error
/// returns. `format` drives `mke2fs`/`mkntfs`/`mkudffs` through `fs::tool`
/// and never touches the `Volume` box.
fn format_with_tool(
    ctx: &mut RunContext<'_>,
    run: &dyn Fn(&Path, &Logger) -> Result<()>,
) -> Result<()> {
    let path = ctx.opener.partition_path()?;
    let before = ctx.logger.snapshot().len();
    let result = run(&path, &ctx.logger);
    mirror_log(ctx, before);
    result
}

/// Format the data partition with the step's engine and label.
pub(crate) fn run(
    ctx: &mut RunContext<'_>,
    filesystem: &Filesystem,
    label: &Option<String>,
    cluster_bytes: &Option<u32>,
    quick: bool,
) -> Result<()> {
    if ctx.partitioned.is_none() {
        return Err(CoreError::invalid(
            "no partition was created to format (run mkpart first)",
        ));
    }
    check_cancelled(ctx)?;
    // The partition view lives only inside this block: the tool-based
    // arms below must hold no open handle (not even a window view over
    // the shared device) when the external formatter claims the node,
    // so the box is dropped before they run.
    if !quick {
        let mut partition = ctx.opener.partition()?;
        ctx.reporter.event(Event::Message {
            level: "info",
            text: format!(
                "mkfs: zeroing {} partition bytes for a full-surface format",
                partition.total_bytes()
            ),
        });
        zero_partition(ctx, partition.as_mut())?;
    }
    check_cancelled(ctx)?;
    match filesystem {
        Filesystem::Fat32 => {
            // The BPB carries the partition's start LBA: DOS-family
            // loaders derive their read base from it (see `bpb`).
            let hidden_sectors = partition_start_lba(ctx)?;
            let mut partition = ctx.opener.partition()?;
            let options = fat32::format::FormatOptions {
                label: label.as_deref(),
                volume_id: fresh_serial("fat32")?,
                hidden_sectors,
                oem: fat32::bpb::DEFAULT_OEM,
            };
            // The user's `--cluster-bytes` reaches the native FAT32
            // writer here, as it already does for exFAT/NTFS/UDF.
            // `None` keeps the volume-derived tier; a bad size is
            // refused by the formatter before any byte moves.
            fat32::format::format_with_cluster_bytes(partition.as_mut(), &options, *cluster_bytes)?;
            Ok(())
        }
        Filesystem::Exfat => {
            let mut partition = ctx.opener.partition()?;
            let mut options = exfat::format::FormatOptions::new(fresh_serial("exfat")?);
            options.label = label.clone();
            options.cluster_bytes = *cluster_bytes;
            exfat::format::format(partition.as_mut(), &options)?;
            Ok(())
        }
        Filesystem::Ntfs => {
            // Read the start while the device handle is still open: the
            // helper needs it, and `release_device` below forgets it.
            let partition_start = partition_start_lba(ctx)?;
            let mut options = ntfs::Options::new(label.clone());
            if let Some(bytes) = cluster_bytes {
                options = options.with_cluster_bytes(*bytes)?;
            }
            options = options.with_partition_start(partition_start)?;
            // Release first: the tool wants its own exclusive claim on
            // the partition node (see `release_device`).
            ctx.release_device()?;
            format_with_tool(ctx, &|path, logger| {
                ntfs::format(path, &options, logger)?;
                Ok(())
            })
        }
        Filesystem::Ext2 => {
            ctx.release_device()?;
            format_ext(ctx, ext::Flavour::Ext2, label)
        }
        Filesystem::Ext3 => {
            ctx.release_device()?;
            format_ext(ctx, ext::Flavour::Ext3, label)
        }
        Filesystem::Ext4 => {
            ctx.release_device()?;
            format_ext(ctx, ext::Flavour::Ext4, label)
        }
        Filesystem::Udf => {
            // Read the sector size first (this opens the device when
            // nothing has yet), then release before the tool claims the
            // node — same protocol as the arms above.
            // One pure mapping owns the device-logical -> tool-block
            // decision, so a caller outside mkfs can pin it in tests
            // without opening a device.
            let block = udf::BlockSize::for_logical_block_size(ctx.device()?.sector_size())?;
            let mut options = udf::Options::new(block);
            if let Some(name) = label {
                options = options.with_label(name.clone())?;
            }
            ctx.release_device()?;
            format_with_tool(ctx, &|path, logger| {
                udf::format(path, &options, logger)?;
                Ok(())
            })
        }
    }
}

/// Format through `mke2fs` with `flavour`, attaching the step label
/// when one is set.
fn format_ext(
    ctx: &mut RunContext<'_>,
    flavour: ext::Flavour,
    label: &Option<String>,
) -> Result<()> {
    let mut options = ext::Options::new(flavour);
    if let Some(name) = label {
        options = options.with_label(name.clone())?;
    }
    format_with_tool(ctx, &|path, logger| {
        ext::format(path, &options, logger)?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::Level;
    use crate::part::TableKind;
    use crate::part::plan::LayoutKind;
    use crate::pipeline::event::VecReporter;
    use crate::pipeline::opener::Opener;
    use crate::pipeline::target::{Target, VecTarget};
    use std::cell::RefCell;
    use std::rc::Rc;

    /// A `Volume` over bytes shared with the test, so the mkfs arm's
    /// writes can be inspected after `run` without a real partition.
    #[derive(Clone)]
    struct SharedVolume {
        bytes: Rc<RefCell<Vec<u8>>>,
    }

    impl Volume for SharedVolume {
        fn total_bytes(&self) -> u64 {
            self.bytes.borrow().len() as u64
        }

        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
            let bytes = self.bytes.borrow();
            let at = usize::try_from(offset).map_err(|_| {
                CoreError::invalid("the read offset does not fit a usize".to_string())
            })?;
            let window = bytes.get(at..at + buf.len()).ok_or_else(|| {
                CoreError::invalid("the read window runs past the shared volume".to_string())
            })?;
            buf.copy_from_slice(window);
            Ok(())
        }

        fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
            let mut bytes = self.bytes.borrow_mut();
            let at = usize::try_from(offset).map_err(|_| {
                CoreError::invalid("the write offset does not fit a usize".to_string())
            })?;
            let window = bytes.get_mut(at..at + buf.len()).ok_or_else(|| {
                CoreError::invalid("the write window runs past the shared volume".to_string())
            })?;
            window.copy_from_slice(buf);
            Ok(())
        }
    }

    /// An opener that serves the whole disk and one shared FAT32
    /// partition view, with no partition node (the native arms need
    /// none).
    struct FatOpener {
        target: VecTarget,
        partition: SharedVolume,
    }

    impl Opener for FatOpener {
        fn device(&self) -> Result<Box<dyn Target>> {
            Ok(Box::new(self.target.clone()))
        }

        fn partition(&self) -> Result<Box<dyn Volume>> {
            Ok(Box::new(self.partition.clone()))
        }

        fn partition_path(&self) -> Result<std::path::PathBuf> {
            Err(CoreError::invalid("the fixture has no partition node"))
        }
    }

    /// A minimal opener serving one [`VecTarget`] as the whole disk. The
    /// helper under test only needs the device's size and sector size,
    /// so the partition and node seams refuse like the locator fixture
    /// in `write.rs` does.
    struct DeviceOpener {
        target: VecTarget,
    }

    impl Opener for DeviceOpener {
        fn device(&self) -> Result<Box<dyn Target>> {
            Ok(Box::new(self.target.clone()))
        }

        fn partition(&self) -> Result<Box<dyn Volume>> {
            Err(CoreError::invalid("test opener has no partition"))
        }

        fn partition_path(&self) -> Result<std::path::PathBuf> {
            Err(CoreError::invalid("test opener has no partition node"))
        }
    }

    #[test]
    fn partition_start_lba_returns_the_planned_data_start_in_sectors() {
        // The value `mkntfs -p` and the FAT32 BPB both carry comes from
        // the same `data_window` the opener resolves: pin it against the
        // planner's own window, never a literal, so a layout change
        // cannot silently pass with a stale expectation.
        const LEN: u64 = 64 * 1024 * 1024;
        let opener = DeviceOpener {
            target: VecTarget::new(LEN, 512).expect("fixture target fits"),
        };
        let mut reporter = VecReporter::new();
        let never = || false;
        let mut ctx = RunContext {
            opener: &opener,
            target: None,
            table: Some(TableKind::Mbr),
            partitioned: Some((TableKind::Mbr, LayoutKind::Single)),
            logger: Logger::new(Level::Info),
            reporter: &mut reporter,
            cancelled: &never,
            runtime_validation: false,
            extended_label: false,
            label: None,
            bootloader: None,
            options: crate::pipeline::RunOptions {
                verify: false,
                badblocks: false,
                retries: 3,
                retry_delay: std::time::Duration::ZERO,
                reset_usb: false,
            },
        };
        let (offset, _) = data_window(LayoutKind::Single, TableKind::Mbr, 512, LEN)
            .expect("the single data window plans");
        let expected = u32::try_from(offset / 512).expect("the start fits a u32");
        assert_eq!(expected, 2048, "the single layout starts at LBA 2048");
        assert_eq!(
            partition_start_lba(&mut ctx).expect("the start resolves"),
            expected,
            "the helper returns the planned data start in sectors"
        );
    }

    #[test]
    fn fat32_mkfs_passes_the_cluster_bytes_to_the_formatter() {
        // The FAT32 arm must forward the step's `--cluster-bytes`. The
        // BPB's sectors-per-cluster byte is the observable: 8192 bytes
        // on 512-byte sectors means 16, where the volume tier (4 KiB)
        // would have written 8.
        const LEN: u64 = 1024 * 1024 * 1024;
        let shared = Rc::new(RefCell::new(vec![0u8; LEN as usize]));
        let opener = FatOpener {
            target: VecTarget::new(LEN, 512).expect("fixture target fits"),
            partition: SharedVolume {
                bytes: Rc::clone(&shared),
            },
        };
        let mut reporter = VecReporter::new();
        let never = || false;
        let mut ctx = RunContext {
            opener: &opener,
            target: None,
            table: Some(TableKind::Mbr),
            partitioned: Some((TableKind::Mbr, LayoutKind::Single)),
            logger: Logger::new(Level::Info),
            reporter: &mut reporter,
            cancelled: &never,
            runtime_validation: false,
            extended_label: false,
            label: None,
            bootloader: None,
            options: crate::pipeline::RunOptions {
                verify: false,
                badblocks: false,
                retries: 3,
                retry_delay: std::time::Duration::ZERO,
                reset_usb: false,
            },
        };
        run(&mut ctx, &Filesystem::Fat32, &None, &Some(8192), true)
            .expect("the FAT32 arm formats with the explicit cluster size");
        assert_eq!(
            shared.borrow()[13],
            16,
            "the BPB carries the requested 8192-byte cluster (16 sectors)"
        );

        // An illegal size is refused by the formatter through this
        // same path before any byte is written.
        let pristine = Rc::new(RefCell::new(vec![0u8; LEN as usize]));
        let bad_opener = FatOpener {
            target: VecTarget::new(LEN, 512).expect("fixture target fits"),
            partition: SharedVolume {
                bytes: Rc::clone(&pristine),
            },
        };
        let mut bad_reporter = VecReporter::new();
        let mut bad_ctx = RunContext {
            opener: &bad_opener,
            target: None,
            table: Some(TableKind::Mbr),
            partitioned: Some((TableKind::Mbr, LayoutKind::Single)),
            logger: Logger::new(Level::Info),
            reporter: &mut bad_reporter,
            cancelled: &never,
            runtime_validation: false,
            extended_label: false,
            label: None,
            bootloader: None,
            options: crate::pipeline::RunOptions {
                verify: false,
                badblocks: false,
                retries: 3,
                retry_delay: std::time::Duration::ZERO,
                reset_usb: false,
            },
        };
        let error = run(&mut bad_ctx, &Filesystem::Fat32, &None, &Some(1536), true)
            .expect_err("a non-power-of-two cluster refuses");
        assert!(error.to_string().contains("power of two"), "{error}");
        assert!(
            pristine.borrow().iter().all(|&byte| byte == 0),
            "no byte was written before the refusal"
        );
    }
}
