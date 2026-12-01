//! The S17 write adapters: core [`Target`](furus_core::pipeline::Target)
//! and [`Opener`](furus_core::pipeline::Opener) over the block
//! [`Sink`](crate::block::Sink)s.
//!
//! Two openers share one cached-handle core:
//!
//! * [`DeviceOpener`] — a real device node plus its partition geometry;
//! * [`FileOpener`] — the `--device-file` test seam: a regular file,
//!   created when absent, sized from its own length.
//!
//! The sharing is load-bearing, not convenience. [`BlockDevice`] opens
//! `O_RDWR|O_EXCL` (a busy refusal first releases stale mounts of that
//! disk and its partitions, then retries the claim once), and on Linux
//! the exclusive claim is per-disk: while
//! the whole-disk handle is open, opening `/dev/sdb1` (or running a
//! formatter that wants its own claim) fails with `EBUSY`. So
//! [`Opener::partition`](furus_core::pipeline::Opener::partition)
//! never opens a second handle — it returns a [`SinkVolume`] window
//! over the same open device — and the tool-based `Mkfs` arms release
//! the handle first (see
//! [`RunContext::release_device`](furus_core::pipeline::steps::RunContext::release_device)
//! and [`Opener::release`](furus_core::pipeline::Opener::release)):
//! flush, close, forget, and reopen lazily on the next use. The
//! partition node wait lives here too: only the adapter knows the
//! sysfs root, the disk name and the node spelling, so
//! [`DeviceOpener::partition_path`](DeviceOpener::partition_path)
//! polls [`wait_for_partitions`](crate::wipe::wait_for_partitions)
//! before handing the node to an external formatter. Core stays
//! platform-free throughout.
//!
//! Agreement with [`Mkpart`](furus_core::pipeline::mkpart): the
//! partition window is not recomputed here — both sides feed the same
//! `(layout, table, sector size, byte size)` tuple, read off the same opened
//! handle, into the same
//! [`data_window`](furus_core::part::plan::data_window)
//! planner call, so the formatted window is the stamped partition by
//! construction. The partition node spelling follows the same tuple
//! through
//! [`data_partition_number`](furus_core::part::plan::data_partition_number),
//! so the node names the data partition however the layout orders it.
//! The ESP node follows the same tuple through
//! [`esp_window`](furus_core::part::plan::esp_window): the lookup
//! proves the layout stamps an `esp` role before any node is named,
//! and layouts without one (`Single`, `Persistence`) refuse instead
//! of guessing `/dev/<disk>1`.

use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use furus_core::error::CoreError;
use furus_core::error::Result;
use furus_core::fs::Volume;
use furus_core::part::TableKind;
use furus_core::part::plan::LayoutKind;
use furus_core::part::plan::data_partition_number;
use furus_core::part::plan::data_window;
use furus_core::part::plan::esp_window;
use furus_core::pipeline::MountedPartition;
use furus_core::pipeline::Opener;
use furus_core::pipeline::Target;
use furus_core::planner::DeviceFacts;
use furus_core::planner::DeviceProbe;
use furus_core::text::device_text;
use furus_proto::DeviceRef;
use furus_proto::Filesystem;

use crate::block::AlignedBuf;
use crate::block::BlockDevice;
use crate::block::Sink;
use crate::inspect::partition_name;
use crate::model::Device;
use crate::mounts::DevNum;
use crate::mounts::MountTable;
use crate::mounts::unmount_order;
use crate::sysfs::SysfsRoot;
use crate::wipe::PARTITION_POLL_INTERVAL;
use crate::wipe::PARTITION_POLL_TIMEOUT;
use crate::wipe::wait_for_partition_device;
use crate::wipe::wait_for_partitions;

/// Probe one target path for the shared plan builder: `std::fs::metadata`
/// decides existence and the block-device bit, and sysfs discovery fills
/// the mapper facts when the path names a discovered disk.
///
/// This is the thin platform half of [`furus_core::planner::device_ref`]:
/// all grading rules stay in core, while this crate owns the `/sys` read
/// and the `/dev` node facts. The GUI uses the same function for a path
/// it received outside its device list, and [`plan_device_ref`] directly
/// for a selected [`Device`] model.
#[must_use]
pub fn probe_device(path: &Path, sysfs: &SysfsRoot) -> DeviceProbe {
    let (exists, block_device, error) = match std::fs::metadata(path) {
        Ok(meta) => (true, meta.file_type().is_block_device(), None),
        Err(source) => (false, false, Some(source.to_string())),
    };
    let shown = path.display().to_string();
    let facts = crate::sysfs::enumerate(sysfs)
        .ok()
        .and_then(|devices| devices.into_iter().find(|known| known.dev_path == shown));
    let facts = facts.map(|found| DeviceFacts {
        size_bytes: found.size_bytes,
        serial: found.serial,
        model: found.model,
        sysfs: found.sysfs,
    });
    DeviceProbe {
        path: shown,
        exists,
        block_device,
        error,
        facts,
    }
}

/// Convert a discovered [`Device`] into the plan's [`DeviceRef`], the
/// straight mapping the S24 GUI needs for a selected device model: a
/// discovered device is by construction a block device, and every mapper
/// field comes from the same sysfs facts the CLI probe uses.
#[must_use]
pub fn plan_device_ref(device: &Device) -> DeviceRef {
    DeviceRef {
        path: device.dev_path.clone(),
        block_device: true,
        size_bytes: Some(device.size_bytes),
        serial: device.serial.clone(),
        model: device.model.clone(),
        sysfs: Some(device.sysfs.clone()),
    }
}

/// A core [`Target`] over any block [`Sink`]: buffered sinks delegate
/// unchanged, while a direct sink (the kernel accepted `O_DIRECT`)
/// bounces unaligned caller slices through an aligned block first.
/// The sector size is stored, not probed — a
/// [`Sink`] has no sector concept (alignment is a direct-I/O property,
/// not geometry), so the opener supplies the discovery value the
/// device was opened with.
#[derive(Debug)]
pub struct SinkTarget<S: Sink> {
    sink: Arc<S>,
    sector_size: u32,
}

impl<S: Sink> SinkTarget<S> {
    /// Share `sink` (never re-open it) with `sector_size`-byte sectors.
    pub fn new(sink: Arc<S>, sector_size: u32) -> Self {
        Self { sink, sector_size }
    }
}

/// One aligned unit of the direct-I/O bounce below, in bytes.
const BOUNCE_ALIGN_U64: u64 = AlignedBuf::ALIGN as u64;

/// Whether a caller pointer already meets the direct-I/O address rule.
fn ptr_is_aligned(ptr: usize) -> bool {
    ptr.is_multiple_of(AlignedBuf::ALIGN)
}

/// Whether offset, pointer and length already meet the direct rule, so
/// the call can run straight through to the sink.
fn request_is_aligned(offset: u64, ptr: usize, len: usize) -> bool {
    ptr_is_aligned(ptr)
        && offset.is_multiple_of(BOUNCE_ALIGN_U64)
        && (len as u64).is_multiple_of(BOUNCE_ALIGN_U64)
}

/// Reject a bounce buffer that cannot back an aligned kernel request:
/// its data window must be non-empty and a whole number of
/// [`AlignedBuf::ALIGN`] blocks. Both the 4096-byte metadata window
/// and the 256 KiB bulk window satisfy this.
fn check_bounce(bounce: &AlignedBuf) -> Result<()> {
    if bounce.is_empty() || !bounce.len().is_multiple_of(AlignedBuf::ALIGN) {
        return Err(CoreError::invalid(format!(
            "bounce buffer has {} bytes, needs a non-empty multiple of {}",
            bounce.len(),
            AlignedBuf::ALIGN
        )));
    }
    Ok(())
}

/// A device byte count adapted to `usize` for a slice index, with the
/// value and what it means named on refusal (never a wrap).
fn as_usize(value: u64, what: &str) -> Result<usize> {
    usize::try_from(value)
        .map_err(|_| CoreError::invalid(format!("{what} {value} does not fit usize")))
}

/// Write `buf` at `offset` through aligned blocks drawn from `bounce`.
///
/// Interior blocks covered end to end copy straight in. Edge blocks
/// read-modify-write so neighbouring bytes survive. The final block
/// is **clamped to `sink.size()`**: a device whose extent ends inside
/// a block has a partial tail, which reads and writes through
/// [`Sink::read_tail_at`]/[`Sink::write_tail_at`] with only the valid
/// bytes — never a full block past the device end. The caller window
/// has already been validated as non-empty and in bounds; invalid
/// windows go to the sink for its canonical message.
fn bounce_write_range<S: Sink>(
    sink: &S,
    bounce: &mut AlignedBuf,
    offset: u64,
    buf: &[u8],
) -> Result<()> {
    check_bounce(bounce)?;
    if buf.is_empty() {
        return Ok(());
    }
    let block_size = bounce.len() as u64;
    let size = sink.size();
    let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
        CoreError::invalid(format!(
            "bounce write of {} bytes at offset {offset} overflows",
            buf.len()
        ))
    })?;
    if end > size {
        return Err(CoreError::invalid(format!(
            "bounce write [{offset}, {end}) does not fit the {size} byte sink"
        )));
    }
    let mut block_start = offset / block_size * block_size;
    while block_start < end {
        let next = block_start.checked_add(block_size).ok_or_else(|| {
            CoreError::invalid(format!("bounce block at offset {block_start} overflows"))
        })?;
        let is_tail = next > size;
        let block_end = if is_tail { size } else { next };
        if block_end <= block_start {
            return Err(CoreError::invalid(format!(
                "bounce block at offset {block_start} has no room before the device end {size}"
            )));
        }
        let ov_start = block_start.max(offset);
        let ov_end = block_end.min(end);
        if ov_start >= ov_end {
            return Err(CoreError::invalid(format!(
                "bounce block at offset {block_start} misses the write window at offset {offset}"
            )));
        }
        let window_len = as_usize(block_end - block_start, "bounce block window")?;
        let in_block = as_usize(ov_start - block_start, "bounce block offset")?;
        let caller_start = as_usize(ov_start - offset, "bounce caller offset")?;
        let caller_len = as_usize(ov_end - ov_start, "bounce caller length")?;
        let caller_end = caller_start.checked_add(caller_len).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce write window at offset {offset} overflows usize"
            ))
        })?;
        let in_block_end = in_block.checked_add(caller_len).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce block window at offset {block_start} overflows usize"
            ))
        })?;
        let full = !is_tail && in_block == 0 && caller_len == window_len;
        let window = bounce.as_mut_slice().get_mut(..window_len).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce block at offset {block_start} runs past the bounce buffer"
            ))
        })?;
        if full {
            let src = buf.get(caller_start..caller_end).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bounce write window at offset {offset} runs past the caller buffer"
                ))
            })?;
            window.copy_from_slice(src);
            sink.write_all_at(block_start, &window[..window_len])?;
        } else {
            // Read the whole valid window first: every byte outside
            // the caller's overlap is then real device data, not an
            // uninitialised remainder of the bounce buffer.
            if is_tail {
                sink.read_tail_at(block_start, &mut window[..])?;
            } else {
                sink.read_at(block_start, &mut window[..])?;
            }
            let src = buf.get(caller_start..caller_end).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bounce write window at offset {offset} runs past the caller buffer"
                ))
            })?;
            let dst = window.get_mut(in_block..in_block_end).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bounce block at offset {block_start} runs past the bounce buffer"
                ))
            })?;
            dst.copy_from_slice(src);
            if is_tail {
                sink.write_tail_at(block_start, &window[..window_len])?;
            } else {
                sink.write_all_at(block_start, &window[..window_len])?;
            }
        }
        block_start = block_end;
    }
    Ok(())
}

/// Read `buf.len()` bytes at `offset` through aligned blocks,
/// using `bounce` as the kernel-facing window and copying only the
/// requested overlap out. The final block is clamped to the device
/// end and read through [`Sink::read_tail_at`], so a partial tail is
/// returned without asking the kernel for a full block past EOF.
fn bounce_read_range<S: Sink>(
    sink: &S,
    bounce: &mut AlignedBuf,
    offset: u64,
    buf: &mut [u8],
) -> Result<()> {
    check_bounce(bounce)?;
    if buf.is_empty() {
        return Ok(());
    }
    let block_size = bounce.len() as u64;
    let size = sink.size();
    let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
        CoreError::invalid(format!(
            "bounce read of {} bytes at offset {offset} overflows",
            buf.len()
        ))
    })?;
    if end > size {
        return Err(CoreError::invalid(format!(
            "bounce read [{offset}, {end}) does not fit the {size} byte sink"
        )));
    }
    let mut block_start = offset / block_size * block_size;
    while block_start < end {
        let next = block_start.checked_add(block_size).ok_or_else(|| {
            CoreError::invalid(format!("bounce block at offset {block_start} overflows"))
        })?;
        let is_tail = next > size;
        let block_end = if is_tail { size } else { next };
        if block_end <= block_start {
            return Err(CoreError::invalid(format!(
                "bounce block at offset {block_start} has no room before the device end {size}"
            )));
        }
        let ov_start = block_start.max(offset);
        let ov_end = block_end.min(end);
        if ov_start >= ov_end {
            return Err(CoreError::invalid(format!(
                "bounce block at offset {block_start} misses the read window at offset {offset}"
            )));
        }
        let window_len = as_usize(block_end - block_start, "bounce block window")?;
        let in_block = as_usize(ov_start - block_start, "bounce block offset")?;
        let caller_start = as_usize(ov_start - offset, "bounce caller offset")?;
        let caller_len = as_usize(ov_end - ov_start, "bounce caller length")?;
        let caller_end = caller_start.checked_add(caller_len).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce read window at offset {offset} overflows usize"
            ))
        })?;
        let in_block_end = in_block.checked_add(caller_len).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce block window at offset {block_start} overflows usize"
            ))
        })?;
        let window = bounce.as_mut_slice().get_mut(..window_len).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce block at offset {block_start} runs past the bounce buffer"
            ))
        })?;
        if is_tail {
            sink.read_tail_at(block_start, &mut window[..])?;
        } else {
            sink.read_at(block_start, &mut window[..])?;
        }
        let src = window.get(in_block..in_block_end).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce block at offset {block_start} runs past the bounce buffer"
            ))
        })?;
        let dst = buf.get_mut(caller_start..caller_end).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce read window at offset {offset} runs past the caller buffer"
            ))
        })?;
        dst.copy_from_slice(src);
        block_start = block_end;
    }
    Ok(())
}

/// Zero `[offset, offset + len)` through whole aligned blocks, using
/// `bounce` as the kernel-facing window. Interior blocks get all
/// zeroes; edge blocks and the final partial block read the valid
/// window first so bytes outside the requested range survive, then
/// write only that range back. No uninitialised bounce bytes and no
/// write past the device end can reach the kernel.
fn bounce_zero_range<S: Sink>(
    sink: &S,
    bounce: &mut AlignedBuf,
    offset: u64,
    len: u64,
) -> Result<()> {
    check_bounce(bounce)?;
    if len == 0 {
        return Ok(());
    }
    let block_size = bounce.len() as u64;
    let size = sink.size();
    let end = offset.checked_add(len).ok_or_else(|| {
        CoreError::invalid(format!(
            "bounce zero of {len} bytes at offset {offset} overflows"
        ))
    })?;
    if end > size {
        return Err(CoreError::invalid(format!(
            "bounce zero [{offset}, {end}) does not fit the {size} byte sink"
        )));
    }
    let mut block_start = offset / block_size * block_size;
    while block_start < end {
        let next = block_start.checked_add(block_size).ok_or_else(|| {
            CoreError::invalid(format!("bounce block at offset {block_start} overflows"))
        })?;
        let is_tail = next > size;
        let block_end = if is_tail { size } else { next };
        if block_end <= block_start {
            return Err(CoreError::invalid(format!(
                "bounce block at offset {block_start} has no room before the device end {size}"
            )));
        }
        let ov_start = block_start.max(offset);
        let ov_end = block_end.min(end);
        if ov_start >= ov_end {
            return Err(CoreError::invalid(format!(
                "bounce block at offset {block_start} misses the zero window at offset {offset}"
            )));
        }
        let window_len = as_usize(block_end - block_start, "bounce block window")?;
        let in_block = as_usize(ov_start - block_start, "bounce block offset")?;
        let zero_len = as_usize(ov_end - ov_start, "bounce zero length")?;
        let in_block_end = in_block.checked_add(zero_len).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce block window at offset {block_start} overflows usize"
            ))
        })?;
        let full = !is_tail && in_block == 0 && zero_len == window_len;
        let window = bounce.as_mut_slice().get_mut(..window_len).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce block at offset {block_start} runs past the bounce buffer"
            ))
        })?;
        if full {
            window.fill(0);
        } else {
            if is_tail {
                sink.read_tail_at(block_start, &mut window[..])?;
            } else {
                sink.read_at(block_start, &mut window[..])?;
            }
            let zero = window.get_mut(in_block..in_block_end).ok_or_else(|| {
                CoreError::invalid(format!(
                    "bounce block at offset {block_start} runs past the bounce buffer"
                ))
            })?;
            zero.fill(0);
        }
        if is_tail {
            sink.write_tail_at(block_start, &window[..window_len])?;
        } else {
            sink.write_all_at(block_start, &window[..window_len])?;
        }
        block_start = block_end;
    }
    Ok(())
}

/// Whole-buffer write over `sink`: the fast path when everything is
/// already aligned (or the sink is buffered), otherwise the aligned
/// bounce. Invalid windows delegate to the sink for its canonical
/// bounds message — the bounce never masks one.
fn direct_write_all_at<S: Sink>(sink: &S, offset: u64, buf: &[u8]) -> Result<()> {
    if !sink.is_direct() {
        return sink.write_all_at(offset, buf);
    }
    if buf.is_empty() {
        return sink.write_all_at(offset, buf);
    }
    let end = match offset.checked_add(buf.len() as u64) {
        Some(end) => end,
        None => return sink.write_all_at(offset, buf),
    };
    if end > sink.size() {
        return sink.write_all_at(offset, buf);
    }
    if request_is_aligned(offset, buf.as_ptr() as usize, buf.len()) {
        return sink.write_all_at(offset, buf);
    }
    let mut bounce = AlignedBuf::with_len(AlignedBuf::ALIGN);
    bounce_write_range(sink, &mut bounce, offset, buf)
}

/// Positional read over `sink` with the same fast/bounce split as
/// [`direct_write_all_at`]: aligned caller windows run straight
/// through, anything else is covered block by block.
fn direct_read_at<S: Sink>(sink: &S, offset: u64, buf: &mut [u8]) -> Result<()> {
    if !sink.is_direct() {
        return sink.read_at(offset, buf);
    }
    if buf.is_empty() {
        return sink.read_at(offset, buf);
    }
    let end = match offset.checked_add(buf.len() as u64) {
        Some(end) => end,
        None => return sink.read_at(offset, buf),
    };
    if end > sink.size() {
        return sink.read_at(offset, buf);
    }
    if request_is_aligned(offset, buf.as_ptr() as usize, buf.len()) {
        return sink.read_at(offset, buf);
    }
    let mut bounce = AlignedBuf::with_len(AlignedBuf::ALIGN);
    bounce_read_range(sink, &mut bounce, offset, buf)
}

/// Chunked write over `sink`: the fast path when the whole buffer is
/// already aligned (the sink keeps its own chunk and cancellation
/// semantics), otherwise one bounce per caller chunk so cancellation
/// still stops on whole-chunk boundaries with whole-chunk counts.
/// The bounce is the writer's canonical 256 KiB aligned I/O buffer:
/// a whole chunk then crosses to the kernel in one aligned request
/// instead of being chopped into 4096-byte read-modify-writes.
fn direct_write_cancellable<S: Sink>(
    sink: &S,
    offset: u64,
    buf: &[u8],
    chunk: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<u64> {
    if chunk == 0 {
        return sink.write_all_at_cancellable(offset, buf, chunk, cancelled);
    }
    if !sink.is_direct() {
        return sink.write_all_at_cancellable(offset, buf, chunk, cancelled);
    }
    if buf.is_empty() {
        return sink.write_all_at_cancellable(offset, buf, chunk, cancelled);
    }
    let end = match offset.checked_add(buf.len() as u64) {
        Some(end) => end,
        None => return sink.write_all_at_cancellable(offset, buf, chunk, cancelled),
    };
    if end > sink.size() {
        return sink.write_all_at_cancellable(offset, buf, chunk, cancelled);
    }
    if request_is_aligned(offset, buf.as_ptr() as usize, buf.len()) {
        return sink.write_all_at_cancellable(offset, buf, chunk, cancelled);
    }
    let mut bounce = AlignedBuf::io_buffer();
    let total = buf.len();
    let mut done: usize = 0;
    while done < total {
        if cancelled() {
            return Ok(done as u64);
        }
        let remaining = match total.checked_sub(done) {
            Some(remaining) => remaining,
            None => {
                return Err(CoreError::invalid(format!(
                    "bounce cancellable write at offset {offset} underflows"
                )));
            }
        };
        let piece_len = remaining.min(chunk);
        let piece_end = match done.checked_add(piece_len) {
            Some(piece_end) => piece_end,
            None => {
                return Err(CoreError::invalid(format!(
                    "bounce cancellable write at offset {offset} overflows usize"
                )));
            }
        };
        let piece = buf.get(done..piece_end).ok_or_else(|| {
            CoreError::invalid(format!(
                "bounce cancellable write at offset {offset} runs past the caller buffer"
            ))
        })?;
        let piece_offset = match offset.checked_add(done as u64) {
            Some(piece_offset) => piece_offset,
            None => {
                return Err(CoreError::invalid(format!(
                    "bounce cancellable write at offset {offset} overflows"
                )));
            }
        };
        bounce_write_range(sink, &mut bounce, piece_offset, piece)?;
        done = piece_end;
    }
    Ok(total as u64)
}

impl<S: Sink> Target for SinkTarget<S> {
    fn size(&self) -> u64 {
        self.sink.size()
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        direct_read_at(&*self.sink, offset, buf)
    }

    fn write_all_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        direct_write_all_at(&*self.sink, offset, buf)
    }

    fn write_all_at_cancellable(
        &self,
        offset: u64,
        buf: &[u8],
        chunk: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<u64> {
        direct_write_cancellable(&*self.sink, offset, buf, chunk, cancelled)
    }

    fn zero_range(&self, offset: u64, len: u64, _cancelled: &dyn Fn() -> bool) -> Result<()> {
        // Cancellation is dropped deliberately: zeroing is one fast
        // `BLKZEROOUT` ioctl (or a bounced window here), so there is
        // no chunk loop to consult the probe in — run-level
        // cancellation happens between windows at the call sites.
        if !self.sink.is_direct() || len == 0 {
            return self.sink.zero_range(offset, len);
        }
        let end = match offset.checked_add(len) {
            Some(end) => end,
            None => return self.sink.zero_range(offset, len),
        };
        if end > self.sink.size() {
            return self.sink.zero_range(offset, len);
        }
        // A direct fd cannot accept an arbitrary hole length: it
        // must see whole aligned blocks, with only the final partial
        // block shortened to the device end. The 256 KiB buffer is
        // zero-filled per block and the edge read-modify-write keeps
        // every byte outside the requested window intact.
        let mut bounce = AlignedBuf::io_buffer();
        bounce_zero_range(&*self.sink, &mut bounce, offset, len)
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        self.sink.discard(offset, len)
    }

    fn flush(&self) -> Result<()> {
        self.sink.flush()
    }

    fn reread_partitions(&self) -> Result<()> {
        self.sink.reread_partitions()
    }
}

/// A core [`Volume`] window over a shared [`Sink`] at
/// `[base, base + len)`: the partition view that never opens a second
/// handle (see the module docs for why a second `O_EXCL` claim fails).
/// Construction pins the alignment the planner guarantees (base and
/// length on whole sectors); every I/O is bounds-checked against the
/// window before touching the sink, naming base, offset and length.
#[derive(Debug)]
pub struct SinkVolume<S: Sink> {
    sink: Arc<S>,
    base: u64,
    len: u64,
    sector: u32,
}

impl<S: Sink> SinkVolume<S> {
    /// A `len`-byte view at `base` over `sink` with `sector`-byte
    /// sectors. Refuses a zero sector size, unaligned base or length,
    /// and any window running past the sink's size.
    pub fn new(sink: Arc<S>, base: u64, len: u64, sector: u32) -> Result<Self> {
        if sector == 0 {
            return Err(CoreError::invalid(
                "partition window sector size is zero".to_string(),
            ));
        }
        if !base.is_multiple_of(u64::from(sector)) {
            return Err(CoreError::invalid(format!(
                "partition window base {base} is not on a {sector} byte sector boundary"
            )));
        }
        if !len.is_multiple_of(u64::from(sector)) {
            return Err(CoreError::invalid(format!(
                "partition window length {len} is not a whole number of {sector} byte sectors"
            )));
        }
        let size = sink.size();
        match base.checked_add(len) {
            Some(end) if end <= size => Ok(Self {
                sink,
                base,
                len,
                sector,
            }),
            Some(end) => Err(CoreError::invalid(format!(
                "partition window [{base}, {end}) does not fit the {size} byte device"
            ))),
            None => Err(CoreError::invalid(format!(
                "partition window [{base}, ...) overflows past the {size} byte device"
            ))),
        }
    }
}

impl<S: Sink> Volume for SinkVolume<S> {
    fn total_bytes(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
            CoreError::invalid(format!(
                "partition read of {} bytes at offset {offset} overflows",
                buf.len()
            ))
        })?;
        if end > self.len {
            return Err(CoreError::invalid(format!(
                "partition read of {} bytes at offset {offset} runs past the {} byte window at base {}",
                buf.len(),
                self.len,
                self.base
            )));
        }
        let at = match self.base.checked_add(offset) {
            Some(at) => at,
            None => {
                return Err(CoreError::invalid(format!(
                    "partition window base {} plus offset {offset} overflows u64: refusing",
                    self.base
                )));
            }
        };
        direct_read_at(&*self.sink, at, buf)
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
            CoreError::invalid(format!(
                "partition write of {} bytes at offset {offset} overflows",
                buf.len()
            ))
        })?;
        if end > self.len {
            return Err(CoreError::invalid(format!(
                "partition write of {} bytes at offset {offset} runs past the {} byte window at base {}",
                buf.len(),
                self.len,
                self.base
            )));
        }
        let at = match self.base.checked_add(offset) {
            Some(at) => at,
            None => {
                return Err(CoreError::invalid(format!(
                    "partition window base {} plus offset {offset} overflows u64: refusing",
                    self.base
                )));
            }
        };
        direct_write_all_at(&*self.sink, at, buf)
    }

    fn flush(&mut self) -> Result<()> {
        self.sink.flush()
    }

    fn sector_size(&self) -> u32 {
        self.sector
    }
}

/// The file seam's whole-disk target: a [`SinkTarget`] over the opened
/// [`BlockDevice`] (regular files open buffered — see
/// [`BlockDevice::open`]).
pub type FileTarget = SinkTarget<BlockDevice>;

/// What backs a shared opener: a real node (with everything the
/// partition wait needs) or the file seam.
#[derive(Debug)]
enum Backend {
    /// A real device node: open exclusively with discovery geometry,
    /// wait for `part_name` under `disk_name` in `sysfs` before handing
    /// the node path to an external formatter. `usb` records whether
    /// the discovered transport is USB (reset nodes only exist for
    /// those).
    Device {
        path: PathBuf,
        disk_name: String,
        part_name: String,
        /// The ESP node spelling, derived at construction from the
        /// planner's `esp` role like `part_name`: `None` when the
        /// layout stamps no ESP, so [`esp_path`](Opener::esp_path)
        /// refuses instead of naming a node that is not an ESP.
        esp_name: Option<String>,
        size: u64,
        logical: u32,
        physical: u32,
        sysfs: SysfsRoot,
        /// The `/dev` root the partition node wait and stale-mount
        /// source resolution read. Production uses `/dev`; tests inject
        /// a scratch tree (S40 slice 8).
        dev_root: PathBuf,
        usb: bool,
    },
    /// The `--device-file` seam: a regular file, no kernel table, no
    /// node to wait for.
    File { path: PathBuf },
}

impl Backend {
    /// Open the backing store. Real nodes go through
    /// [`BlockDevice::open_with`] (exclusive, discovery geometry);
    /// files through [`BlockDevice::open`] (buffered, own length).
    /// A busy whole-disk refusal releases stale mounts of that disk
    /// and its partitions, then retries the claim once.
    fn open(&self) -> Result<BlockDevice> {
        match self {
            Backend::Device {
                path,
                size,
                logical,
                physical,
                disk_name,
                dev_root,
                sysfs,
                ..
            } => retry_busy_open(
                || BlockDevice::open_with(path, *size, *logical, *physical),
                || {
                    // btrfs reports an anonymous `(0, N)` devnum in the
                    // mount table; that cannot name a `/dev/block` alias.
                    // The disk's real `(major, minor)` comes from its
                    // sysfs `dev` attribute. `None` keeps resolution
                    // fail-closed instead of guessing a device number.
                    let disk_devnum = crate::mounts::dev_number(sysfs, disk_name).ok().flatten();
                    // Reading the table must never mask the busy verdict:
                    // a table that cannot be read leaves the mounts in
                    // place and the retry below returns the busy error,
                    // not the table error.
                    let table = match stale_mount_table(None, None) {
                        Ok(table) => table,
                        Err(_) => return Ok(()),
                    };
                    let mut live = crate::mount::LiveOps;
                    release_stale_mounts(&table, disk_name, dev_root, disk_devnum, &mut live)
                },
            ),
            Backend::File { path } => BlockDevice::open(path),
        }
    }
}

/// Read the mount table used for stale-mount release from the calling
/// thread's own namespace, with the documented leader-namespace fallback
/// (see [`MountTable::read_thread_mountinfo`]). Both paths are injectable
/// so the precedence is testable without touching the host's mounts.
fn stale_mount_table(thread: Option<&Path>, fallback: Option<&Path>) -> Result<MountTable> {
    MountTable::read_thread_mountinfo(thread, fallback)
}

/// Whether `error` is the exclusive-open busy verdict: [`BlockDevice`]
/// maps the `EBUSY` from its `O_RDWR|O_EXCL` claim to an `InvalidInput`
/// naming the busy device (see `open_stop` in the block layer), so no
/// `ErrorKind` survives to match on here and the message text is the
/// seam. Both halves must match so an unrelated invalid input never
/// triggers a release.
fn is_busy_error(error: &CoreError) -> bool {
    match error {
        CoreError::InvalidInput { message } => {
            message.contains("is busy") && message.contains("O_EXCL")
        }
        _ => false,
    }
}

/// One plain kernel device name component, or `None` for anything that
/// could name a different inode: nested paths, `.`/`..`, backslashes,
/// whitespace, control bytes and punctuation. Device nodes created by
/// the kernel and by udev use ASCII letters, digits and `-`, `_`, `.`,
/// `+` only; refusing everything else keeps a hostile mount source from
/// steering an unmount at an unrelated path.
fn plain_device_name(name: &str) -> Option<String> {
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
    {
        return None;
    }
    Some(name.to_owned())
}

/// The kernel device name a mount `source` names, or `None` when the
/// spelling cannot be proven to name a block device:
///
/// * `/dev/<plain>` → that component (`sdb1`, `nvme0n1p1`, `loop0p1`);
/// * `/dev/disk/by-*` → canonicalised under `dev_root` (the usual
///   `../../sdb1` symlink then resolves to `<dev_root>/sdb1`), and the
///   result must be exactly one component under that root;
/// * `0:N` → btrfs' anonymous-superblock spelling: resolve through the
///   `/dev/block/<major>:N` alias, using the *real* major supplied by
///   the caller (from the target disk's sysfs `dev`) and the minor `N`
///   in the source. The mount's own `(0, N)` devnum cannot name an
///   alias; a source that resolves outside `dev_root` or to several
///   components is refused;
/// * `LABEL=…`, `tmpfs`, nested paths and every other spelling →
///   `None`. Failing closed here matters: this function decides which
///   live mounts are unmounted.
fn kernel_device_name(source: &str, devnum: DevNum, dev_root: &Path) -> Option<String> {
    if let Some(rest) = source.strip_prefix("/dev/") {
        if rest.starts_with("disk/by-") {
            let resolved = std::fs::canonicalize(dev_root.join(rest)).ok()?;
            let name = resolved.strip_prefix(dev_root).ok()?;
            return plain_device_name(name.to_str()?);
        }
        return plain_device_name(rest);
    }
    if let Some(minor) = source.strip_prefix("0:") {
        if minor.is_empty() || !minor.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let alias = format!("block/{}:{minor}", devnum.0);
        let resolved = std::fs::canonicalize(dev_root.join(alias)).ok()?;
        let name = resolved.strip_prefix(dev_root).ok()?;
        return plain_device_name(name.to_str()?);
    }
    None
}

/// Whether mount `source` names the disk node itself or a partition
/// node of `disk_name`, after resolving it to a kernel device name (see
/// [`kernel_device_name`]). A decimal or trailing `p<N>` suffix names
/// a partition of that disk; both spellings match regardless of
/// whether the disk name itself ends in a digit. Other prefixes do
/// not match.
fn source_belongs_to_disk(source: &str, devnum: DevNum, disk_name: &str, dev_root: &Path) -> bool {
    let Some(name) = kernel_device_name(source, devnum, dev_root) else {
        return false;
    };
    if name == disk_name {
        return true;
    }
    let Some(rest) = name.strip_prefix(disk_name) else {
        return false;
    };
    if !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    rest.strip_prefix('p').is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Raw mountpoints in `table` whose source belongs to `disk_name`
/// (see [`source_belongs_to_disk`]), deduplicated and ordered
/// children-before-parents by [`unmount_order`]. The pure seam the
/// tests drive: no syscalls, no unmounts, just the match and the
/// order. `mountpoint_raw` is the identity an unmount must use — the
/// sanitised `mountpoint` would name a different inode.
///
/// `disk_devnum` is the disk's real `(major, minor)` from sysfs, when
/// known. It replaces the mount's own devnum for source spellings that
/// need a `/dev/block` alias (btrfs `0:N`): an anonymous superblock
/// reports `0:N`, which names no alias and would otherwise be left in
/// place. `None` keeps the mount's devnum, so an unresolvable source
/// fails closed. Other source spellings ignore the devnum.
fn stale_mounts_for(
    table: &MountTable,
    disk_name: &str,
    dev_root: &Path,
    disk_devnum: Option<DevNum>,
) -> Vec<String> {
    unmount_order(
        table
            .entries()
            .iter()
            .filter(|entry| {
                let devnum = disk_devnum.unwrap_or_else(|| entry.devnum());
                source_belongs_to_disk(entry.source.as_str(), devnum, disk_name, dev_root)
            })
            .map(|entry| entry.mountpoint_raw.clone()),
    )
}

/// Release every stale mount of `disk_name` in `table` (deepest first,
/// see [`stale_mounts_for`]) through
/// [`unmount_with_fallback`](crate::mount::unmount_with_fallback) so
/// busy targets get the detach fallback there. The syscall uses the
/// raw mountpoint; only the error path is neutralised through
/// [`device_text`], so hostile kernel bytes never reach a log. A
/// failed release reports the mountpoint and aborts with no retry.
fn release_stale_mounts(
    table: &MountTable,
    disk_name: &str,
    dev_root: &Path,
    disk_devnum: Option<DevNum>,
    ops: &mut dyn crate::mount::MountOps,
) -> Result<()> {
    for mountpoint in stale_mounts_for(table, disk_name, dev_root, disk_devnum) {
        let target = Path::new(mountpoint.as_str());
        let reported = device_text(mountpoint.as_str());
        crate::mount::unmount_with_fallback(ops, target)
            .map_err(|error| CoreError::io(Path::new(&reported), error))?;
    }
    Ok(())
}

/// Attempt `open`; when it fails with the busy verdict (see
/// [`is_busy_error`]), run `release` once, then retry `open` exactly
/// once. A first success never releases and never retries; a non-busy
/// failure never releases and never retries; a release failure aborts
/// with the release error and no retry; a retried open returns as-is
/// whether it lands or not. No loops, no sleeps.
fn retry_busy_open<T>(
    mut open: impl FnMut() -> Result<T>,
    mut release: impl FnMut() -> Result<()>,
) -> Result<T> {
    match open() {
        Ok(value) => Ok(value),
        Err(error) if is_busy_error(&error) => {
            release()?;
            open()
        }
        Err(error) => Err(error),
    }
}

/// The cached-handle core both openers share: one lazily opened
/// [`BlockDevice`], reused by every `device()` and `partition()` call
/// until [`release`](Opener::release) forgets it. The `opens` counter
/// is the no-second-handle proof the unit tests read.
#[derive(Debug)]
struct Shared {
    /// The table [`Mkpart`](furus_core::pipeline::mkpart) stamps, so
    /// the window planner runs with the same kind.
    table: TableKind,
    /// The layout [`Mkpart`](furus_core::pipeline::mkpart) stamps, so
    /// the window planner and the node spelling run with the same
    /// shape: the data partition is wherever the layout puts it.
    layout: LayoutKind,
    backend: Backend,
    state: Mutex<Option<Arc<BlockDevice>>>,
    opens: AtomicUsize,
}

impl Shared {
    /// The one open handle, opening it on first use. Concurrent callers
    /// serialize on the mutex, so the device opens at most once per
    /// cached generation — never a second exclusive claim.
    fn handle(&self) -> Result<Arc<BlockDevice>> {
        let mut slot = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("write opener lock is poisoned".to_string()))?;
        if let Some(handle) = slot.as_ref() {
            return Ok(Arc::clone(handle));
        }
        let handle = Arc::new(self.backend.open()?);
        self.opens.fetch_add(1, Ordering::SeqCst);
        *slot = Some(Arc::clone(&handle));
        Ok(handle)
    }

    /// Forget the cached handle (flushing first): the next use reopens
    /// from scratch. The external formatters need this — see the module
    /// docs.
    fn release(&self) -> Result<()> {
        let taken = self
            .state
            .lock()
            .map_err(|_| CoreError::invalid("write opener lock is poisoned".to_string()))?
            .take();
        if let Some(handle) = taken {
            handle.flush()?;
        }
        Ok(())
    }

    /// The whole-disk target over the shared handle.
    fn device_target(&self) -> Result<Box<dyn Target>> {
        let handle = self.handle()?;
        let sector = handle.logical_sector_size();
        Ok(Box::new(SinkTarget::new(handle, sector)))
    }

    /// The data-partition window over the shared handle. Geometry comes
    /// off the live handle through the same planner call `Mkpart`
    /// stamps with — one tuple, one function, no second computation.
    fn partition_volume(&self) -> Result<Box<dyn Volume>> {
        let handle = self.handle()?;
        let (offset, len) = data_window(
            self.layout,
            self.table,
            handle.logical_sector_size(),
            handle.size(),
        )?;
        let sector = handle.logical_sector_size();
        Ok(Box::new(SinkVolume::new(handle, offset, len, sector)?))
    }
}

/// [`Opener`] for a real device node: opens lazily and exclusively,
/// serves the partition as a window over the same handle, resolves the
/// partition node through
/// [`partition_name`](crate::inspect::partition_name) (core never
/// invents the name), and waits for the node after `Mkpart` before an
/// external formatter may claim it.
#[derive(Debug)]
pub struct DeviceOpener(Arc<Shared>);

impl DeviceOpener {
    /// Record `device` (discovered, e.g. by enumeration) for the table
    /// `table` and the layout `layout`: nothing opens yet. The
    /// partition node spelling comes from the sysfs partition list
    /// when it names the data partition's planner-derived index, else
    /// the kernel node rule from the disk name (`{disk}p{index}` when
    /// the name ends in an ASCII digit, `{disk}{index}` otherwise). The
    /// index is the layout's `data` role position (second for
    /// `UefiNtfs`, third for `WindowsToGo`), never a literal: a
    /// geometry the planner rejects fails construction here, on every
    /// layout, so no caller can name a node (`partition_path`) or
    /// mount one (`mount_partition`) before the derivation succeeds.
    /// The ESP spelling derives the same way in the same call: the
    /// planner's `esp` role proves the layout stamps one (both ESP
    /// layouts stamp it first, so index 1 through the same
    /// sysfs-aware spelling), while a layout with no ESP records
    /// `None` and [`esp_path`](Opener::esp_path) refuses there. A
    /// table the layout cannot support (say `WindowsToGo` on MBR)
    /// fails here through the planner, before any node is named.
    /// The later window call then plans the same derivation again
    /// over the live handle.
    pub fn new(
        device: &Device,
        table: TableKind,
        layout: LayoutKind,
        sysfs: SysfsRoot,
    ) -> Result<Self> {
        Self::new_in(PathBuf::from("/dev"), device, table, layout, sysfs)
    }

    /// The injectable root variant of [`new`](Self::new): production
    /// passes `/dev`, tests a scratch tree so the bounded device wait
    /// never touches a real node (S40 slice 8).
    fn new_in(
        dev_root: PathBuf,
        device: &Device,
        table: TableKind,
        layout: LayoutKind,
        sysfs: SysfsRoot,
    ) -> Result<Self> {
        let part_index =
            data_partition_number(layout, table, device.sector_size, device.size_bytes)?;
        let esp_name = match esp_window(layout, table, device.sector_size, device.size_bytes) {
            Ok(_) => Some(partition_name(device, 1)),
            Err(error) if error.to_string().contains("planned no esp partition") => None,
            Err(error) => return Err(error),
        };
        let backend = Backend::Device {
            path: PathBuf::from(&device.dev_path),
            disk_name: device.name.clone(),
            part_name: partition_name(device, part_index),
            esp_name,
            size: device.size_bytes,
            logical: device.sector_size,
            physical: device.physical_sector_size,
            sysfs,
            dev_root,
            usb: device.usb,
        };
        Ok(Self(Arc::new(Shared {
            table,
            layout,
            backend,
            state: Mutex::new(None),
            opens: AtomicUsize::new(0),
        })))
    }

    /// The exact writable data range of this opener's device: one
    /// `(byte offset, byte length)` window for the data partition.
    ///
    /// This is the geometry query the S40 audit's "`data_ranges`
    /// missing or wrong" finding is about. It is deliberately an
    /// **inherent** method, not an [`Opener::data_ranges`] override:
    /// that trait method's `path` names the *image file*, and
    /// `furus_core::pipeline::write::raw::check_ranges` validates the
    /// answer against `plan.image.size_bytes`. Returning device
    /// partition windows there would zero the wrong bytes or refuse
    /// every valid image. The trait impl below therefore delegates to
    /// [`data_ranges_of_file`], while callers wanting device geometry
    /// use this method. Do not "fix" the trait impl to return these
    /// ranges — that reintroduces the audit's bug.
    pub fn writable_data_ranges(&self) -> Result<Vec<(u64, u64)>> {
        let Backend::Device { size, logical, .. } = &self.0.backend else {
            return Err(CoreError::invalid(
                "device opener lost its device backend".to_string(),
            ));
        };
        device_data_ranges(self.0.layout, self.0.table, *logical, *size)
    }
}

/// The exact writable data windows of a device for `layout` on `table`
/// with `sector_size`-byte sectors and `size_bytes` bytes: the same
/// byte-unit `(offset, len)` shape the
/// [`Opener::data_ranges`](furus_core::pipeline::Opener::data_ranges)
/// trait documents.
///
/// The window comes straight from [`data_window`] — the planner call
/// the stamper uses and [`Shared::partition_volume`] formats — so the
/// MBR/GPT reserved areas and the layout's ESP/MSR windows are
/// excluded by construction, never recomputed here (an off-by-one in
/// a hand-written reserved-area formula is exactly the audit bug).
/// The resulting byte window is re-checked against the device extent
/// with checked arithmetic: `size_bytes == 0` has no writable data,
/// an unplannable geometry refuses, and a window that overflows or
/// runs past the device is refused rather than returned as a
/// whole-device range.
pub(crate) fn device_data_ranges(
    layout: LayoutKind,
    table: TableKind,
    sector_size: u32,
    size_bytes: u64,
) -> Result<Vec<(u64, u64)>> {
    if size_bytes == 0 {
        return Ok(Vec::new());
    }
    let (offset, len) = data_window(layout, table, sector_size, size_bytes)?;
    if len == 0 {
        return Err(CoreError::invalid(format!(
            "the {} layout planned a zero-length data window on the {size_bytes} byte device",
            layout.label()
        )));
    }
    let end = offset.checked_add(len).ok_or_else(|| {
        CoreError::invalid(format!(
            "the {} layout's data window [{offset}, ...) overflows on the {size_bytes} byte device",
            layout.label()
        ))
    })?;
    if end > size_bytes {
        return Err(CoreError::invalid(format!(
            "the {} layout's data window [{offset}, {end}) does not fit the {size_bytes} byte device",
            layout.label()
        )));
    }
    Ok(vec![(offset, len)])
}

impl Opener for DeviceOpener {
    fn device(&self) -> Result<Box<dyn Target>> {
        self.0.device_target()
    }

    fn partition(&self) -> Result<Box<dyn Volume>> {
        self.0.partition_volume()
    }

    fn data_ranges(&self, path: &Path) -> Result<Option<Vec<(u64, u64)>>> {
        // `path` is the IMAGE file, not this device: the write step
        // validates the answer against `plan.image.size_bytes`. A
        // real-device opener must answer the image's hole map exactly
        // as the file seam does. Device geometry is the separate
        // inherent `DeviceOpener::writable_data_ranges` above — never
        // return that window from this trait method.
        data_ranges_of_file(path)
    }

    fn partition_path(&self) -> Result<PathBuf> {
        let Backend::Device {
            disk_name,
            part_name,
            sysfs,
            dev_root,
            ..
        } = &self.0.backend
        else {
            return Err(CoreError::invalid(
                "device opener lost its device backend".to_string(),
            ));
        };
        // After Mkpart the kernel must know the new table before the
        // node exists: poll sysfs (bounded — an already-present node
        // answers on the first check) and name the node on timeout.
        wait_for_partitions(
            sysfs,
            disk_name,
            std::slice::from_ref(part_name),
            PARTITION_POLL_TIMEOUT,
            PARTITION_POLL_INTERVAL,
        )?;
        // Sysfs can advertise a partition before udev has created the
        // node. Wait for `/dev/<name>` too, with the same bound and a
        // cancellable loop, so an external formatter never races a
        // missing device node (S40 slice 8).
        wait_for_partition_device(
            dev_root,
            part_name,
            PARTITION_POLL_TIMEOUT,
            PARTITION_POLL_INTERVAL,
            &crate::signal::sigint_cancelled,
        )?;
        Ok(dev_root.join(part_name))
    }

    fn release(&self) -> Result<()> {
        self.0.release()
    }

    /// Mount the data partition node (resolved through
    /// [`partition_path`](DeviceOpener::partition_path), so the kernel
    /// knows the node first) for `filesystem` through
    /// [`mount`](crate::mount::partition::mount): the guard owns the
    /// mount until its explicit release or its best-effort drop, and
    /// answers the copy pre-flight with `statvfs`.
    fn mount_partition(&self, filesystem: &Filesystem) -> Result<Box<dyn MountedPartition>> {
        let path = self.partition_path()?;
        let mounted = crate::mount::partition::mount(&path, filesystem)?;
        Ok(Box::new(mounted))
    }

    /// The ESP node: the layout's planner-derived `esp` role
    /// spelling, resolved through the same
    /// [`wait_for_partitions`](crate::wipe::wait_for_partitions) poll
    /// the data partition path uses, so the kernel knows the node
    /// before a formatter or a mount may claim it. A layout with no
    /// ESP role refuses here with the layout in the message instead
    /// of naming a node that is not an ESP; a table the layout cannot
    /// support already failed construction through the planner.
    fn esp_path(&self) -> Result<PathBuf> {
        let Backend::Device {
            disk_name,
            esp_name,
            sysfs,
            dev_root,
            ..
        } = &self.0.backend
        else {
            return Err(CoreError::invalid(
                "device opener lost its device backend".to_string(),
            ));
        };
        let Some(esp_name) = esp_name else {
            return Err(CoreError::invalid(format!(
                "the {} layout has no EFI System Partition to mount",
                self.0.layout.label()
            )));
        };
        // After Mkpart the kernel must know the new table before the
        // node exists: poll sysfs (bounded — an already-present node
        // answers on the first check) and name the node on timeout.
        // This is the one poll: no second wait lives anywhere on this
        // path.
        wait_for_partitions(
            sysfs,
            disk_name,
            std::slice::from_ref(esp_name),
            PARTITION_POLL_TIMEOUT,
            PARTITION_POLL_INTERVAL,
        )?;
        wait_for_partition_device(
            dev_root,
            esp_name,
            PARTITION_POLL_TIMEOUT,
            PARTITION_POLL_INTERVAL,
            &crate::signal::sigint_cancelled,
        )?;
        Ok(dev_root.join(esp_name))
    }

    /// Mount the ESP node (resolved through
    /// [`esp_path`](DeviceOpener::esp_path), so the kernel knows the
    /// node first) as FAT32 through
    /// [`mount`](crate::mount::partition::mount): the guard owns the
    /// mount until its explicit release or its best-effort drop, and
    /// answers the copy pre-flight with `statvfs`.
    fn mount_esp(&self) -> Result<Box<dyn MountedPartition>> {
        let path = self.esp_path()?;
        let mounted = crate::mount::partition::mount(&path, &Filesystem::Fat32)?;
        Ok(Box::new(mounted))
    }

    fn reset_device(&self) -> Result<bool> {
        let Backend::Device {
            disk_name,
            sysfs,
            usb,
            ..
        } = &self.0.backend
        else {
            return Err(CoreError::invalid(
                "device opener lost its device backend".to_string(),
            ));
        };
        if !usb {
            // No bus to reset: best effort, not an error.
            return Ok(false);
        }
        let Some(node) = usb_reset_node(sysfs, disk_name) else {
            // The bus/device address is unknowable here: best effort,
            // not an error.
            return Ok(false);
        };
        // A reset is a write-class operation, so the node opens
        // read-write with `O_NOFOLLOW` like the block layer (a swapped
        // symlink must never redirect a privileged reset); an
        // unopenable node is best effort too (permissions, a device
        // that just vanished) — never the write error.
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&node)
        {
            Ok(file) => file,
            Err(_) => return Ok(false),
        };
        crate::ioctl::usb_reset(&file).map_err(|error| CoreError::io(&node, error))?;
        Ok(true)
    }
}

/// [`Opener`] for the `--device-file` test seam: `path` is a regular
/// file (created empty when absent) opened buffered and sized from its
/// own length — never from the plan's device facts. Anything that is
/// not a regular file refuses: a block node (which is what a mounted
/// device path is), a directory, a character device, anything else.
/// Any symlink is refused at open as a symlink, without following it:
/// the check uses `symlink_metadata`, so a link to a device node never
/// even learns what it points at. The plan's device path is never
/// opened in this mode, so the seam cannot silently write a graded
/// device.
///
/// There is no partition node behind a file: `partition_path` refuses
/// honestly, so tool-based filesystems (NTFS, ext2/3/4, UDF) stay
/// real-device-only while the native engines run unchanged. Mounting
/// keeps the same default refusal for the same reason: a file seam has
/// no partition node to mount, so
/// [`mount_partition`](Opener::mount_partition) is not overridden here,
/// and neither are [`esp_path`](Opener::esp_path) nor
/// [`mount_esp`](Opener::mount_esp) (the file seam has no partition
/// nodes at all).
#[derive(Debug)]
pub struct FileOpener(Arc<Shared>);

impl FileOpener {
    /// Check the seam file (creating it empty when absent, refusing
    /// symlinks and non-regular nodes as usage errors) and open it
    /// eagerly: one `metadata` call, one handle, no check-then-use
    /// window for a swap in between. The handle lives in the shared
    /// slot, so [`release`](Opener::release) and the lazy reopen after
    /// it work exactly as for the device opener.
    ///
    /// A symlink argument is caller misuse, not device I/O, so it maps
    /// to exit 1 (`InvalidInput`); only a link swapped in after this
    /// check still fails later at the `O_NOFOLLOW` open as I/O, which
    /// is the fail-closed remainder of the same race.
    pub fn open(path: &Path, table: TableKind, layout: LayoutKind) -> Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::invalid(format!(
                        "--device-file '{}' is a symlink: the write test seam takes regular files only, never a link",
                        path.display()
                    )));
                }
                check_regular(path, &meta)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .map_err(|error| CoreError::io(path, error))?;
            }
            Err(error) => return Err(CoreError::io(path, error)),
        }
        let shared = Arc::new(Shared {
            table,
            layout,
            backend: Backend::File {
                path: path.to_path_buf(),
            },
            state: Mutex::new(None),
            opens: AtomicUsize::new(0),
        });
        shared.handle()?;
        Ok(Self(shared))
    }
}

/// Refuse every `--device-file` node that is not a regular file, naming
/// what was found.
fn check_regular(path: &Path, meta: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::FileTypeExt as _;

    if meta.is_file() {
        return Ok(());
    }
    let kind = if meta.file_type().is_block_device() {
        "a block device"
    } else if meta.file_type().is_char_device() {
        "a character device"
    } else if meta.is_dir() {
        "a directory"
    } else {
        "not a regular file"
    };
    Err(CoreError::invalid(format!(
        "--device-file '{}' is {kind}: the write test seam takes regular files only, never a device node",
        path.display()
    )))
}

impl Opener for FileOpener {
    fn device(&self) -> Result<Box<dyn Target>> {
        self.0.device_target()
    }

    fn partition(&self) -> Result<Box<dyn Volume>> {
        self.0.partition_volume()
    }

    fn partition_path(&self) -> Result<PathBuf> {
        Err(CoreError::invalid(
            "the file seam has no partition node: tool-based filesystems (ntfs, ext2/3/4, udf) need a real device",
        ))
    }

    fn data_ranges(&self, path: &Path) -> Result<Option<Vec<(u64, u64)>>> {
        data_ranges_of_file(path)
    }

    fn release(&self) -> Result<()> {
        self.0.release()
    }
}

/// At most this many `SEEK_DATA`/`SEEK_HOLE` round trips per query:
/// 64 K ranges cover far more fragmentation than a real image file
/// ever shows (each trip is two syscalls, so the walk stays cheap),
/// while a file needing more is pathological — or the kernel stopped
/// making progress — and the query then falls back to `None` (whole
/// file as data, always correct) rather than looping forever.
const MAX_RANGES: usize = 64 * 1024;

/// The USB reset node for a disk: `/dev/bus/usb/BBB/DDD` from the
/// bus/device address, not from any stored field — the [`Device`]
/// model carries no bus or device numbers (only the `usb` flag, the
/// `vid:pid` and the port path), so the address is resolved live by
/// walking up from `<sysfs>/class/block/<disk>/device` to the ancestor
/// carrying the `busnum` and `devnum` attributes (the USB device node
/// itself). At most eight levels up: a real chain is four or fewer,
/// and anything deeper is not a USB stick. `None` when the chain, the
/// attributes, or their numbers are missing — best effort, never an
/// error here.
fn usb_reset_node(sysfs: &SysfsRoot, disk: &str) -> Option<PathBuf> {
    let mut dir = std::fs::canonicalize(
        sysfs
            .root
            .join("class")
            .join("block")
            .join(disk)
            .join("device"),
    )
    .ok()?;
    for _ in 0..8 {
        let address = std::fs::read_to_string(dir.join("busnum"))
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
            .zip(
                std::fs::read_to_string(dir.join("devnum"))
                    .ok()
                    .and_then(|text| text.trim().parse::<u32>().ok()),
            );
        if let Some((bus, dev)) = address {
            return Some(PathBuf::from(format!("/dev/bus/usb/{bus:03}/{dev:03}")));
        }
        dir = dir.parent()?.to_path_buf();
    }
    // No ancestor carries an address: not a USB stick under here.
    None
}
/// Hole map of the regular file at `path` through `SEEK_DATA`/
/// `SEEK_HOLE` (`rustix`, no new `unsafe`): ascending,
/// non-overlapping, merged data runs clamped to the file length —
/// exactly what
/// [`Opener::data_ranges`](furus_core::pipeline::Opener::data_ranges)
/// promises. `None` when the filesystem cannot answer (`EINVAL`,
/// `ENOTSUP`/`EOPNOTSUPP`); `Some(vec![])` when the query succeeds on
/// a file with no data at all (including the zero-length file). Any
/// other failure is a genuine I/O error naming the path.
///
/// A non-regular path (FIFO, device node, directory, anything but a
/// file) is an unknown map, so `Ok(None)` and the caller streams it:
/// opening a FIFO would block forever and a node has no length to
/// clamp to, and neither can hold holes worth discovering.
fn data_ranges_of_file(path: &Path) -> Result<Option<Vec<(u64, u64)>>> {
    /// A `SEEK_DATA`/`SEEK_HOLE` refusal the caller cannot answer
    /// with: fall back to the whole file as data. (`rustix` reports
    /// raw codes here, so the comparison is against `libc` like the
    /// block layer's own errno mapping.)
    fn unsupported(raw: i32) -> bool {
        raw == libc::EINVAL || raw == libc::ENOTSUP || raw == libc::EOPNOTSUPP
    }

    // Stat first: a FIFO must never reach `open` (it would block
    // forever), and only a regular file has a length to clamp to and
    // holes worth discovering. One stat call, no second open.
    let meta = std::fs::metadata(path).map_err(|error| CoreError::io(path, error))?;
    if !meta.is_file() {
        return Ok(None);
    }
    let len = meta.len();
    // Read-only, no exclusive claim: this runs alongside the open
    // read-write handle without disturbing it.
    let file = std::fs::File::open(path).map_err(|error| CoreError::io(path, error))?;
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut off = 0u64;
    while off < len {
        if ranges.len() >= MAX_RANGES {
            // Pathological fragmentation (or a stuck kernel): correct
            // beats sparse — the whole file as data.
            return Ok(None);
        }
        let data = match rustix::fs::seek(&file, rustix::fs::SeekFrom::Data(off)) {
            Ok(data) => data.min(len),
            // No data at or past `off`: a trailing hole to EOF.
            Err(error) if error.raw_os_error() == libc::ENXIO => break,
            Err(error) if unsupported(error.raw_os_error()) => return Ok(None),
            Err(error) => return Err(CoreError::io(path, std::io::Error::from(error))),
        };
        if data >= len {
            // Defensive: no data below EOF means a trailing hole.
            break;
        }
        if data < off {
            // The kernel went backwards: untrustworthy answer, fall
            // back rather than loop.
            return Ok(None);
        }
        let hole = match rustix::fs::seek(&file, rustix::fs::SeekFrom::Hole(data)) {
            Ok(hole) => hole.min(len),
            // No hole past `data` should be impossible (the kernel
            // implies one at EOF): read it as EOF.
            Err(error) if error.raw_os_error() == libc::ENXIO => len,
            Err(error) if unsupported(error.raw_os_error()) => return Ok(None),
            Err(error) => return Err(CoreError::io(path, std::io::Error::from(error))),
        };
        if hole <= data {
            // A zero-length or backwards run contradicts the walk:
            // fall back rather than record or loop on it.
            return Ok(None);
        }
        // Adjacent runs merge (a zero-length hole between them would
        // contradict the walk, so equality is the only case).
        if let Some(last) = ranges.last_mut() {
            if last.0 + last.1 == data {
                last.1 += hole - data;
            } else {
                ranges.push((data, hole - data));
            }
        } else {
            ranges.push((data, hole - data));
        }
        off = hole;
    }
    Ok(Some(ranges))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemorySink;

    /// A shared memory sink behind an [`Arc`], like the openers hold
    /// their device.
    fn shared_sink(len: usize) -> Arc<MemorySink> {
        Arc::new(MemorySink::new(len))
    }

    #[test]
    fn sink_target_delegates_every_call() {
        let sink = shared_sink(4096);
        let target = SinkTarget::new(Arc::clone(&sink), 512);
        assert_eq!(target.size(), 4096);
        assert_eq!(target.sector_size(), 512);
        target.write_all_at(100, &[7u8; 16]).expect("write lands");
        let mut buf = [0u8; 16];
        target.read_at(100, &mut buf).expect("read lands");
        assert_eq!(buf, [7u8; 16]);
        let done = target
            .write_all_at_cancellable(200, &[9u8; 32], 8, &|| false)
            .expect("cancellable write lands");
        assert_eq!(done, 32);
        target.zero_range(200, 8, &|| false).expect("zero lands");
        target.read_at(200, &mut buf).expect("read lands");
        assert_eq!(&buf[..8], &[0u8; 8]);
        assert_eq!(&buf[8..], &[9u8; 8]);
        // Best-effort discard and the no-op rescan report Ok.
        target.discard(0, 4096).expect("discard hints");
        target.flush().expect("flush lands");
        target.reread_partitions().expect("rescan lands");
        // The bytes went to the shared sink, not a copy.
        assert_eq!(&sink.snapshot()[100..116], &[7u8; 16]);
    }

    /// A RAM sink that enforces the direct rule like [`BlockDevice`]
    /// does on a real `O_DIRECT` fd: every offset, length and buffer
    /// address must line up on [`AlignedBuf::ALIGN`], otherwise the
    /// call refuses with the same `unaligned O_DIRECT ...` text. A
    /// plain [`MemorySink`] (or the core `VecTarget`) would never
    /// catch the pipeline bug: RAM needs no alignment story, so an
    /// ordinary 512-byte caller slice sails through there while the
    /// real device refuses it. This double is the closest seam that
    /// exercises the adapter bounce without needing a loop device.
    struct DirectRamSink {
        store: Mutex<Vec<u8>>,
    }

    impl DirectRamSink {
        fn new(len: usize) -> Self {
            Self {
                store: Mutex::new(vec![0u8; len]),
            }
        }

        fn snapshot(&self) -> Vec<u8> {
            self.store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        }

        fn check_window(&self, offset: u64, len: u64, verb: &str) -> Result<()> {
            match offset.checked_add(len) {
                Some(end) if end <= self.size() => Ok(()),
                Some(end) => Err(CoreError::invalid(format!(
                    "{verb} range [{offset}, {end}) does not fit the sink size {}",
                    self.size()
                ))),
                None => Err(CoreError::invalid(format!(
                    "{verb} range [{offset}, ...) overflows past the sink size {}",
                    self.size()
                ))),
            }
        }

        fn check_direct(&self, offset: u64, ptr: usize, len: usize, verb: &str) -> Result<()> {
            if !ptr.is_multiple_of(AlignedBuf::ALIGN)
                || !offset.is_multiple_of(AlignedBuf::ALIGN as u64)
                || !(len as u64).is_multiple_of(AlignedBuf::ALIGN as u64)
            {
                return Err(CoreError::invalid(format!(
                    "unaligned O_DIRECT {verb}: offset {offset}, length {len}, buffer at {:#x}",
                    ptr
                )));
            }
            Ok(())
        }

        /// The tail is a real 512e device's exception: sector-aligned
        /// geometry and a sector-aligned address from an
        /// [`AlignedBuf`] window are legal even though the length is
        /// shorter than `AlignedBuf::ALIGN`. Bounds stay checked.
        fn check_tail(&self, offset: u64, len: usize, verb: &str) -> Result<()> {
            self.check_window(offset, len as u64, verb)?;
            if !offset.is_multiple_of(512) || !(len as u64).is_multiple_of(512) {
                return Err(CoreError::invalid(format!(
                    "unaligned O_DIRECT tail {verb}: offset {offset}, length {len}"
                )));
            }
            Ok(())
        }
    }

    impl Sink for DirectRamSink {
        fn size(&self) -> u64 {
            self.store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len() as u64
        }

        fn is_direct(&self) -> bool {
            true
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.check_window(offset, buf.len() as u64, "read")?;
            self.check_direct(offset, buf.as_ptr() as usize, buf.len(), "read")?;
            let store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let base = offset as usize;
            buf.copy_from_slice(&store[base..base + buf.len()]);
            Ok(())
        }

        fn write_all_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
            self.check_window(offset, buf.len() as u64, "write")?;
            self.check_direct(offset, buf.as_ptr() as usize, buf.len(), "write")?;
            let mut store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let base = offset as usize;
            store[base..base + buf.len()].copy_from_slice(buf);
            Ok(())
        }

        fn read_tail_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.check_tail(offset, buf.len(), "read")?;
            let store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let base = offset as usize;
            buf.copy_from_slice(&store[base..base + buf.len()]);
            Ok(())
        }

        fn write_tail_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
            self.check_tail(offset, buf.len(), "write")?;
            let mut store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let base = offset as usize;
            store[base..base + buf.len()].copy_from_slice(buf);
            Ok(())
        }

        fn write_all_at_cancellable(
            &self,
            offset: u64,
            buf: &[u8],
            chunk: usize,
            cancelled: &dyn Fn() -> bool,
        ) -> Result<u64> {
            self.check_window(offset, buf.len() as u64, "write")?;
            self.check_direct(offset, buf.as_ptr() as usize, buf.len(), "write")?;
            if chunk == 0 {
                return Err(CoreError::invalid(
                    "write chunk size must be non-zero".to_string(),
                ));
            }
            let mut done = 0usize;
            while done < buf.len() {
                if cancelled() {
                    return Ok(done as u64);
                }
                let piece = (buf.len() - done).min(chunk);
                let base = offset as usize + done;
                self.store
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())[base..base + piece]
                    .copy_from_slice(&buf[done..done + piece]);
                done += piece;
            }
            Ok(done as u64)
        }

        fn zero_range(&self, offset: u64, len: u64) -> Result<()> {
            self.check_window(offset, len, "zero")?;
            if len == 0 {
                return Err(CoreError::invalid("cannot zero a zero-length window"));
            }
            let mut store = self
                .store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let base = offset as usize;
            store[base..base + len as usize].fill(0);
            Ok(())
        }

        fn discard(&self, _offset: u64, _len: u64) -> Result<()> {
            Ok(())
        }

        fn flush(&self) -> Result<()> {
            Ok(())
        }

        fn reread_partitions(&self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn direct_target_bounces_unaligned_caller_slices() {
        // The real failure: the mkpart table write hands the block
        // target a plain 512-byte `Vec` (heap address 16 bytes off
        // `ALIGN`, length 512) at offset 0, and the GPT header read
        // asks for 512 bytes at offset 512 into another plain `Vec`.
        // A test `Target` (`VecTarget`) never takes the direct path,
        // so it accepts both windows and the bug stays invisible —
        // only a direct sink refuses them, which is what this double
        // pins. The adapter must bounce both shapes through aligned
        // blocks; the bytes on the medium must match the caller bytes.
        let sink = Arc::new(DirectRamSink::new(8192));
        let target = SinkTarget::new(Arc::clone(&sink), 512);

        // A deliberately unaligned 512-byte caller slice: one byte
        // past an aligned base, so the address misses `ALIGN` while
        // the length (512) misses it too — the mkpart table shape.
        let mut backing = AlignedBuf::with_len(1024);
        for (index, byte) in backing.as_mut_slice().iter_mut().enumerate() {
            *byte = (index % 251 + 1) as u8;
        }
        let caller = &backing.as_slice()[1..513];
        assert_eq!(caller.len(), 512);
        assert_ne!(
            caller.as_ptr() as usize % AlignedBuf::ALIGN,
            0,
            "the fixture slice is really unaligned"
        );
        target
            .write_all_at(0, caller)
            .expect("the adapter bounces the unaligned table write");
        assert_eq!(
            &sink.snapshot()[0..512],
            caller,
            "the device holds exactly the caller bytes"
        );

        // The GPT header shape: 512 bytes at offset 512, still an
        // unaligned offset and length through an unaligned pointer.
        let mut second = AlignedBuf::with_len(1024);
        second.as_mut_slice().fill(0x5A);
        let header = &second.as_slice()[1..513];
        target
            .write_all_at_cancellable(512, header, 512, &|| false)
            .expect("the cancellable path bounces too");
        assert_eq!(
            &sink.snapshot()[512..1024],
            header,
            "the second sector holds exactly the caller bytes"
        );

        // Reads bounce the other way: an unaligned caller buffer
        // still fills with the device bytes.
        let mut out_backing = AlignedBuf::with_len(1024);
        {
            let out = &mut out_backing.as_mut_slice()[1..513];
            target.read_at(0, out).expect("the read bounces too");
            assert_eq!(out, caller, "the read returns the written bytes");
        }
        {
            let out = &mut out_backing.as_mut_slice()[1..513];
            target
                .read_at(512, out)
                .expect("the offset read bounces too");
            assert_eq!(out, header, "the second sector reads back");
        }

        // Neighbours survive the read-modify-write edges: only the
        // two sectors changed, the rest of the first two blocks stays
        // zero, and nothing past offset 1024 was touched.
        let image = sink.snapshot();
        assert!(
            image[1024..].iter().all(|&byte| byte == 0),
            "nothing past the two sectors was touched"
        );
    }

    /// Seed a direct RAM fixture with a known pattern so an
    /// accidental overwrite outside the requested window is visible.
    fn seed_direct(sink: &DirectRamSink, byte: u8) -> Vec<u8> {
        let mut store = sink
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (index, slot) in store.iter_mut().enumerate() {
            *slot = byte.wrapping_add((index % 251) as u8);
        }
        store.clone()
    }

    #[test]
    fn direct_target_handles_aligned_and_partial_tail_lengths() {
        // A 512e device whose extent may end inside a 4096 block.
        // Every case writes an unaligned caller slice (a plain `Vec`,
        // so the fast path is impossible) and must land exactly those
        // bytes without growing the device or disturbing its neighbours.
        let aligned = 3 * AlignedBuf::ALIGN;
        let cases = [
            (aligned, 0u64, aligned),                           // aligned total length
            (aligned + 512, aligned as u64, 512),               // the partial final block
            (aligned + 512, (aligned - 256) as u64, 256 + 512), // straddles into the tail
        ];
        for (size, offset, len) in cases {
            let sink = Arc::new(DirectRamSink::new(size));
            let target = SinkTarget::new(Arc::clone(&sink), 512);
            let seed = seed_direct(&sink, 0x11);
            let payload: Vec<u8> = (0..len).map(|index| (index % 97 + 1) as u8).collect();
            let at = offset as usize;

            target
                .write_all_at(offset, &payload)
                .unwrap_or_else(|error| panic!("size {size} write {offset}+{len}: {error}"));
            let image = sink.snapshot();
            assert_eq!(image.len(), size, "the device did not grow");
            assert_eq!(
                &image[at..at + len],
                &payload[..],
                "every caller byte landed"
            );
            assert_eq!(
                &image[..at],
                &seed[..at],
                "nothing before the window changed"
            );
            assert_eq!(
                &image[at + len..],
                &seed[at + len..],
                "nothing after the window changed"
            );

            // The read bounces the other way into another unaligned
            // caller buffer and returns exactly the written bytes.
            let mut backing = vec![0u8; len + 1];
            let out = &mut backing[1..];
            target
                .read_at(offset, out)
                .unwrap_or_else(|error| panic!("size {size} read {offset}+{len}: {error}"));
            assert_eq!(out, &payload[..], "the tail reads back exactly");
        }
    }

    #[test]
    fn direct_target_cancellable_write_preserves_the_partial_tail() {
        // The bulk path uses the 256 KiB aligned window, which is
        // larger than this fixture: its one block is the whole device,
        // clamped to the partial tail. The read-modify-write must keep
        // the untouched sectors byte for byte.
        let size = 3 * AlignedBuf::ALIGN + 512;
        let sink = Arc::new(DirectRamSink::new(size));
        let target = SinkTarget::new(Arc::clone(&sink), 512);
        let seed = seed_direct(&sink, 0x22);

        let payload = vec![0x5Au8; 512];
        let done = target
            .write_all_at_cancellable(size as u64 - 512, &payload, 512, &|| false)
            .expect("the cancellable bulk write lands");
        assert_eq!(done, 512, "the full piece counts as written");
        let image = sink.snapshot();
        assert_eq!(image.len(), size, "no byte past the device end");
        assert_eq!(
            &image[size - 512..],
            &payload[..],
            "the tail holds the payload"
        );
        assert_eq!(
            &image[..size - 512],
            &seed[..size - 512],
            "the read-modify-write preserved every other byte"
        );
    }

    #[test]
    fn direct_target_zero_range_writes_exactly_the_requested_window() {
        // Short range inside one block, long range spanning several
        // 256 KiB buffers plus a partial tail. Both must zero exactly
        // the requested bytes: no uninitialised bounce remainder and
        // nothing past the device end.
        let small_size = 2 * AlignedBuf::ALIGN + 512;
        let sink = Arc::new(DirectRamSink::new(small_size));
        let target = SinkTarget::new(Arc::clone(&sink), 512);
        let seed = seed_direct(&sink, 0x7E);

        target
            .zero_range(100, 57, &|| false)
            .expect("short zero lands");
        let after_short = sink.snapshot();
        assert_eq!(&after_short[..100], &seed[..100], "before the short window");
        assert!(
            after_short[100..157].iter().all(|byte| *byte == 0),
            "exactly 57 bytes are zero"
        );
        assert_eq!(&after_short[157..], &seed[157..], "after the short window");

        let start = AlignedBuf::ALIGN + 100;
        target
            .zero_range(start as u64, (small_size - start) as u64, &|| false)
            .expect("the long zero through the tail lands");
        let image = sink.snapshot();
        assert_eq!(
            &image[..start],
            &after_short[..start],
            "the head (including the earlier short window) is untouched"
        );
        assert!(
            image[start..].iter().all(|byte| *byte == 0),
            "the long window is zero to the device end"
        );
        assert_eq!(image.len(), small_size, "the device did not grow");

        // A longer device needs several 256 KiB blocks; the interior
        // ones are all-zero writes, the last one is a clamped tail.
        let large_size = 2 * AlignedBuf::IO_BUFFER_LEN + 512;
        let big = Arc::new(DirectRamSink::new(large_size));
        let big_target = SinkTarget::new(Arc::clone(&big), 512);
        let big_seed = seed_direct(&big, 0x3C);
        big_target
            .zero_range(100, (large_size - 200) as u64, &|| false)
            .expect("the multi-buffer zero lands");
        let image = big.snapshot();
        assert_eq!(&image[..100], &big_seed[..100], "100 byte head survives");
        assert!(
            image[100..large_size - 100].iter().all(|byte| *byte == 0),
            "the whole requested span is zero"
        );
        assert_eq!(
            &image[large_size - 100..],
            &big_seed[large_size - 100..],
            "100 byte tail survives"
        );

        let error = target
            .zero_range(0, 0, &|| false)
            .expect_err("a zero-length window is invalid");
        assert!(error.to_string().contains("zero-length"), "{error}");
    }

    #[test]
    fn sink_volume_windows_reads_and_writes() {
        let sink = shared_sink(8192);
        let mut view = SinkVolume::new(Arc::clone(&sink), 1024, 2048, 512).expect("window fits");
        assert_eq!(view.total_bytes(), 2048);
        assert_eq!(view.sector_size(), 512);
        view.write_all_at(0, &[3u8; 64])
            .expect("windowed write lands");
        let mut buf = [0u8; 64];
        view.read_exact_at(0, &mut buf)
            .expect("windowed read lands");
        assert_eq!(buf, [3u8; 64]);
        assert_eq!(&sink.snapshot()[1024..1088], &[3u8; 64]);
        assert_eq!(
            sink.snapshot()[1023],
            0,
            "one byte before the base is untouched"
        );
        view.flush().expect("flush lands");
    }

    #[test]
    fn sink_volume_refuses_bad_windows() {
        let sink = shared_sink(8192);
        // Past the end names base, end and size.
        let error = SinkVolume::new(Arc::clone(&sink), 8192, 512, 512)
            .expect_err("an overrunning window refuses");
        let text = error.to_string();
        assert!(text.contains("8192"), "{text}");
        assert!(text.contains("8704"), "{text}");
        // Alignment is a construction invariant.
        let error = SinkVolume::new(Arc::clone(&sink), 1000, 1024, 512)
            .expect_err("an unaligned base refuses");
        assert!(error.to_string().contains("1000"), "{error:?}");
        let error = SinkVolume::new(Arc::clone(&sink), 1024, 1000, 512)
            .expect_err("an unaligned length refuses");
        assert!(error.to_string().contains("1000"), "{error:?}");
        let error = SinkVolume::new(Arc::clone(&sink), 1024, 1024, 0)
            .expect_err("a zero sector size refuses");
        assert!(error.to_string().contains("zero"), "{error:?}");
        // Per-op bounds name offset, length and base.
        let mut view = SinkVolume::new(Arc::clone(&sink), 1024, 512, 512).expect("window fits");
        let error = view
            .write_all_at(500, &[1u8; 16])
            .expect_err("a past-the-window write refuses");
        let text = error.to_string();
        assert!(text.contains("500"), "{text}");
        assert!(text.contains("1024"), "{text}");
        let mut buf = [0u8; 16];
        let error = view
            .read_exact_at(500, &mut buf)
            .expect_err("a past-the-window read refuses");
        assert!(error.to_string().contains("500"), "{error:?}");
    }

    #[test]
    fn file_opener_shares_one_handle_and_reopens_after_release() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("stick.img");
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("seam file creates")
            .set_len(64 * 1024 * 1024)
            .expect("seam file sizes");
        let opener =
            FileOpener::open(&path, TableKind::Mbr, LayoutKind::Single).expect("seam opens");
        // Device and partition views share the one open: no second
        // exclusive claim, one counted open.
        let device = opener.device().expect("device opens");
        let mut partition = opener.partition().expect("partition views");
        assert_eq!(opener.0.opens.load(Ordering::SeqCst), 1);
        assert_eq!(device.size(), 64 * 1024 * 1024);
        // The planner's Single window on a 64 MiB MBR disk: 1 MiB base,
        // 63 MiB long.
        assert_eq!(partition.total_bytes(), 63 * 1024 * 1024);
        partition
            .write_all_at(0, &[5u8; 32])
            .expect("partition write lands");
        let mut buf = [0u8; 32];
        device
            .read_at(1024 * 1024, &mut buf)
            .expect("device sees the partition write");
        assert_eq!(buf, [5u8; 32]);
        // Release forgets the handle; the next device use reopens.
        opener.release().expect("release flushes");
        let device = opener.device().expect("device reopens");
        assert_eq!(opener.0.opens.load(Ordering::SeqCst), 2);
        device
            .read_at(1024 * 1024, &mut buf)
            .expect("bytes survive the reopen");
        assert_eq!(buf, [5u8; 32]);
    }

    #[test]
    fn device_opener_partitions_without_a_second_handle() {
        use crate::model::Transport;

        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("disk.img");
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("backing file creates")
            .set_len(64 * 1024 * 1024)
            .expect("backing file sizes");
        let device = Device {
            sysfs: dir.path().join("sys/class/block/sdb").display().to_string(),
            name: "sdb".to_string(),
            dev_path: path.display().to_string(),
            size_bytes: 64 * 1024 * 1024,
            sector_size: 512,
            physical_sector_size: 512,
            removable: true,
            read_only: false,
            usb: true,
            vendor: None,
            model: None,
            serial: None,
            transport: Transport::Unknown,
            partition_table: None,
            vid_pid: None,
            port_path: None,
            usb_version: None,
            usb_speed_mbps: None,
            partitions: Vec::new(),
        };
        let opener = DeviceOpener::new_in(
            dir.path().join("dev"),
            &device,
            TableKind::Mbr,
            LayoutKind::Single,
            SysfsRoot::new(dir.path().join("sys")),
        )
        .expect("a plannable geometry opens");
        // The partition is a window over the same open handle: one
        // counted open for both views, never a second exclusive claim.
        let device_target = opener.device().expect("device opens");
        let mut partition = opener.partition().expect("partition views");
        assert_eq!(opener.0.opens.load(Ordering::SeqCst), 1);
        assert_eq!(partition.total_bytes(), 63 * 1024 * 1024);
        partition
            .write_all_at(0, &[7u8; 32])
            .expect("partition write lands");
        let mut buf = [0u8; 32];
        device_target
            .read_at(1024 * 1024, &mut buf)
            .expect("device sees the partition write");
        assert_eq!(buf, [7u8; 32]);
    }

    #[test]
    fn uefi_ntfs_opener_serves_the_second_partition_window() {
        // A `UefiNtfs` opener resolves its volume to the layout's data
        // window — the second partition, past the 1 MiB ESP — through
        // the same planner the stamper runs, never a literal position.
        // On a 64 MiB MBR disk that window starts at 2 MiB and runs to
        // the last sector.
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("stick.img");
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("seam file creates")
            .set_len(64 * 1024 * 1024)
            .expect("seam file sizes");
        let opener =
            FileOpener::open(&path, TableKind::Mbr, LayoutKind::UefiNtfs).expect("seam opens");
        let device = opener.device().expect("device opens");
        let mut partition = opener.partition().expect("partition views");
        assert_eq!(opener.0.opens.load(Ordering::SeqCst), 1);
        assert_eq!(device.size(), 64 * 1024 * 1024);
        assert_eq!(partition.total_bytes(), 62 * 1024 * 1024);
        partition
            .write_all_at(0, &[5u8; 32])
            .expect("partition write lands");
        let mut buf = [0u8; 32];
        device
            .read_at(2 * 1024 * 1024, &mut buf)
            .expect("device sees the partition write at the second window");
        assert_eq!(buf, [5u8; 32]);
        // One byte before the data window (the ESP's last byte) is
        // untouched, proving the volume starts past the first partition.
        device
            .read_at(2 * 1024 * 1024 - 32, &mut buf)
            .expect("the esp tail reads");
        assert_eq!(buf, [0u8; 32]);
    }

    #[test]
    fn uefi_ntfs_opener_names_the_second_partition_node() {
        use crate::model::Partition;
        use crate::model::Transport;

        // The node spelling follows the layout's `data` role position
        // — second for `UefiNtfs`, first for `Single` — never a
        // literal: both openers share the one device, only the layout
        // differs.
        let dir = tempfile::tempdir().expect("scratch dir");
        let sysfs = dir.path().join("sys");
        // The kernel side: both partition nodes exist under the disk,
        // so the wait answers on its first check.
        for node in ["sdb1", "sdb2"] {
            std::fs::create_dir_all(sysfs.join("class/block/sdb").join(node))
                .expect("node dir creates");
        }
        seed_dev_nodes(&dir.path().join("dev"), &["sdb1", "sdb2"]);
        let device = Device {
            sysfs: sysfs.join("class/block/sdb").display().to_string(),
            name: "sdb".to_string(),
            dev_path: "/dev/sdb".to_string(),
            size_bytes: 64 * 1024 * 1024,
            sector_size: 512,
            physical_sector_size: 512,
            removable: true,
            read_only: false,
            usb: true,
            vendor: None,
            model: None,
            serial: None,
            transport: Transport::Unknown,
            partition_table: None,
            vid_pid: None,
            port_path: None,
            usb_version: None,
            usb_speed_mbps: None,
            partitions: vec![
                Partition {
                    name: "sdb1".to_string(),
                    number: Some(1),
                    size_bytes: 1024 * 1024,
                    fstype: None,
                },
                Partition {
                    name: "sdb2".to_string(),
                    number: Some(2),
                    size_bytes: 62 * 1024 * 1024,
                    fstype: None,
                },
            ],
        };
        let uefi = DeviceOpener::new_in(
            dir.path().join("dev"),
            &device,
            TableKind::Mbr,
            LayoutKind::UefiNtfs,
            SysfsRoot::new(sysfs.clone()),
        )
        .expect("a plannable geometry opens");
        assert_eq!(
            uefi.partition_path().expect("the second node waits"),
            dir.path().join("dev").join("sdb2")
        );
        let single = DeviceOpener::new_in(
            dir.path().join("dev"),
            &device,
            TableKind::Mbr,
            LayoutKind::Single,
            SysfsRoot::new(sysfs),
        )
        .expect("a plannable geometry opens");
        assert_eq!(
            single.partition_path().expect("the first node waits"),
            dir.path().join("dev").join("sdb1")
        );
    }

    #[test]
    fn windows_to_go_opener_names_the_esp_node_first() {
        use crate::model::Transport;

        // The ESP spelling follows the layout's planner-derived `esp`
        // role — first on `WindowsToGo`, like the data node follows
        // the `data` role — through the same sysfs poll the data node
        // uses. `WindowsToGo` needs GPT (the MSR has no MBR type
        // byte), so the opener is built for GPT on a disk large
        // enough to hold the ESP, the MSR and the data window.
        let dir = tempfile::tempdir().expect("scratch dir");
        let sysfs = dir.path().join("sys");
        // The kernel side: the ESP node exists under the disk, so the
        // wait answers on its first check.
        for node in ["sdb1", "sdb2", "sdb3"] {
            std::fs::create_dir_all(sysfs.join("class/block/sdb").join(node))
                .expect("node dir creates");
        }
        seed_dev_nodes(&dir.path().join("dev"), &["sdb1", "sdb3"]);
        let device = Device {
            sysfs: sysfs.join("class/block/sdb").display().to_string(),
            name: "sdb".to_string(),
            dev_path: "/dev/sdb".to_string(),
            size_bytes: 1024 * 1024 * 1024,
            sector_size: 512,
            physical_sector_size: 512,
            removable: true,
            read_only: false,
            usb: true,
            vendor: None,
            model: None,
            serial: None,
            transport: Transport::Unknown,
            partition_table: None,
            vid_pid: None,
            port_path: None,
            usb_version: None,
            usb_speed_mbps: None,
            partitions: Vec::new(),
        };
        let opener = DeviceOpener::new_in(
            dir.path().join("dev"),
            &device,
            TableKind::Gpt,
            LayoutKind::WindowsToGo,
            SysfsRoot::new(sysfs),
        )
        .expect("a plannable windows-to-go geometry opens");
        assert_eq!(
            opener.esp_path().expect("the ESP node waits"),
            dir.path().join("dev").join("sdb1")
        );
        // The data partition is third on this layout, not first: the
        // ESP node never collides with it.
        assert_eq!(
            opener.partition_path().expect("the data node waits"),
            dir.path().join("dev").join("sdb3")
        );
    }

    #[test]
    fn device_opener_refuses_a_geometry_the_planner_rejects() {
        use crate::model::Transport;

        // `WindowsToGo` has no MBR spelling (the reserved partition
        // has no MBR type byte), so the planner rejects the tuple and
        // construction fails here — never a fallback to partition 1,
        // which names the ESP slot on multi-partition layouts. No
        // caller can name or mount a node before the derivation
        // succeeds.
        let dir = tempfile::tempdir().expect("scratch dir");
        let device = Device {
            sysfs: dir.path().join("sys/class/block/sdb").display().to_string(),
            name: "sdb".to_string(),
            dev_path: "/dev/sdb".to_string(),
            size_bytes: 64 * 1024 * 1024,
            sector_size: 512,
            physical_sector_size: 512,
            removable: true,
            read_only: false,
            usb: true,
            vendor: None,
            model: None,
            serial: None,
            transport: Transport::Unknown,
            partition_table: None,
            vid_pid: None,
            port_path: None,
            usb_version: None,
            usb_speed_mbps: None,
            partitions: Vec::new(),
        };
        let error = DeviceOpener::new_in(
            dir.path().join("dev"),
            &device,
            TableKind::Mbr,
            LayoutKind::WindowsToGo,
            SysfsRoot::new(dir.path().join("sys")),
        )
        .expect_err("an unplannable geometry refuses construction");
        let message = error.to_string();
        assert!(!message.is_empty(), "the refusal says something");
        assert!(message.is_ascii(), "the refusal stays ASCII: {message}");
        assert!(
            message.contains("windows-to-go"),
            "the refusal names the layout: {message}"
        );
        assert!(
            message.contains("mbr"),
            "the refusal names the unsupported table: {message}"
        );
        assert!(
            message.contains("gpt"),
            "the refusal names the required table: {message}"
        );
        assert!(
            !message.contains("/dev/"),
            "no node is named on the way out: {message}"
        );
    }

    #[test]
    fn layouts_without_an_esp_name_no_esp_node() {
        use crate::model::Partition;
        use crate::model::Transport;

        // `Single` stamps no ESP on either table (and `Persistence`
        // neither): the data opener still builds — the data partition
        // is real — but `esp_path` refuses with the layout in the
        // message instead of guessing `/dev/sdb1`, which is the data
        // node on these layouts.
        for table in [TableKind::Mbr, TableKind::Gpt] {
            let dir = tempfile::tempdir().expect("scratch dir");
            let sysfs = dir.path().join("sys");
            // The kernel side: the data node exists under the disk, so
            // the data wait answers on its first check.
            std::fs::create_dir_all(sysfs.join("class/block/sdb").join("sdb1"))
                .expect("node dir creates");
            seed_dev_nodes(&dir.path().join("dev"), &["sdb1"]);
            let device = Device {
                sysfs: sysfs.join("class/block/sdb").display().to_string(),
                name: "sdb".to_string(),
                dev_path: "/dev/sdb".to_string(),
                size_bytes: 64 * 1024 * 1024,
                sector_size: 512,
                physical_sector_size: 512,
                removable: true,
                read_only: false,
                usb: true,
                vendor: None,
                model: None,
                serial: None,
                transport: Transport::Unknown,
                partition_table: None,
                vid_pid: None,
                port_path: None,
                usb_version: None,
                usb_speed_mbps: None,
                partitions: vec![Partition {
                    name: "sdb1".to_string(),
                    number: Some(1),
                    size_bytes: 63 * 1024 * 1024,
                    fstype: None,
                }],
            };
            let opener = DeviceOpener::new_in(
                dir.path().join("dev"),
                &device,
                table,
                LayoutKind::Single,
                SysfsRoot::new(sysfs),
            )
            .expect("a plannable single geometry opens");
            let error = opener
                .esp_path()
                .expect_err("a layout without an ESP names no node");
            let message = error.to_string();
            assert!(message.is_ascii(), "the refusal stays ASCII: {message}");
            assert!(
                message.contains("single"),
                "the refusal names the layout: {message}"
            );
            assert!(
                message.contains("no EFI System Partition"),
                "the refusal names the missing role: {message}"
            );
            assert!(
                !message.contains("/dev/"),
                "no node is named on the way out: {message}"
            );
            // The data node is unaffected: still the first partition.
            assert_eq!(
                opener.partition_path().expect("the data node waits"),
                dir.path().join("dev").join("sdb1")
            );
        }
    }

    #[test]
    fn file_seam_creates_refuses_and_has_no_node() {
        let dir = tempfile::tempdir().expect("scratch dir");
        // Absent: created empty (length 0 — the pipeline will refuse an
        // image that does not fit, which is the honest answer).
        let fresh = dir.path().join("fresh.img");
        let opener =
            FileOpener::open(&fresh, TableKind::Mbr, LayoutKind::Single).expect("seam creates");
        assert_eq!(opener.device().expect("device opens").size(), 0);
        // A directory is not a regular file.
        let error = FileOpener::open(dir.path(), TableKind::Mbr, LayoutKind::Single)
            .expect_err("a dir refuses");
        assert!(error.to_string().contains("directory"), "{error:?}");
        // No partition node behind a file.
        let error = opener.partition_path().expect_err("the seam has no node");
        assert!(error.to_string().contains("no partition node"), "{error:?}");
    }

    #[test]
    fn file_seam_has_no_esp_nodes_either() {
        use furus_core::error::CoreError;

        // The file seam keeps the default ESP refusals: no partition
        // nodes behind a file, data or ESP alike, and nothing to mount.
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("stick.img");
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("seam file creates")
            .set_len(64 * 1024 * 1024)
            .expect("seam file sizes");
        let opener =
            FileOpener::open(&path, TableKind::Mbr, LayoutKind::Single).expect("seam opens");
        let error = opener.esp_path().expect_err("the seam has no ESP node");
        assert!(
            matches!(
                error,
                CoreError::NotImplemented {
                    what: "an EFI System Partition on this target"
                }
            ),
            "the ESP path refusal names the ESP: {error:?}"
        );
        let Err(error) = opener.mount_esp() else {
            panic!("the seam mounts no ESP");
        };
        assert!(
            matches!(
                error,
                CoreError::NotImplemented {
                    what: "mounting the EFI System Partition"
                }
            ),
            "the ESP mount refusal names mounting: {error:?}"
        );
    }

    #[test]
    fn data_ranges_of_a_sparse_file_are_exact() {
        use std::io::Seek as _;
        use std::io::Write as _;

        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("sparse.img");
        // Two 4 KiB data runs with holes around and between: 4 KiB at
        // 0, a hole to 6 MiB, 4 KiB there, a hole to EOF at 8 MiB.
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("sparse file creates");
        file.write_all(&[0x5Au8; 4096]).expect("head writes");
        file.seek(std::io::SeekFrom::Start(6 * 1024 * 1024))
            .expect("hole seeks");
        file.write_all(&[0xA5u8; 4096]).expect("tail writes");
        file.set_len(8 * 1024 * 1024).expect("sparse file sizes");
        drop(file);
        let opener =
            FileOpener::open(&path, TableKind::Mbr, LayoutKind::Single).expect("seam opens");
        // A filesystem without hole queries answers `None`: accept
        // that explicitly (nothing to pin then) instead of assuming
        // tmpfs/ext4/overlayfs semantics everywhere.
        let Some(ranges) = opener.data_ranges(&path).expect("the query runs") else {
            return;
        };
        assert_eq!(ranges, [(0, 4096), (6 * 1024 * 1024, 4096)]);
        // The holes read back as zeros, and nothing is reported past
        // the length.
        let bytes = std::fs::read(&path).expect("sparse file reads");
        assert_eq!(bytes.len(), 8 * 1024 * 1024);
        assert!(bytes[4096..6 * 1024 * 1024].iter().all(|&byte| byte == 0));
        assert!(
            bytes[6 * 1024 * 1024 + 4096..]
                .iter()
                .all(|&byte| byte == 0)
        );
        let (last_off, last_len) = ranges.last().copied().expect("a data run");
        assert_eq!(last_off + last_len, 6 * 1024 * 1024 + 4096);
    }

    #[test]
    fn data_ranges_of_a_dense_file_is_one_range() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("dense.img");
        std::fs::write(&path, vec![0x5Au8; 1024 * 1024]).expect("dense file writes");
        let opener =
            FileOpener::open(&path, TableKind::Mbr, LayoutKind::Single).expect("seam opens");
        // A filesystem without hole queries answers `None`: accept
        // that explicitly (nothing to pin then) instead of assuming
        // tmpfs/ext4/overlayfs semantics everywhere.
        let Some(ranges) = opener.data_ranges(&path).expect("the query runs") else {
            return;
        };
        assert_eq!(ranges, [(0, 1024 * 1024)]);
    }

    #[test]
    fn data_ranges_of_an_empty_file_is_empty() {
        // The query succeeds on an empty file — there is just no data:
        // `Some([])`, never `None` (which means "cannot answer").
        let dir = tempfile::tempdir().expect("scratch dir");
        let path = dir.path().join("empty.img");
        std::fs::write(&path, []).expect("empty file writes");
        let opener =
            FileOpener::open(&path, TableKind::Mbr, LayoutKind::Single).expect("seam opens");
        // A filesystem without hole queries answers `None`: accept
        // that explicitly (nothing to pin then) instead of assuming
        // tmpfs/ext4/overlayfs semantics everywhere.
        let Some(ranges) = opener.data_ranges(&path).expect("the query runs") else {
            return;
        };
        assert!(ranges.is_empty(), "{ranges:?}");
    }

    #[test]
    fn device_data_ranges_are_exact_planner_windows_for_mbr_and_gpt() {
        // Expected byte windows are spelled out from the planner's
        // own frame (MBR: one reserved sector then the 1 MiB grid;
        // GPT: 32 entry sectors at each end plus the same grid), so
        // an off-by-one or a sector/byte mix-up in the helper cannot
        // hide behind a second call to `data_window`.
        const MIB: u64 = 1024 * 1024;
        type Case = (TableKind, LayoutKind, u32, u64, (u64, u64), u64);
        let cases: [Case; 6] = [
            (
                TableKind::Mbr,
                LayoutKind::Single,
                512,
                64 * MIB,
                (MIB, 63 * MIB),
                MIB,
            ),
            (
                TableKind::Mbr,
                LayoutKind::UefiNtfs,
                512,
                64 * MIB,
                (2 * MIB, 62 * MIB),
                2 * MIB,
            ),
            (
                TableKind::Gpt,
                LayoutKind::Single,
                512,
                64 * MIB,
                (MIB, 66_043_392),
                MIB,
            ),
            // 1 MiB grid + 100 MiB ESP + 16 MiB MSR = 117 MiB.
            (
                TableKind::Gpt,
                LayoutKind::WindowsToGo,
                512,
                1024 * MIB,
                (122_683_392, 951_041_536),
                117 * MIB,
            ),
            (
                TableKind::Mbr,
                LayoutKind::Persistence,
                512,
                512 * MIB,
                (MIB, 267_386_880),
                MIB,
            ),
            (
                TableKind::Gpt,
                LayoutKind::Single,
                4096,
                64 * MIB,
                (MIB, 66_039_808),
                MIB,
            ),
        ];
        for (table, layout, sector, size, expected, reserved_floor) in cases {
            let ranges = device_data_ranges(layout, table, sector, size)
                .unwrap_or_else(|error| panic!("{table:?} {layout:?} {sector}: {error}"));
            assert_eq!(ranges, vec![expected], "{table:?} {layout:?} {sector}");
            let (offset, len) = ranges[0];
            // Byte units, not sector counts: a count would be 2048
            // here, not 1 MiB.
            assert_eq!(
                offset % u64::from(sector),
                0,
                "byte offset is sector aligned"
            );
            assert_eq!(len % u64::from(sector), 0, "byte length is sector aligned");
            assert!(
                offset >= reserved_floor,
                "{table:?} {layout:?}: reserved/ESP/MSR areas are excluded"
            );
            assert!(
                offset.checked_add(len).is_some_and(|end| end <= size),
                "{table:?} {layout:?}: the window is inside the device"
            );
            if layout == LayoutKind::Persistence {
                assert!(
                    offset + len < size,
                    "the persistence tail is excluded from the data window"
                );
            }
        }
    }

    #[test]
    fn device_data_ranges_refuse_zero_size_and_unplannable_or_overflowing_geometry() {
        // A zero-size device has no writable data, but the query
        // succeeds with an empty map rather than a whole-device range.
        assert_eq!(
            device_data_ranges(LayoutKind::Single, TableKind::Mbr, 512, 0)
                .expect("an empty device has no data"),
            Vec::new()
        );
        // Smaller than one sector: the shared planner refuses.
        assert!(
            device_data_ranges(LayoutKind::Single, TableKind::Mbr, 512, 256).is_err(),
            "a sub-sector device is unplannable"
        );
        // WindowsToGo has no MBR spelling (no MSR type byte).
        assert!(
            device_data_ranges(
                LayoutKind::WindowsToGo,
                TableKind::Mbr,
                512,
                1024 * 1024 * 1024
            )
            .is_err(),
            "an unsupported layout/table pair refuses"
        );
        // Boundary: the smallest MBR disk with a usable 1 MiB-aligned
        // sector, and one byte below it.
        let just_fits = 2049 * 512;
        assert_eq!(
            device_data_ranges(LayoutKind::Single, TableKind::Mbr, 512, just_fits)
                .expect("one usable sector fits"),
            vec![(1024 * 1024, 512)]
        );
        assert!(
            device_data_ranges(LayoutKind::Single, TableKind::Mbr, 512, just_fits - 1).is_err(),
            "one byte short of the frame has no writable window"
        );
        // u64-scale geometries must refuse through checked arithmetic,
        // never wrap into a small bogus window.
        assert!(
            device_data_ranges(LayoutKind::Single, TableKind::Mbr, 512, u64::MAX).is_err(),
            "a u64::MAX MBR disk overflows its 32-bit LBA fields"
        );
        // A u64-scale GPT disk still has a window that fits (the GPT
        // frame ends 33 sectors below the last LBA): the invariant is
        // no panic and no wrapped/bogus window, not that it must fail.
        if let Ok(ranges) = device_data_ranges(LayoutKind::Single, TableKind::Gpt, 512, u64::MAX) {
            assert_eq!(ranges.len(), 1, "one data window");
            let (offset, len) = ranges[0];
            assert!(len > 0, "a non-empty window");
            assert!(
                offset.checked_add(len).is_some(),
                "the checked byte window does not wrap"
            );
        }
        assert!(
            device_data_ranges(LayoutKind::Single, TableKind::Mbr, 0, 64 * 1024 * 1024).is_err(),
            "a zero sector size refuses through the planner"
        );
    }

    #[test]
    fn device_opener_writable_ranges_are_device_geometry_but_trait_ranges_are_the_image() {
        use crate::model::Transport;
        use std::io::Seek as _;
        use std::io::Write as _;

        let dir = tempfile::tempdir().expect("scratch dir");
        let size = 64 * 1024 * 1024;
        let image = dir.path().join("image.img");
        // A sparse image with two data runs and holes around them.
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&image)
            .expect("sparse image creates");
        file.write_all(&[0xC3u8; 4096]).expect("head run writes");
        file.seek(std::io::SeekFrom::Start(2 * 1024 * 1024))
            .expect("hole seeks");
        file.write_all(&[0x3Cu8; 4096]).expect("tail run writes");
        file.set_len(4 * 1024 * 1024).expect("sparse image sizes");
        drop(file);

        let device = Device {
            sysfs: dir.path().join("sys/class/block/sdb").display().to_string(),
            name: "sdb".to_string(),
            dev_path: dir.path().join("disk.img").display().to_string(),
            size_bytes: size,
            sector_size: 512,
            physical_sector_size: 512,
            removable: true,
            read_only: false,
            usb: true,
            vendor: None,
            model: None,
            serial: None,
            transport: Transport::Unknown,
            partition_table: None,
            vid_pid: None,
            port_path: None,
            usb_version: None,
            usb_speed_mbps: None,
            partitions: Vec::new(),
        };
        let opener = DeviceOpener::new_in(
            dir.path().join("dev"),
            &device,
            TableKind::Mbr,
            LayoutKind::Single,
            SysfsRoot::new(dir.path().join("sys")),
        )
        .expect("a plannable geometry opens");

        // The inherent method is the audit's device-geometry answer:
        // the data partition window, not the whole device.
        assert_eq!(
            opener.writable_data_ranges().expect("device ranges read"),
            vec![(1024 * 1024, 63 * 1024 * 1024)]
        );

        // The trait method's `path` is the IMAGE: the write step
        // validates its answer against `plan.image.size_bytes`, so a
        // real-device opener must answer the image's hole map. A
        // filesystem without hole queries may answer `None`.
        let Some(ranges) = opener.data_ranges(&image).expect("image ranges read") else {
            return;
        };
        assert_eq!(ranges, [(0, 4096), (2 * 1024 * 1024, 4096)]);
        assert_ne!(
            ranges.first().map(|range| range.1),
            Some(63 * 1024 * 1024),
            "the trait answer is never the device window"
        );
    }

    #[test]
    fn reset_device_is_unsupported_off_usb() {
        use crate::model::Transport;

        // A non-USB disk: reset reports `Ok(false)` without touching
        // hardware (no bus node exists for it) — the reset ioctl
        // itself is pinned in `ioctl.rs` without any device at all.
        // The file seam keeps the same default by construction.
        let dir = tempfile::tempdir().expect("scratch dir");
        let device = Device {
            sysfs: dir.path().join("sys/class/block/sda").display().to_string(),
            name: "sda".to_string(),
            dev_path: "/dev/sda".to_string(),
            size_bytes: 1024 * 1024 * 1024,
            sector_size: 512,
            physical_sector_size: 512,
            removable: false,
            read_only: false,
            usb: false,
            vendor: None,
            model: None,
            serial: None,
            transport: Transport::Sata,
            partition_table: None,
            vid_pid: None,
            port_path: None,
            usb_version: None,
            usb_speed_mbps: None,
            partitions: Vec::new(),
        };
        let opener = DeviceOpener::new_in(
            dir.path().join("dev"),
            &device,
            TableKind::Mbr,
            LayoutKind::Single,
            SysfsRoot::new(dir.path().join("sys")),
        )
        .expect("a plannable geometry opens");
        assert!(!opener.reset_device().expect("no error"));
    }

    #[test]
    fn file_seam_refuses_symlinks_without_following() {
        use furus_core::error::CoreError;

        let dir = tempfile::tempdir().expect("scratch dir");
        let target = dir.path().join("backing.img");
        std::fs::write(&target, vec![0xAAu8; 4096]).expect("backing writes");
        let link = dir.path().join("link.img");
        std::os::unix::fs::symlink(&target, &link).expect("link creates");
        // A link to a regular file refuses as a link, never as the
        // file: usage error (exit 1 at the CLI), not I/O.
        let error = FileOpener::open(&link, TableKind::Mbr, LayoutKind::Single)
            .expect_err("a link refuses");
        assert!(
            matches!(error, CoreError::InvalidInput { .. }),
            "a symlink is misuse, not device failure: {error:?}"
        );
        assert!(error.to_string().contains("symlink"), "{error:?}");
        // A dangling link refuses the same way (symlink_metadata sees
        // the link itself, never its absent target).
        let dangling = dir.path().join("dangling.img");
        std::os::unix::fs::symlink(dir.path().join("absent.img"), &dangling).expect("link creates");
        let error = FileOpener::open(&dangling, TableKind::Mbr, LayoutKind::Single)
            .expect_err("dangling refuses");
        assert!(error.to_string().contains("symlink"), "{error:?}");
    }

    /// Seed a scratch `/dev` root with empty node files so the bounded
    /// device wait answers on its first check.
    fn seed_dev_nodes(dev_root: &Path, names: &[&str]) {
        std::fs::create_dir_all(dev_root).expect("dev root creates");
        for name in names {
            std::fs::write(dev_root.join(name), [])
                .unwrap_or_else(|error| panic!("device node {name}: {error}"));
        }
    }

    /// A recording [`MountOps`](crate::mount::MountOps) for the stale
    /// release tests: unmounts always land, recording `(target,
    /// detach)` in call order.
    struct StaleFakeOps {
        calls: Vec<(String, bool)>,
    }

    impl StaleFakeOps {
        fn new() -> Self {
            Self { calls: Vec::new() }
        }
    }

    impl crate::mount::MountOps for StaleFakeOps {
        fn mount(
            &mut self,
            _source: &Path,
            _target: &Path,
            _fstype: Option<&str>,
        ) -> std::io::Result<()> {
            Ok(())
        }

        fn unmount(&mut self, target: &Path, detach: bool) -> std::io::Result<()> {
            self.calls.push((target.display().to_string(), detach));
            Ok(())
        }
    }

    /// The busy verdict the block layer maps from `EBUSY`: the exact
    /// seam [`is_busy_error`] matches on.
    fn busy_error() -> CoreError {
        CoreError::invalid(
            "block device '/dev/furus-test' is busy: it is mounted or opened by another process (O_EXCL refuses to share it) - unmount it or close the holder first",
        )
    }

    #[test]
    fn stale_mounts_match_disk_and_both_partition_spellings() {
        // The automounter case: the whole disk plus both partition
        // spellings are mounted, plus one unrelated device. All three
        // disk mounts release in table order; the other device is
        // untouched.
        let text = "1 0 8:16 / /run/media/u/a rw - vfat /dev/furus-test rw\n\
             2 0 8:17 / /run/media/u/b rw - vfat /dev/furus-test1 rw\n\
             3 0 8:18 / /run/media/u/c rw - vfat /dev/furus-testp1 rw\n\
             4 0 8:33 / /run/media/u/d rw - vfat /dev/other1 rw\n";
        let table = MountTable::parse(text).expect("fixture table parses");
        assert_eq!(
            stale_mounts_for(&table, "furus-test", Path::new("/dev"), None),
            vec![
                "/run/media/u/a".to_string(),
                "/run/media/u/b".to_string(),
                "/run/media/u/c".to_string(),
            ],
            "disk plus both partition spellings match in table order"
        );
        let mut fake = StaleFakeOps::new();
        release_stale_mounts(&table, "furus-test", Path::new("/dev"), None, &mut fake)
            .expect("releases land");
        assert_eq!(
            fake.calls,
            vec![
                ("/run/media/u/a".to_string(), false),
                ("/run/media/u/b".to_string(), false),
                ("/run/media/u/c".to_string(), false),
            ],
            "exactly the disk mounts release, unrelated untouched"
        );
    }

    #[test]
    fn stale_mounts_with_no_match_release_nothing() {
        let text = "1 0 8:33 / /run/media/u/d rw - vfat /dev/other1 rw\n";
        let table = MountTable::parse(text).expect("fixture table parses");
        assert!(
            stale_mounts_for(&table, "furus-test", Path::new("/dev"), None).is_empty(),
            "no entry for the disk means no stale mounts"
        );
        let mut fake = StaleFakeOps::new();
        release_stale_mounts(&table, "furus-test", Path::new("/dev"), None, &mut fake)
            .expect("no match is ok");
        assert!(
            fake.calls.is_empty(),
            "no match releases nothing: {:?}",
            fake.calls
        );
    }

    #[test]
    fn retry_open_runs_once_on_success_and_twice_on_busy() {
        use std::cell::Cell;

        // A first success never releases and never retries.
        let opens = Cell::new(0);
        let releases = Cell::new(0);
        let result = retry_busy_open(
            || {
                opens.set(opens.get() + 1);
                Ok::<u32, CoreError>(7)
            },
            || {
                releases.set(releases.get() + 1);
                Ok(())
            },
        );
        assert_eq!(result.expect("first success lands"), 7);
        assert_eq!(opens.get(), 1, "one open when the first lands");
        assert_eq!(releases.get(), 0, "no release when the first lands");

        // A busy first attempt releases once, then retries once.
        let opens = Cell::new(0);
        let releases = Cell::new(0);
        let result = retry_busy_open(
            || {
                let count = opens.get();
                opens.set(count + 1);
                if count == 0 {
                    Err(busy_error())
                } else {
                    Ok(9u32)
                }
            },
            || {
                releases.set(releases.get() + 1);
                Ok(())
            },
        );
        assert_eq!(result.expect("retry lands"), 9);
        assert_eq!(opens.get(), 2, "busy retries the open exactly once");
        assert_eq!(releases.get(), 1, "busy releases exactly once");

        // A busy retry that still fails returns the retry error as-is.
        let opens = Cell::new(0);
        let releases = Cell::new(0);
        let error = retry_busy_open(
            || {
                opens.set(opens.get() + 1);
                Err::<u32, CoreError>(busy_error())
            },
            || {
                releases.set(releases.get() + 1);
                Ok(())
            },
        )
        .expect_err("a still-busy retry fails");
        assert!(is_busy_error(&error), "the retry error is the busy verdict");
        assert_eq!(opens.get(), 2, "still busy means exactly two opens");
        assert_eq!(releases.get(), 1, "still busy means exactly one release");

        // A non-busy failure never releases and never retries.
        let opens = Cell::new(0);
        let releases = Cell::new(0);
        let error = retry_busy_open(
            || {
                opens.set(opens.get() + 1);
                Err::<u32, CoreError>(CoreError::invalid("plain failure"))
            },
            || {
                releases.set(releases.get() + 1);
                Ok(())
            },
        )
        .expect_err("a plain failure surfaces");
        assert!(!is_busy_error(&error), "a plain failure is not busy");
        assert_eq!(opens.get(), 1, "plain failure means one open");
        assert_eq!(releases.get(), 0, "plain failure means no release");
    }

    #[test]
    fn btrfs_anonymous_superblock_resolves_through_the_block_alias() {
        // Pure resolver seam: a btrfs subvolume is mounted under an
        // anonymous `0:N` superblock (here 0:37). The real major from
        // the caller (8) and the source's minor (37) name the
        // `/dev/block/8:37` alias, which resolves to `sdb1`. A wrong
        // major or an alias that does not exist must not match.
        // Production's wiring of that real major is pinned by the next
        // test through `stale_mounts_for` — this one tests the seam.
        let dir = tempfile::tempdir().expect("scratch dir");
        let dev_root = dir.path().join("dev");
        seed_dev_nodes(&dev_root, &["sdb1"]);
        std::fs::create_dir_all(dev_root.join("block")).expect("block dir creates");
        std::os::unix::fs::symlink("../sdb1", dev_root.join("block/8:37"))
            .expect("block alias creates");
        assert_eq!(
            kernel_device_name("0:37", (8, 16), &dev_root),
            Some("sdb1".to_string())
        );
        assert!(source_belongs_to_disk("0:37", (8, 16), "sdb", &dev_root));
        assert!(
            !source_belongs_to_disk("0:37", (9, 16), "sdb", &dev_root),
            "a different real major resolves elsewhere"
        );
        assert!(
            !source_belongs_to_disk("0:38", (8, 16), "sdb", &dev_root),
            "a source minor without a block alias resolves nowhere"
        );
        assert_eq!(kernel_device_name("0:p37", (8, 16), &dev_root), None);
    }

    #[test]
    fn btrfs_mount_uses_the_disks_real_devnum_in_production() {
        // btrfs reports `(0, N)` both as the mount's device number and
        // in its `0:N` source. Passing that devnum to `kernel_device_name`
        // resolves `block/0:N`, which does not exist — the mount used to
        // stay behind and the exclusive open kept failing EBUSY. The
        // production caller reads the disk's real devnum from sysfs and
        // passes it through `stale_mounts_for`; its major plus the
        // source's minor must reach the `/dev/block/<major>:N` alias.
        let dir = tempfile::tempdir().expect("scratch dir");
        let sysfs_root = dir.path().join("sys");
        std::fs::create_dir_all(sysfs_root.join("class/block/sdb")).expect("block dir creates");
        std::fs::write(sysfs_root.join("class/block/sdb/dev"), "8:16\n").expect("dev attribute");
        let sysfs = SysfsRoot::new(&sysfs_root);
        let disk_devnum = crate::mounts::dev_number(&sysfs, "sdb")
            .expect("dev attribute reads")
            .expect("dev attribute parses");
        assert_eq!(disk_devnum, (8, 16));

        let dev_root = dir.path().join("dev");
        seed_dev_nodes(&dev_root, &["sdb1"]);
        std::fs::create_dir_all(dev_root.join("block")).expect("block dir creates");
        std::os::unix::fs::symlink("../sdb1", dev_root.join("block/8:33"))
            .expect("block alias creates");

        // The mount's own devnum is `(0, 33)` — previously that resolved
        // `block/0:33`, which does not exist. A second anonymous mount
        // with no matching alias must stay untouched.
        let text = "1 0 0:33 / /run/media/u/btrfs rw - btrfs 0:33 rw\n\
                    2 0 0:38 / /run/media/u/other rw - btrfs 0:38 rw\n";
        let table = MountTable::parse(text).expect("fixture table parses");
        assert_eq!(
            stale_mounts_for(&table, "sdb", &dev_root, Some(disk_devnum)),
            vec!["/run/media/u/btrfs".to_string()],
            "the real major plus the source minor resolves the backing device"
        );
        // Without a real devnum nothing is guessed and nothing unmounts.
        assert!(
            stale_mounts_for(&table, "sdb", &dev_root, None).is_empty(),
            "no real devnum means no guessed unmount"
        );
        let mut fake = StaleFakeOps::new();
        release_stale_mounts(&table, "sdb", &dev_root, Some(disk_devnum), &mut fake)
            .expect("releases land");
        assert_eq!(
            fake.calls,
            vec![("/run/media/u/btrfs".to_string(), false)],
            "the busy mount releases through the real alias"
        );
    }

    #[test]
    fn by_uuid_symlinks_resolve_to_one_component_under_dev() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let dev_root = dir.path().join("dev");
        seed_dev_nodes(&dev_root, &["nvme0n1p2"]);
        std::fs::create_dir_all(dev_root.join("disk/by-uuid")).expect("by-uuid dir creates");
        std::os::unix::fs::symlink("../../nvme0n1p2", dev_root.join("disk/by-uuid/1234-ABCD"))
            .expect("by-uuid link creates");
        let source = "/dev/disk/by-uuid/1234-ABCD";
        assert_eq!(
            kernel_device_name(source, (0, 0), &dev_root),
            Some("nvme0n1p2".to_string())
        );
        assert!(source_belongs_to_disk(source, (0, 0), "nvme0n1", &dev_root));

        // A link that escapes `dev_root` resolves outside the tree and
        // is refused even though canonicalisation succeeds.
        std::fs::create_dir_all(dev_root.join("disk/by-id")).expect("by-id dir creates");
        std::fs::create_dir_all(dir.path().join("etc")).expect("outside dir creates");
        std::fs::write(dir.path().join("etc/passwd"), []).expect("outside file creates");
        std::os::unix::fs::symlink("../../../../etc/passwd", dev_root.join("disk/by-id/escape"))
            .expect("escaping link creates");
        assert_eq!(
            kernel_device_name("/dev/disk/by-id/escape", (0, 0), &dev_root),
            None,
            "an escaping symlink names no device under /dev"
        );
    }

    #[test]
    fn unknown_mount_source_spellings_fail_closed() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let dev_root = dir.path().join("dev");
        for source in [
            "LABEL=System",
            "UUID=1234",
            "tmpfs",
            "/dev/mapper/foo",
            "/dev/foo/bar",
            "/dev/../sdb1",
            "/dev/sdb1 extra",
            "/dev",
            "//dev/sdb1",
            "0:",
            "0:p37",
        ] {
            assert_eq!(
                kernel_device_name(source, (8, 17), &dev_root),
                None,
                "{source} names no kernel device"
            );
            assert!(
                !source_belongs_to_disk(source, (8, 17), "sdb", &dev_root),
                "{source} must never select a stale mount"
            );
        }
    }

    #[test]
    fn stale_mounts_unmount_the_raw_path_deepest_first() {
        // Stacked mounts at one raw path collapse to one attempt, and a
        // child mount releases before its parent. The tab in the path
        // is kernel-escaped: `mountpoint_raw` decodes it while the
        // report-safe `mountpoint` would replace it with `?`.
        let text = "1 0 8:49 / /run/media/u/st\\011ack rw - vfat /dev/sdb1 rw\n\
              2 0 8:49 / /run/media/u/st\\011ack rw - vfat /dev/sdb1 rw\n\
              3 0 8:50 / /run/media/u/st\\011ack/inner rw - vfat /dev/sdb2 rw\n\
              4 0 8:51 / /run/media/u/other rw - vfat /dev/sdc1 rw\n";
        let table = MountTable::parse(text).expect("fixture table parses");
        assert_eq!(
            stale_mounts_for(&table, "sdb", Path::new("/dev"), None),
            vec![
                "/run/media/u/st\tack/inner".to_string(),
                "/run/media/u/st\tack".to_string(),
            ],
            "deepest first, one attempt per raw path"
        );
        let mut fake = StaleFakeOps::new();
        release_stale_mounts(&table, "sdb", Path::new("/dev"), None, &mut fake)
            .expect("releases land");
        assert_eq!(
            fake.calls,
            vec![
                ("/run/media/u/st\tack/inner".to_string(), false),
                ("/run/media/u/st\tack".to_string(), false),
            ],
            "the syscall target is the decoded kernel path"
        );
    }

    #[test]
    fn stale_mount_table_prefers_the_thread_namespace() {
        let dir = tempfile::tempdir().expect("scratch dir");
        let thread = dir.path().join("thread");
        let fallback = dir.path().join("leader");
        std::fs::write(
            &thread,
            "1 0 8:49 / /run/media/u/thread rw - vfat /dev/sdb1 rw\n",
        )
        .expect("thread table writes");
        std::fs::write(
            &fallback,
            "2 0 8:49 / /run/media/u/leader rw - vfat /dev/sdb1 rw\n",
        )
        .expect("leader table writes");
        let table = stale_mount_table(Some(&thread), Some(&fallback)).expect("thread table reads");
        assert_eq!(
            table.entries()[0].mountpoint_raw,
            "/run/media/u/thread",
            "the thread's own namespace wins"
        );
        std::fs::remove_file(&thread).expect("thread table vanishes");
        let table = stale_mount_table(Some(&thread), Some(&fallback)).expect("leader table reads");
        assert_eq!(
            table.entries()[0].mountpoint_raw,
            "/run/media/u/leader",
            "only an absent thread table falls back"
        );
        std::fs::write(&thread, "not a mountinfo line\n").expect("malformed table writes");
        assert!(
            stale_mount_table(Some(&thread), Some(&fallback)).is_err(),
            "a present but unreadable thread table is never hidden"
        );
    }
}
