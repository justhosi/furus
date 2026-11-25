//! Linked implementation of the safe facade: [`Wim`] wraps the raw
//! externs behind plain Rust types.
//!
//! The only `unsafe` in this file is calling wimlib and decoding what it
//! hands back; every public item takes and returns safe types only, so
//! dependents (notably `furus-core`, which forbids `unsafe`) use the
//! facade without ever touching a raw pointer.
//!
//! Progress reporting: [`Wim::extract_image`] registers a trampoline
//! with `wimlib_register_progress_function` whose `progctx` points at a
//! stack [`Ctx`] holding the caller's callback and the running
//! [`ExtractProgress`](super::ExtractProgress) accumulator. The
//! trampoline folds each documented `EXTRACT_*` message into the
//! accumulator, invokes the callback, and returns continue/abort. A
//! callback panic is caught instead of unwinding into C (which would
//! be undefined behaviour): the trampoline records the payload and
//! aborts the operation, and the facade re-raises the panic with
//! `resume_unwind` after the wimlib call returns and the registration
//! is removed — so a panicking callback unwinds through
//! [`Wim::extract_image`], never across the FFI boundary and never
//! reported as a cancellation. The registration is removed (null
//! function) before `extract_image` returns, so the stack pointer
//! never outlives the borrow; the next call re-registers.
//!
//! Splitting uses the same shape with [`SplitCtx`]: `SPLIT_BEGIN_PART`/
//! `SPLIT_END_PART` (19/20) report whole-WIM totals, while
//! `WRITE_STREAMS` (12) reports bytes within the current part (since
//! wimlib 1.13.4). The trampoline adds the per-part byte count to the
//! total already copied at the last part boundary, so the callback sees
//! a monotonic whole-WIM progress and can abort mid-part.
//!
//! `wimlib_global_init` runs exactly once per process (a `OnceLock`
//! caches the code, including failure); every constructor goes through
//! it, so a [`Wim`] can only exist after a successful init.

// The second (and last) `#[allow(unsafe_code)]` site of this crate:
// the FFI declarations in `src/ffi.rs` are the first. It covers only
// this module — calling the linked externs, decoding their C strings,
// and the progress trampoline C must call back into. No new site may
// be added without review.
#![allow(unsafe_code)]

use std::any::Any;
use std::ffi::CStr;
use std::ffi::CString;
use std::ffi::c_char;
use std::ffi::c_int;
use std::ffi::c_void;
use std::os::unix::ffi::OsStrExt as _;
use std::panic::AssertUnwindSafe;
use std::panic::catch_unwind;
use std::panic::resume_unwind;
use std::path::Path;
use std::sync::OnceLock;

use crate::error::WimlibError;
use crate::ffi;

use super::Compression;
use super::ExtractFlags;
use super::ExtractProgress;
use super::OpenFlags;
use super::SplitProgress;
use super::WimInfo;

/// An open WIM handle: owns the `WIMStruct` from `wimlib_open_wim` and
/// frees it on drop.
///
/// The raw pointer never escapes (all methods take safe types), the
/// type is not constructible outside this module, and it is neither
/// `Send` nor `Sync` (a raw pointer is neither by default, and wimlib
/// handles carry no thread-safety contract) — share the results, not
/// the handle.
pub struct Wim {
    /// Handle from `wimlib_open_wim`; never null after `open`.
    raw: *mut ffi::WIMStruct,
}

impl Drop for Wim {
    fn drop(&mut self) {
        // `wimlib_free` treats null as a no-op; `raw` is never null
        // here, but the call stays correct even so.
        unsafe {
            ffi::wimlib_free(self.raw);
        }
    }
}

/// Callback state living on the `extract_image` stack frame: the
/// caller's callback, the running progress accumulator the trampoline
/// folds each message into, and the payload of a callback panic (if
/// any) waiting to be re-raised after the wimlib call returns.
struct Ctx<'a> {
    /// Caller callback: `false` aborts the extraction.
    cb: &'a mut dyn FnMut(&ExtractProgress) -> bool,
    /// Running totals across the messages seen so far.
    msg: ExtractProgress,
    /// A caught callback panic, re-raised by the facade after the
    /// wimlib call returns (never across the FFI boundary).
    panic: Option<Box<dyn Any + Send>>,
}

/// Callback state living on the `split` stack frame: the same shape
/// as [`Ctx`] (caller's callback, running [`SplitProgress`]
/// accumulator, stashed panic payload), kept as a separate struct so
/// each trampoline names its own progress type while the handling
/// stays identical — first payload wins, re-raised after the wimlib
/// call returns and the registration is removed.
struct SplitCtx<'a> {
    /// Caller callback: `false` aborts the split.
    cb: &'a mut dyn FnMut(&SplitProgress) -> bool,
    /// Running totals across the split messages seen so far.
    msg: SplitProgress,
    /// Whole-WIM bytes already copied at the last part boundary
    /// (`split.completed_bytes` on 19/20). `WRITE_STREAMS` counts only
    /// the current part, so its count is added to this base.
    part_base_bytes: u64,
    /// A caught callback panic, re-raised by the facade after the
    /// wimlib call returns (never across the FFI boundary).
    panic: Option<Box<dyn Any + Send>>,
}

impl Wim {
    /// Open the WIM at `path` with `flags`.
    ///
    /// Runs `wimlib_global_init` first (exactly once per process; a
    /// failure is returned as [`WimlibError::Code`]). Paths reach
    /// wimlib as UTF-8 bytes (`wimlib_tchar` is `char` on Linux); a
    /// path with an interior NUL byte fails with
    /// [`WimlibError::InvalidPath`] before any library call.
    pub fn open(path: &Path, flags: OpenFlags) -> Result<Wim, WimlibError> {
        ensure_init()?;
        let native = to_cstring(path)?;
        let mut raw: *mut ffi::WIMStruct = std::ptr::null_mut();
        let code =
            unsafe { ffi::wimlib_open_wim(native.as_ptr(), flags.bits() as c_int, &mut raw) };
        if code != ffi::WIMLIB_ERR_SUCCESS || raw.is_null() {
            return Err(code_error(code));
        }
        Ok(Wim { raw })
    }

    /// General information about the open WIM.
    ///
    /// Needs no init check: a [`Wim`] can only come from [`Wim::open`],
    /// which initialised the library already.
    pub fn info(&self) -> Result<WimInfo, WimlibError> {
        let mut slot = std::mem::MaybeUninit::<ffi::WimlibWimInfo>::uninit();
        let code = unsafe { ffi::wimlib_get_wim_info(self.raw, slot.as_mut_ptr()) };
        if code != ffi::WIMLIB_ERR_SUCCESS {
            return Err(code_error(code));
        }
        let raw = unsafe { slot.assume_init() };
        Ok(WimInfo {
            image_count: raw.image_count,
            boot_index: raw.boot_index,
            wim_version: raw.wim_version,
            chunk_size: raw.chunk_size,
            part_number: raw.part_number,
            total_parts: raw.total_parts,
            compression: match raw.compression_type {
                0 => Compression::None,
                1 => Compression::Xpress,
                2 => Compression::Lzx,
                3 => Compression::Lzms,
                other => Compression::Other(other),
            },
            total_bytes: raw.total_bytes,
            has_integrity_table: raw.flags & (1 << 0) != 0,
            is_readonly: raw.flags & (1 << 2) != 0,
            is_marked_readonly: raw.flags & (1 << 4) != 0,
            has_rpfix: raw.flags & (1 << 3) != 0,
            spanned: raw.flags & (1 << 5) != 0,
            metadata_only: raw.flags & (1 << 7) != 0,
            resource_only: raw.flags & (1 << 8) != 0,
            is_pipable: raw.flags & (1 << 9) != 0,
        })
    }

    /// Name of the 1-based `image` (`None` for an out-of-range index;
    /// empty string when the image is unnamed). Indices that cannot be
    /// a valid C `int` read as `None` without any library call.
    pub fn image_name(&self, image: u32) -> Result<Option<String>, WimlibError> {
        let Ok(index) = i32::try_from(image) else {
            return Ok(None);
        };
        let raw = unsafe { ffi::wimlib_get_image_name(self.raw, index) };
        Ok(decode_string(raw))
    }

    /// Description of the 1-based `image` (`None` when missing or the
    /// index is out of range). Indices that cannot be a valid C `int`
    /// read as `None` without any library call.
    pub fn image_description(&self, image: u32) -> Result<Option<String>, WimlibError> {
        let Ok(index) = i32::try_from(image) else {
            return Ok(None);
        };
        let raw = unsafe { ffi::wimlib_get_image_description(self.raw, index) };
        Ok(decode_string(raw))
    }

    /// Value of one per-image XML property (for example "TOTALBYTES").
    /// `None` when the index cannot be a C `int`, when `name` carries an
    /// interior NUL (reported as `InvalidPath`), when the image has no
    /// such property (null return), or when the value is not valid
    /// UTF-8 (never a lossy string that could parse as a wrong number).
    pub fn image_property(&self, image: u32, name: &str) -> Result<Option<String>, WimlibError> {
        let Ok(index) = i32::try_from(image) else {
            return Ok(None);
        };
        let native = CString::new(name).map_err(|_| WimlibError::InvalidPath {
            path: name
                .bytes()
                .map(|byte| {
                    if byte.is_ascii_graphic() || byte == b' ' {
                        byte as char
                    } else {
                        '?'
                    }
                })
                .collect(),
        })?;
        let raw = unsafe { ffi::wimlib_get_image_property(self.raw, index, native.as_ptr()) };
        Ok(decode_string(raw))
    }

    /// Extract (`apply`) the 1-based `image` into `target`.
    ///
    /// The `progress` callback receives the running
    /// [`ExtractProgress`](super::ExtractProgress) after every
    /// documented `EXTRACT_*` message and returns whether to continue:
    /// `false` aborts the extraction, which surfaces as
    /// [`WimlibError::Code`] with code
    /// [`ERR_ABORTED_BY_PROGRESS`](super::ERR_ABORTED_BY_PROGRESS).
    /// A panicking callback unwinds out of this function (re-raised
    /// after the wimlib call returns and the registration is removed):
    /// it is never reported as a cancellation and never unwinds into C.
    ///
    /// `image` must be a 1-based index that fits in a C `int`: `0`,
    /// `u32::MAX` (which would cast to `WIMLIB_ALL_IMAGES`) and any
    /// index above `i32::MAX` fail with
    /// [`WIMLIB_ERR_INVALID_IMAGE`](ffi::WIMLIB_ERR_INVALID_IMAGE)
    /// before the progress registration, the callback or
    /// `wimlib_extract_image` runs.
    ///
    /// The progress registration lives only for the duration of this
    /// call (unregistered before returning), so the stack [`Ctx`]
    /// pointer never outlives the borrow.
    pub fn extract_image(
        &self,
        image: u32,
        target: &Path,
        flags: ExtractFlags,
        progress: &mut dyn FnMut(&ExtractProgress) -> bool,
    ) -> Result<(), WimlibError> {
        let index = checked_image(image)?;
        let native = to_cstring(target)?;
        let mut ctx = Ctx {
            cb: progress,
            msg: ExtractProgress::default(),
            panic: None,
        };
        let ctx_ptr = (&mut ctx as *mut Ctx<'_>) as *mut c_void;
        let code = unsafe {
            ffi::wimlib_register_progress_function(self.raw, Some(extract_trampoline), ctx_ptr);
            let code =
                ffi::wimlib_extract_image(self.raw, index, native.as_ptr(), flags.bits() as c_int);
            ffi::wimlib_register_progress_function(self.raw, None, std::ptr::null_mut());
            code
        };
        if let Some(payload) = ctx.panic {
            resume_unwind(payload);
        }
        if code == ffi::WIMLIB_ERR_SUCCESS {
            Ok(())
        } else {
            Err(code_error(code))
        }
    }

    /// Split the open WIM into FAT32-sized parts starting at `dest`.
    ///
    /// `dest` names the first part (for example `install.swm`); the
    /// library names the rest by appending `2`, `3`, ... before the
    /// suffix (`install2.swm`, ...). `part_size` is a maximum in bytes
    /// but is not guaranteed: a single resource larger than it cannot
    /// be split and will overshoot its part. Callers should refuse a
    /// zero `part_size` before calling (this facade also refuses it
    /// with `WIMLIB_ERR_INVALID_PARAM` without invoking the library,
    /// so no file is created). No write flags are needed for splitting,
    /// so `0` is passed. The WIM is opened read-only by callers: a C
    /// probe on wimlib 1.14.5 showed `wimlib_open_wim` with flags `0`
    /// followed by `wimlib_split` succeeding, so `WRITE_ACCESS` is not
    /// required (splitting only reads the source).
    ///
    /// The `progress` callback receives the running
    /// [`SplitProgress`](super::SplitProgress) after every
    /// `SPLIT_BEGIN_PART`/`SPLIT_END_PART` message and every
    /// `WRITE_STREAMS` message (the latter advancing `completed_bytes`
    /// within the current part since wimlib 1.13.4), and returns
    /// whether to continue: `false` aborts the split, which surfaces as
    /// [`WimlibError::Code`] with code
    /// [`ERR_ABORTED_BY_PROGRESS`](super::ERR_ABORTED_BY_PROGRESS).
    /// A panicking callback unwinds out of this function (re-raised
    /// after the wimlib call returns and the registration is removed):
    /// it is never reported as a cancellation and never unwinds into C.
    ///
    /// The progress registration lives only for the duration of this
    /// call (unregistered before returning), so the stack [`SplitCtx`]
    /// pointer never outlives the borrow.
    pub fn split(
        &self,
        dest: &Path,
        part_size: u64,
        progress: &mut dyn FnMut(&SplitProgress) -> bool,
    ) -> Result<(), WimlibError> {
        if part_size == 0 {
            return Err(code_error(ffi::WIMLIB_ERR_INVALID_PARAM));
        }
        let native = to_cstring(dest)?;
        let mut ctx = SplitCtx {
            cb: progress,
            msg: SplitProgress::default(),
            part_base_bytes: 0,
            panic: None,
        };
        let ctx_ptr = (&mut ctx as *mut SplitCtx<'_>) as *mut c_void;
        let code = unsafe {
            ffi::wimlib_register_progress_function(self.raw, Some(split_trampoline), ctx_ptr);
            let code = ffi::wimlib_split(self.raw, native.as_ptr(), part_size, 0);
            ffi::wimlib_register_progress_function(self.raw, None, std::ptr::null_mut());
            code
        };
        if let Some(payload) = ctx.panic {
            resume_unwind(payload);
        }
        if code == ffi::WIMLIB_ERR_SUCCESS {
            Ok(())
        } else {
            Err(code_error(code))
        }
    }
}

/// Convert a caller-supplied 1-based image index to the C `int` wimlib
/// expects, refusing `0` and anything above `i32::MAX`.
///
/// Casting a `u32` directly would turn `u32::MAX` into `-1`
/// (`WIMLIB_ALL_IMAGES`) and `0` into `WIMLIB_NO_IMAGE`, silently
/// extracting every image instead of the one the caller asked for.
fn checked_image(image: u32) -> Result<c_int, WimlibError> {
    i32::try_from(image)
        .ok()
        .filter(|&index| index >= 1)
        .ok_or_else(|| code_error(ffi::WIMLIB_ERR_INVALID_IMAGE))
}

/// Run `wimlib_global_init` exactly once per process, caching the
/// result (including failure) in a `OnceLock`.
fn ensure_init() -> Result<(), WimlibError> {
    static INIT: OnceLock<c_int> = OnceLock::new();
    let code = *INIT.get_or_init(|| unsafe { ffi::wimlib_global_init(0) });
    if code == ffi::WIMLIB_ERR_SUCCESS {
        Ok(())
    } else {
        Err(code_error(code))
    }
}

/// Build a [`WimlibError::Code`] for `code`, reading the message from
/// `wimlib_get_error_string` now (or a fixed fallback when the
/// library hands back null or undecodable text).
fn code_error(code: c_int) -> WimlibError {
    let message = decode_string(unsafe { ffi::wimlib_get_error_string(code) })
        .unwrap_or_else(|| "unknown wimlib error".to_string());
    WimlibError::Code { code, message }
}

/// Encode `path` for wimlib (UTF-8 bytes on Linux); an interior NUL
/// byte has no C representation and fails with `InvalidPath`.
fn to_cstring(path: &Path) -> Result<CString, WimlibError> {
    let bytes = path.as_os_str().as_bytes();
    CString::new(bytes).map_err(|_| WimlibError::InvalidPath {
        path: ascii_path(path),
    })
}

/// Log-safe rendering of a path: printable ASCII passes through, and
/// anything else (controls, NUL, non-ASCII) becomes `?`, so the
/// message stays one ASCII line.
fn ascii_path(path: &Path) -> String {
    path.as_os_str()
        .as_bytes()
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '?'
            }
        })
        .collect()
}

/// Decode a wimlib string pointer: null or undecodable text reads as
/// `None` (never panics, never retains the pointer).
fn decode_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

/// Fold one progress message into the accumulator.
///
/// The header documents which fields are valid per message (`struct
/// wimlib_progress_info_extract`): byte and stream counts arrive on
/// every `EXTRACT_*` message, part numbers only on
/// `EXTRACT_SPWM_PART_BEGIN`, and the file counts only on
/// `EXTRACT_FILE_STRUCTURE`/`EXTRACT_METADATA`. The image name is
/// decoded once (or again only when the image index changes, which a
/// single-image extraction never does); anything else stays at its
/// previous value.
fn fold_sample(msg: c_int, extract: &ffi::WimlibProgressInfoExtract, acc: &mut ExtractProgress) {
    if extract.image != acc.image || acc.image_name.is_none() {
        acc.image_name = decode_string(extract.image_name);
    }
    acc.image = extract.image;
    acc.total_bytes = extract.total_bytes;
    acc.completed_bytes = extract.completed_bytes;
    acc.total_streams = extract.total_streams;
    acc.completed_streams = extract.completed_streams;
    if msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_SPWM_PART_BEGIN {
        acc.part_number = extract.part_number;
        acc.total_parts = extract.total_parts;
    }
    if msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_FILE_STRUCTURE
        || msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_METADATA
    {
        acc.total_files = extract.end_file_count;
        acc.completed_files = extract.current_file_count;
    }
}

/// Progress trampoline handed to C: folds the message, runs the Rust
/// callback, and returns continue/abort.
///
/// A callback panic is caught and recorded (first payload wins); the
/// trampoline answers abort so the operation stops, and the facade
/// re-raises the panic after the wimlib call returns — never across
/// the FFI boundary.
///
/// Unknown messages and null pointers continue silently: extraction
/// only ever sends the documented `EXTRACT_*` set with valid info,
/// and refusing to guess keeps a future message from breaking apply.
unsafe extern "C" fn extract_trampoline(
    msg: c_int,
    info: *const ffi::WimlibProgressInfo,
    progctx: *mut c_void,
) -> c_int {
    let (extract, ctx) = unsafe {
        match (
            info.as_ref().map(|info| &info.extract),
            (progctx as *mut Ctx<'_>).as_mut(),
        ) {
            (Some(extract), Some(ctx)) => (extract, ctx),
            _ => return ffi::WIMLIB_PROGRESS_STATUS_CONTINUE,
        }
    };
    let known = msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_IMAGE_BEGIN
        || msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_TREE_BEGIN
        || msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_FILE_STRUCTURE
        || msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_STREAMS
        || msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_SPWM_PART_BEGIN
        || msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_METADATA
        || msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_IMAGE_END
        || msg == ffi::WIMLIB_PROGRESS_MSG_EXTRACT_TREE_END;
    if !known {
        return ffi::WIMLIB_PROGRESS_STATUS_CONTINUE;
    }
    fold_sample(msg, extract, &mut ctx.msg);
    match catch_unwind(AssertUnwindSafe(|| (ctx.cb)(&ctx.msg))) {
        Ok(true) => ffi::WIMLIB_PROGRESS_STATUS_CONTINUE,
        Ok(false) => ffi::WIMLIB_PROGRESS_STATUS_ABORT,
        Err(payload) => {
            if ctx.panic.is_none() {
                ctx.panic = Some(payload);
            }
            ffi::WIMLIB_PROGRESS_STATUS_ABORT
        }
    }
}

/// Fold one `SPLIT_BEGIN_PART`/`SPLIT_END_PART` (19/20) message into
/// the accumulator and record the whole-WIM byte count at that
/// boundary. The trampoline only calls this for those two codes, so
/// the `split` union member is the valid one; `WRITE_STREAMS` (12)
/// reports the current part only and must never be read as `split`.
fn fold_split_sample(
    split: &ffi::WimlibProgressInfoSplit,
    acc: &mut SplitProgress,
    part_base_bytes: &mut u64,
) {
    acc.total_bytes = split.total_bytes;
    acc.completed_bytes = split.completed_bytes;
    acc.part = split.cur_part_number;
    acc.total_parts = split.total_parts;
    acc.part_name = decode_string(split.part_name);
    *part_base_bytes = split.completed_bytes;
}

/// Fold one `WRITE_STREAMS` (12) sample into the running split
/// progress. During `wimlib_split` wimlib reports bytes within the
/// current part, restarting at 0 for each part, while the split
/// messages report whole-WIM totals. Adding the part-local count to
/// the last boundary's total therefore gives a monotonic whole-WIM
/// number; `completed_compressed_bytes` is preferred when non-zero
/// (it is the compressed counterpart, equal for incompressible data),
/// falling back to `completed_bytes` for older/other wimlib paths.
/// Saturating addition, a clamp at the documented total, and `.max`
/// keep the published number inside `[0, total_bytes]` even if a
/// future wimlib reports an overlapping or shrinking part.
fn fold_write_streams_sample(ws: &ffi::WimlibProgressInfoWriteStreams, ctx: &mut SplitCtx<'_>) {
    let in_part = if ws.completed_compressed_bytes != 0 {
        ws.completed_compressed_bytes
    } else {
        ws.completed_bytes
    };
    let mut completed = ctx.part_base_bytes.saturating_add(in_part);
    if ctx.msg.total_bytes > 0 {
        completed = completed.min(ctx.msg.total_bytes);
    }
    ctx.msg.completed_bytes = completed.max(ctx.msg.completed_bytes);
}

/// Run the caller's split callback for the current sample, returning
/// the C progress status. A panic is caught and recorded (first
/// payload wins) so nothing unwinds into C; the facade re-raises it
/// after `wimlib_split` returns and the registration is removed.
fn split_callback_status(ctx: &mut SplitCtx<'_>) -> c_int {
    match catch_unwind(AssertUnwindSafe(|| (ctx.cb)(&ctx.msg))) {
        Ok(true) => ffi::WIMLIB_PROGRESS_STATUS_CONTINUE,
        Ok(false) => ffi::WIMLIB_PROGRESS_STATUS_ABORT,
        Err(payload) => {
            if ctx.panic.is_none() {
                ctx.panic = Some(payload);
            }
            ffi::WIMLIB_PROGRESS_STATUS_ABORT
        }
    }
}

/// Progress trampoline handed to C for [`Wim::split`]: folds 19/20 as
/// whole-WIM boundaries and 12 as intra-part byte progress, then runs
/// the Rust callback and returns continue/abort.
///
/// Both message kinds invoke the callback, so `false` aborts a split
/// mid-part, not just at a part boundary. Null pointers and unrelated
/// messages (13/14 metadata markers, etc.) continue silently.
unsafe extern "C" fn split_trampoline(
    msg: c_int,
    info: *const ffi::WimlibProgressInfo,
    progctx: *mut c_void,
) -> c_int {
    let known = msg == ffi::WIMLIB_PROGRESS_MSG_SPLIT_BEGIN_PART
        || msg == ffi::WIMLIB_PROGRESS_MSG_SPLIT_END_PART
        || msg == ffi::WIMLIB_PROGRESS_MSG_WRITE_STREAMS;
    if !known {
        return ffi::WIMLIB_PROGRESS_STATUS_CONTINUE;
    }
    let ctx = unsafe { (progctx as *mut SplitCtx<'_>).as_mut() };
    let Some(ctx) = ctx else {
        return ffi::WIMLIB_PROGRESS_STATUS_CONTINUE;
    };
    let Some(info) = (unsafe { info.as_ref() }) else {
        return ffi::WIMLIB_PROGRESS_STATUS_CONTINUE;
    };
    if msg == ffi::WIMLIB_PROGRESS_MSG_WRITE_STREAMS {
        // SAFETY: the header guarantees `write_streams` for message 12.
        let ws = unsafe { info.write_streams };
        fold_write_streams_sample(&ws, ctx);
    } else {
        // SAFETY: the header guarantees `split` for messages 19/20.
        let split = unsafe { &info.split };
        fold_split_sample(split, &mut ctx.msg, &mut ctx.part_base_bytes);
    }
    split_callback_status(ctx)
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;

    use super::*;

    /// Build a split-boundary payload; `part_name` must stay alive for
    /// the duration of the trampoline call.
    fn boundary(total: u64, completed: u64, part: u32, name: &CString) -> ffi::WimlibProgressInfo {
        ffi::WimlibProgressInfo {
            split: ffi::WimlibProgressInfoSplit {
                total_bytes: total,
                completed_bytes: completed,
                cur_part_number: part,
                total_parts: 2,
                part_name: name.as_ptr(),
            },
        }
    }

    /// Build a `WRITE_STREAMS` payload for the current part.
    fn streams(completed_bytes: u64, compressed: u64) -> ffi::WimlibProgressInfo {
        ffi::WimlibProgressInfo {
            write_streams: ffi::WimlibProgressInfoWriteStreams {
                total_bytes: 50,
                total_streams: 2,
                completed_bytes,
                completed_streams: 1,
                num_threads: 1,
                compression_type: 1,
                total_parts: 1,
                completed_parts: 0,
                completed_compressed_bytes: compressed,
            },
        }
    }

    #[test]
    fn image_index_rejects_zero_all_images_and_overflow() {
        for bad in [0, u32::MAX, i32::MAX as u32 + 1] {
            let err = checked_image(bad).expect_err("invalid image must be refused");
            assert_eq!(
                err.code(),
                Some(ffi::WIMLIB_ERR_INVALID_IMAGE),
                "image {bad} must report INVALID_IMAGE, got {err}"
            );
        }
        assert_eq!(checked_image(1).expect("image 1 is valid"), 1);
        assert_eq!(
            checked_image(i32::MAX as u32).expect("max int is valid"),
            i32::MAX
        );
    }

    #[test]
    fn write_streams_advances_monotonic_whole_wim_progress() {
        let name = CString::new("split.swm").expect("fixture name must build");
        let mut samples: Vec<SplitProgress> = Vec::new();
        let mut ctx = SplitCtx {
            cb: &mut |sample: &SplitProgress| {
                samples.push(sample.clone());
                true
            },
            msg: SplitProgress::default(),
            part_base_bytes: 0,
            panic: None,
        };
        let ptr = (&mut ctx as *mut SplitCtx<'_>) as *mut c_void;
        // Part 1 begins with 100 whole-WIM bytes already copied.
        let begin = boundary(1000, 100, 1, &name);
        assert_eq!(
            unsafe { split_trampoline(ffi::WIMLIB_PROGRESS_MSG_SPLIT_BEGIN_PART, &begin, ptr) },
            ffi::WIMLIB_PROGRESS_STATUS_CONTINUE
        );
        // Per-part counts restart at zero and climb to 50.
        for (bytes, compressed) in [(0, 0), (25, 25), (50, 50)] {
            let ws = streams(bytes, compressed);
            assert_eq!(
                unsafe { split_trampoline(ffi::WIMLIB_PROGRESS_MSG_WRITE_STREAMS, &ws, ptr) },
                ffi::WIMLIB_PROGRESS_STATUS_CONTINUE
            );
        }
        let end = boundary(1000, 175, 1, &name);
        assert_eq!(
            unsafe { split_trampoline(ffi::WIMLIB_PROGRESS_MSG_SPLIT_END_PART, &end, ptr) },
            ffi::WIMLIB_PROGRESS_STATUS_CONTINUE
        );
        // Part 2 starts at the boundary total and reports 20 more.
        let begin2 = boundary(1000, 175, 2, &name);
        assert_eq!(
            unsafe { split_trampoline(ffi::WIMLIB_PROGRESS_MSG_SPLIT_BEGIN_PART, &begin2, ptr) },
            ffi::WIMLIB_PROGRESS_STATUS_CONTINUE
        );
        let ws = streams(20, 20);
        assert_eq!(
            unsafe { split_trampoline(ffi::WIMLIB_PROGRESS_MSG_WRITE_STREAMS, &ws, ptr) },
            ffi::WIMLIB_PROGRESS_STATUS_CONTINUE
        );
        // A future/invalid count is clamped at the whole-WIM total.
        let ws = streams(u64::MAX, u64::MAX);
        assert_eq!(
            unsafe { split_trampoline(ffi::WIMLIB_PROGRESS_MSG_WRITE_STREAMS, &ws, ptr) },
            ffi::WIMLIB_PROGRESS_STATUS_CONTINUE
        );

        let completed: Vec<u64> = samples.iter().map(|s| s.completed_bytes).collect();
        assert_eq!(completed, vec![100, 100, 125, 150, 175, 175, 195, 1000]);
        assert!(
            completed.windows(2).all(|pair| pair[0] <= pair[1]),
            "samples must be monotonic: {completed:?}"
        );
        assert!(samples.iter().all(|s| s.total_bytes == 1000));
        assert_eq!(samples[0].part_name.as_deref(), Some("split.swm"));
        assert_eq!(samples.last().expect("samples").part, 2);
    }

    #[test]
    fn write_streams_completed_bytes_is_used_when_compressed_is_zero() {
        let name = CString::new("split.swm").expect("fixture name must build");
        let mut samples: Vec<SplitProgress> = Vec::new();
        let mut ctx = SplitCtx {
            cb: &mut |sample: &SplitProgress| {
                samples.push(sample.clone());
                true
            },
            msg: SplitProgress::default(),
            part_base_bytes: 0,
            panic: None,
        };
        let ptr = (&mut ctx as *mut SplitCtx<'_>) as *mut c_void;
        let begin = boundary(500, 40, 1, &name);
        unsafe {
            split_trampoline(ffi::WIMLIB_PROGRESS_MSG_SPLIT_BEGIN_PART, &begin, ptr);
        }
        let ws = streams(12, 0);
        unsafe {
            split_trampoline(ffi::WIMLIB_PROGRESS_MSG_WRITE_STREAMS, &ws, ptr);
        }
        assert_eq!(samples.last().expect("sample").completed_bytes, 52);
    }

    #[test]
    fn write_streams_abort_stops_the_split() {
        let name = CString::new("split.swm").expect("fixture name must build");
        let mut seen = Vec::new();
        let mut ctx = SplitCtx {
            cb: &mut |sample: &SplitProgress| {
                seen.push(sample.completed_bytes);
                sample.completed_bytes < 125 // continue at the boundary, abort mid-part
            },
            msg: SplitProgress::default(),
            part_base_bytes: 0,
            panic: None,
        };
        let ptr = (&mut ctx as *mut SplitCtx<'_>) as *mut c_void;
        let begin = boundary(1000, 100, 1, &name);
        assert_eq!(
            unsafe { split_trampoline(ffi::WIMLIB_PROGRESS_MSG_SPLIT_BEGIN_PART, &begin, ptr) },
            ffi::WIMLIB_PROGRESS_STATUS_CONTINUE
        );
        let ws = streams(25, 25);
        assert_eq!(
            unsafe { split_trampoline(ffi::WIMLIB_PROGRESS_MSG_WRITE_STREAMS, &ws, ptr) },
            ffi::WIMLIB_PROGRESS_STATUS_ABORT,
            "a mid-part abort must reach wimlib: {seen:?}"
        );
        assert_eq!(seen, vec![100, 125]);
    }

    #[test]
    fn unknown_message_and_null_inputs_continue_without_callback() {
        let mut called = false;
        let mut ctx = SplitCtx {
            cb: &mut |_| {
                called = true;
                true
            },
            msg: SplitProgress::default(),
            part_base_bytes: 0,
            panic: None,
        };
        let ptr = (&mut ctx as *mut SplitCtx<'_>) as *mut c_void;
        let ws = streams(1, 1);
        assert_eq!(
            unsafe { split_trampoline(ffi::WIMLIB_PROGRESS_MSG_WRITE_METADATA_BEGIN, &ws, ptr) },
            ffi::WIMLIB_PROGRESS_STATUS_CONTINUE
        );
        assert_eq!(
            unsafe {
                split_trampoline(
                    ffi::WIMLIB_PROGRESS_MSG_WRITE_STREAMS,
                    std::ptr::null(),
                    ptr,
                )
            },
            ffi::WIMLIB_PROGRESS_STATUS_CONTINUE
        );
        assert_eq!(
            unsafe {
                split_trampoline(
                    ffi::WIMLIB_PROGRESS_MSG_WRITE_STREAMS,
                    &ws,
                    std::ptr::null_mut(),
                )
            },
            ffi::WIMLIB_PROGRESS_STATUS_CONTINUE
        );
        assert!(!called, "ignored messages must not call the callback");
    }

    #[test]
    fn write_streams_panic_is_stashed_for_the_facade() {
        let name = CString::new("split.swm").expect("fixture name must build");
        let mut calls = 0;
        let mut ctx = SplitCtx {
            cb: &mut |_| -> bool {
                calls += 1;
                if calls == 2 {
                    panic!("boom");
                }
                true
            },
            msg: SplitProgress::default(),
            part_base_bytes: 0,
            panic: None,
        };
        let ptr = (&mut ctx as *mut SplitCtx<'_>) as *mut c_void;
        let begin = boundary(1000, 10, 1, &name);
        unsafe {
            split_trampoline(ffi::WIMLIB_PROGRESS_MSG_SPLIT_BEGIN_PART, &begin, ptr);
        }
        let ws = streams(5, 5);
        assert_eq!(
            unsafe { split_trampoline(ffi::WIMLIB_PROGRESS_MSG_WRITE_STREAMS, &ws, ptr) },
            ffi::WIMLIB_PROGRESS_STATUS_ABORT
        );
        let payload = ctx.panic.expect("panic must be stashed");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"boom"));
    }
}
