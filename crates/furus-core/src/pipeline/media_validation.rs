//! The runtime UEFI media-validation pass (S40, slice 5 part a).
//!
//! Rufus 4.16's `UpdateMD5Sum` (upstream `src/hash.c`, decompiled
//! `0x140045a90`) runs after the copy, while the data partition is
//! still mounted: it keeps the media's `md5sum.txt` record true, and —
//! when the user asked for validation — installs the pinned
//! uefi-md5sum EFI loader (resources 601-607, see
//! [`Resource::uefi_md5sum_for_suffix`]) as the firmware fallback so
//! the stick verifies itself on every boot. This module is that pass
//! over the copied tree; the pure format layer it builds on is
//! [`crate::md5sum`].
//!
//! The pass runs when validation is enabled or the media ships a
//! record (`md5sum.txt` or `MD5SUMS`, resolved case-insensitively).
//! With validation off and no shipped record it does nothing.
//!
//! Loader install (validation on, per Rufus): the image-arch payload
//! is always installed at `efi/boot/boot<arch>.efi` — the previous
//! loader is renamed to `boot<arch>_original.efi` first (a rename
//! failure skips that loader, exactly as upstream does; a payload
//! write failure renames it back and fails the run). Any *other*
//! `boot<suffix>.efi` the media's `efi/boot` directory implies gets
//! its own payload the same way. A `_original` file already present
//! means a previous run applied this pass, so the loader is left alone
//! (idempotent rerun).
//!
//! The record: a fresh walk of the destination tree (symlinks skipped)
//! drives it — a file the shipped record covers keeps its shipped
//! digest, everything furus modified, everything the walk finds
//! missing from the record and every installed payload is hashed
//! fresh, streaming, with cancellation checked per chunk and progress
//! reported on the `"write"` step. The record renders sorted and is
//! written to `md5sum.txt` at the root (through the symlink-refusing
//! guard, like every write into the mounted tree).
//!
//! Known deviations from Rufus's own update pass, all deliberate:
//!
//! * **Sorted output** — Rufus rewrites its record in extraction
//!   order; furus renders deterministically in path order (the loader
//!   parses the whole file, order is irrelevant to it).
//! * **Fresh walk** — Rufus rewrites its existing record in place,
//!   keeping lines for files that may no longer exist; furus rebuilds
//!   the list from the tree, so entries for vanished files are dropped
//!   and a record that lists a path in a different case than the tree
//!   still matches (keys are compared case-insensitively).
//! * **`MD5SUMS` acceptance** — Rufus reads only `md5sum.txt`; a
//!   media shipping the Debian-style `MD5SUMS` spelling gets the same
//!   treatment. The rendered record is always written to
//!   `md5sum.txt`; a shipped `MD5SUMS` is left untouched beside it
//!   (its bytes never change, so its own entry stays true).
//! * **Over-size record** — a shipped record above
//!   [`MAX_RECORD_BYTES`] makes the whole pass a no-op with a warning,
//!   as upstream's `if (md5_size > 64 * MB) return;` does; furus says
//!   so out loud instead of returning silently.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;
use std::time::Instant;

use crate::boot::Payload;
use crate::boot::Resource;
use crate::error::CoreError;
use crate::error::Result;
use crate::md5sum::MAX_RECORD_BYTES;
use crate::md5sum::Md5Entry;
use crate::md5sum::md5_file_digest;
use crate::md5sum::parse_md5sum;
use crate::md5sum::render_md5sum;
use crate::pipeline::event::Event;
use crate::pipeline::event::Reporter;
use crate::pipeline::write::RateEma;
use crate::pipeline::write::emit_progress_to;
use crate::text::device_text;
use crate::windows::arch::WindowsArch;
use crate::windows::safe_paths::find_case_insensitive;
use crate::windows::safe_paths::refuse_symlink_chain;

/// The record file names, in the order they are probed. `md5sum.txt`
/// is what Rufus writes; `MD5SUMS` is the Debian-style spelling a
/// shipped ISO may use.
const RECORD_NAMES: [&str; 2] = ["md5sum.txt", "MD5SUMS"];

/// The file this pass writes. Excluded from the record itself: its
/// bytes change as it is written, so an entry for it would be a lie.
const RECORD_NAME: &str = "md5sum.txt";

/// The `efi/boot` directory of the fallback loaders, probed
/// case-insensitively like every mixed-case path of a Windows media.
const EFI_BOOT: &str = "efi/boot";

/// The shipped-record lookup outcome.
enum ShippedRecord {
    /// No record file at the root.
    Absent,
    /// A record file exists but is above [`MAX_RECORD_BYTES`]: the
    /// whole pass no-ops, as upstream's size cap does.
    TooLarge,
    /// The record's entries (sizes 0; the walk fills them in).
    Found(Vec<Md5Entry>),
}

/// One installed loader: the payload landed at `dest` and the media's
/// previous loader content moved to `original` (both relative to the
/// media root, `/` separators, the walk's own spelling).
struct Installed {
    dest: String,
    original: String,
}

/// Run the media-validation pass over the copied media at `root`.
///
/// * `arch` — the image architecture detected from its EFI loader;
///   its payload is always installed when validation is on, even if
///   the media has no fallback loader of its own.
/// * `enabled` — the plan's `runtime_validation` choice. With it off
///   the pass only keeps an already-shipped record true (no header,
///   no loader install) and does nothing when there is none.
/// * `modified` — media-relative paths furus rewrote after the copy
///   (the answer file, the `_EX` loader, the setup wrapper). Their
///   digests are always computed fresh.
/// * `payloads` — the payload seam: production passes
///   [`crate::boot::load`], tests inject a directory loader.
/// * `reporter` / `cancelled` — the run's event sink and probe;
///   hashing reports progress on the `"write"` step and refuses bare
///   [`Cancelled`](CoreError::Cancelled) between chunks.
pub(crate) fn apply(
    root: &Path,
    arch: Option<WindowsArch>,
    enabled: bool,
    modified: &[String],
    payloads: &dyn Fn(Resource) -> Result<Payload>,
    reporter: &mut dyn Reporter,
    cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    // The shipped record decides whether the pass runs at all.
    let shipped = match find_record(root, reporter)? {
        ShippedRecord::TooLarge => return Ok(()),
        ShippedRecord::Absent if !enabled => return Ok(()),
        ShippedRecord::Absent => Vec::new(),
        ShippedRecord::Found(entries) => entries,
    };

    // The loader install happens only when validation is on (Rufus
    // keeps a shipped record true even without it, but never replaces
    // the fallback loaders of an unvalidated media).
    let installed = if enabled {
        install_loaders(root, arch, payloads, reporter)?
    } else {
        Vec::new()
    };

    // A shipped line naming a loader we just moved now describes the
    // `_original` file (whose bytes are still the ones the digest
    // covers); the payload that took the loader's place is hashed
    // fresh. Same for everything the customization step touched.
    let mut shipped = shipped;
    let mut fresh: BTreeSet<String> = modified
        .iter()
        .map(|path| path.to_ascii_lowercase())
        .collect();
    for install in &installed {
        let dest = install.dest.to_ascii_lowercase();
        for entry in &mut shipped {
            if entry.path.to_ascii_lowercase() == dest {
                entry.path = install.original.clone();
            }
        }
        fresh.insert(dest);
    }

    // A fresh walk of the destination tree is the source of truth for
    // which paths the record lists.
    let walked = walk_tree(root)?;
    let shipped: BTreeMap<String, [u8; 16]> = shipped
        .into_iter()
        .map(|entry| (entry.path.to_ascii_lowercase(), entry.digest))
        .collect();
    // Progress accounting: only the bytes actually hashed.
    let work: u64 = walked
        .iter()
        .filter(|file| needs_hash(file, &fresh, &shipped))
        .map(|file| file.size)
        .sum();

    let mut entries = Vec::new();
    let mut done = 0u64;
    let mut hashed = false;
    let ema = RateEma::new();
    let mut last_emit = Instant::now();
    for file in &walked {
        let key = file.rel.to_ascii_lowercase();
        if key == RECORD_NAME {
            continue;
        }
        if !fresh.contains(&key)
            && let Some(&digest) = shipped.get(&key)
        {
            entries.push(Md5Entry {
                path: file.rel.clone(),
                size: file.size,
                digest,
            });
            continue;
        }
        let (digest, size) = md5_file_digest(&file.path, cancelled)?;
        hashed = true;
        done += size;
        emit_progress_to(
            reporter,
            "write",
            done,
            Some(work),
            &ema,
            &mut last_emit,
            done >= work,
        );
        entries.push(Md5Entry {
            path: file.rel.clone(),
            size,
            digest,
        });
    }
    // When every file reused a shipped digest the loop above never
    // reported; emit the one final line so the surface still sees the
    // step's progress close out.
    if !hashed {
        emit_progress_to(
            reporter,
            "write",
            done,
            Some(work),
            &ema,
            &mut last_emit,
            true,
        );
    }

    // Render deterministically and write through the same
    // symlink-refusing guard every write into the mount uses.
    let text = render_md5sum(&entries);
    let record = root.join(RECORD_NAME);
    refuse_symlink_chain(root, &record, "write", "the md5sum.txt record")?;
    std::fs::write(&record, text.as_bytes()).map_err(|source| CoreError::io(&record, source))?;
    reporter.event(Event::Message {
        level: "info",
        text: format!(
            "media validation: wrote {RECORD_NAME} with {} entries ({done} bytes hashed)",
            entries.len()
        ),
    });
    Ok(())
}

/// Would `file` be hashed fresh, rather than reuse a shipped digest?
fn needs_hash(
    file: &WalkedFile,
    fresh: &BTreeSet<String>,
    shipped: &BTreeMap<String, [u8; 16]>,
) -> bool {
    let key = file.rel.to_ascii_lowercase();
    if key == RECORD_NAME {
        return false;
    }
    fresh.contains(&key) || !shipped.contains_key(&key)
}

/// A file of the copied media, found by the fresh walk.
struct WalkedFile {
    /// Path relative to the media root, `/` separators, the on-disk
    /// spelling.
    rel: String,
    /// The full path to read for hashing.
    path: PathBuf,
    /// Byte size (also the record's `md5sum_totalbytes` input).
    size: u64,
}

/// Walk the copied tree with an explicit stack (no recursion, so a
/// deep tree cannot overflow), skipping symlinks entirely: a symlinked
/// directory is never descended, a symlinked file never listed — the
/// record describes only bytes the copy itself placed.
fn walk_tree(root: &Path) -> Result<Vec<WalkedFile>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let listing = std::fs::read_dir(&dir).map_err(|source| CoreError::io(&dir, source))?;
        for entry in listing {
            let entry = entry.map_err(|source| CoreError::io(&dir, source))?;
            let path = entry.path();
            // `symlink_metadata` never follows the leaf: a symlink
            // (file or directory) is skipped, never followed.
            let meta =
                std::fs::symlink_metadata(&path).map_err(|source| CoreError::io(&path, source))?;
            if meta.is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                files.push(WalkedFile {
                    rel: rel_string(root, &path),
                    path,
                    size: meta.len(),
                });
            }
        }
    }
    Ok(files)
}

/// Find the media's shipped record, probed case-insensitively through
/// [`find_case_insensitive`] (which refuses a symlinked component — a
/// record behind a link is a refusal, not a read). A record above
/// [`MAX_RECORD_BYTES`] no-ops the pass with a warning, as upstream's
/// size cap does — checked on the metadata before the read and
/// re-checked on the bounded read's actual length, so a record that
/// grows past the cap mid-read is still refused.
fn find_record(root: &Path, reporter: &mut dyn Reporter) -> Result<ShippedRecord> {
    for name in RECORD_NAMES {
        let path = find_case_insensitive(root, name)?;
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(CoreError::io(&path, error)),
        };
        if !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_RECORD_BYTES {
            warn_record_too_large(name, meta.len(), reporter);
            return Ok(ShippedRecord::TooLarge);
        }
        // Bounded read: `take` caps the read at cap + 1 bytes, so a
        // file that grew past the cap between the metadata check and
        // the read can never pull more than that into memory, and a
        // full cap + 1 means it is over the cap.
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .map_err(|source| CoreError::io(&path, source))?
            .take(MAX_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|source| CoreError::io(&path, source))?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            warn_record_too_large(name, bytes.len() as u64, reporter);
            return Ok(ShippedRecord::TooLarge);
        }
        // Lossy UTF-8: the loader reads bytes, and a foreign record
        // with a stray non-UTF-8 byte must not fail the media.
        return Ok(ShippedRecord::Found(parse_md5sum(
            &String::from_utf8_lossy(&bytes),
        )));
    }
    Ok(ShippedRecord::Absent)
}

/// The over-cap warning shared by [`find_record`]'s metadata pre-check
/// and its post-read re-check.
fn warn_record_too_large(name: &str, len: u64, reporter: &mut dyn Reporter) {
    reporter.event(Event::Message {
        level: "warn",
        text: format!(
            "media validation: {name} is {len} bytes, above the {MAX_RECORD_BYTES} byte cap; the pass is skipped"
        ),
    });
}

/// Install the uefi-md5sum loaders: the image-arch payload always,
/// plus every other `boot<suffix>.efi` the media's `efi/boot` implies.
/// Returns what changed, so the caller can rewrite the record and hash
/// the new bytes fresh.
fn install_loaders(
    root: &Path,
    arch: Option<WindowsArch>,
    payloads: &dyn Fn(Resource) -> Result<Payload>,
    reporter: &mut dyn Reporter,
) -> Result<Vec<Installed>> {
    let boot = find_case_insensitive(root, EFI_BOOT)?;
    if !boot.is_dir() {
        // A Windows media always carries `efi/boot`; a tree without
        // one only gets the directory when the image-arch payload has
        // somewhere to live. The other arches install over existing
        // loaders only, so without a directory there is nothing to do.
        if arch.is_none() {
            return Ok(Vec::new());
        };
        refuse_symlink_chain(root, &boot, "write", "the efi/boot directory")?;
        std::fs::create_dir_all(&boot).map_err(|source| CoreError::io(&boot, source))?;
    }

    // Targets: the image arch first, then the media's own loaders.
    let mut targets: Vec<(&'static str, Resource)> = Vec::new();
    if let Some(arch) = arch
        && let Some(suffix) = Resource::uefi_md5sum_for_arch(arch).uefi_md5sum_suffix()
    {
        targets.push((suffix, Resource::uefi_md5sum_for_arch(arch)));
    }
    let listing = std::fs::read_dir(&boot).map_err(|source| CoreError::io(&boot, source))?;
    for entry in listing {
        let entry = entry.map_err(|source| CoreError::io(&boot, source))?;
        let meta = std::fs::symlink_metadata(entry.path())
            .map_err(|source| CoreError::io(entry.path(), source))?;
        if meta.is_symlink() || !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let Some(stem) = name.strip_prefix("boot") else {
            continue;
        };
        let Some(suffix) = stem.strip_suffix(".efi") else {
            continue;
        };
        let Some(resource) = Resource::uefi_md5sum_for_suffix(suffix) else {
            continue;
        };
        if targets.iter().any(|(_, known)| *known == resource) {
            continue;
        }
        let Some(canonical) = resource.uefi_md5sum_suffix() else {
            continue;
        };
        targets.push((canonical, resource));
    }

    let mut installed = Vec::new();
    for (suffix, resource) in targets {
        if let Some(one) = install_one(root, &boot, suffix, resource, payloads, reporter)? {
            installed.push(one);
        }
    }
    Ok(installed)
}

/// Install one uefi-md5sum payload: rename the media's existing
/// `boot<suffix>.efi` to `boot<suffix>_original.efi` (skipping the
/// loader on a rename failure, as upstream does), write the pinned
/// bytes at the original path (rolling the rename back when the write
/// fails), and report the pair. `Ok(None)` — nothing was installed —
/// covers the idempotent rerun (`_original` already there), a skipped
/// rename and a non-image-arch suffix with no media loader.
fn install_one(
    root: &Path,
    boot: &Path,
    suffix: &'static str,
    resource: Resource,
    payloads: &dyn Fn(Resource) -> Result<Payload>,
    reporter: &mut dyn Reporter,
) -> Result<Option<Installed>> {
    let original = find_case_insensitive(boot, &format!("boot{suffix}_original.efi"))?;
    if std::fs::symlink_metadata(&original).is_ok() {
        // A previous run already moved the media's loader aside;
        // renaming again would layer the payload over the copy of the
        // original and lose it.
        return Ok(None);
    }
    // Load the payload before touching the tree: a corrupt asset
    // refuses while the media is still untouched.
    let payload = payloads(resource)?;
    let loader = find_case_insensitive(boot, &format!("boot{suffix}.efi"))?;
    let mut renamed = false;
    match std::fs::symlink_metadata(&loader) {
        Ok(meta) if meta.is_file() => {
            refuse_symlink_chain(root, &original, "write", "the _original loader")?;
            if let Err(error) = std::fs::rename(&loader, &original) {
                // Rufus: `if (!MoveFileEx(...)) continue;` — a loader
                // that cannot move is left exactly where it was, and
                // gets no payload.
                reporter.event(Event::Message {
                    level: "warn",
                    text: format!(
                        "media validation: could not rename {} to its _original name ({error}); skipping this loader",
                        device_text(&rel_string(root, &loader))
                    ),
                });
                return Ok(None);
            }
            renamed = true;
        }
        Ok(_) => {
            reporter.event(Event::Message {
                level: "warn",
                text: format!(
                    "media validation: {} is not a regular file; skipping this loader",
                    device_text(&rel_string(root, &loader))
                ),
            });
            return Ok(None);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Only the image-arch target reaches here with a write to
            // follow (the caller prunes the others); the payload
            // creates the fallback loader the media never had.
        }
        Err(error) => return Err(CoreError::io(&loader, error)),
    }
    refuse_symlink_chain(
        root,
        &loader,
        "write",
        &format!("the boot{suffix}.efi loader"),
    )?;
    if let Err(error) = std::fs::write(&loader, payload.bytes()) {
        // Roll the rename back, so the media keeps its own loader
        // instead of a half-installed validation pair; the write error
        // is the one that fails the run.
        if renamed {
            let moved_back = std::fs::rename(&original, &loader);
            if let Err(rollback) = moved_back {
                reporter.event(Event::Message {
                    level: "warn",
                    text: format!(
                        "media validation: renaming the original loader back failed too ({rollback})"
                    ),
                });
            }
        }
        return Err(CoreError::io(&loader, error));
    }
    reporter.event(Event::Message {
        level: "info",
        text: format!(
            "media validation: installed {} as efi/boot/boot{suffix}.efi (the media's loader kept as boot{suffix}_original.efi)",
            resource.label()
        ),
    });
    Ok(Some(Installed {
        dest: rel_string(root, &loader),
        original: rel_string(root, &original),
    }))
}

/// `path` relative to `root` as a `/`-separated string; a path outside
/// `root` (never produced by this module) degrades to the full path.
fn rel_string(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::md5sum::TOTALBYTES_HEADER;
    use crate::md5sum::md5_digest;
    use crate::pipeline::event::VecReporter;

    /// `assets/resources/` next to the workspace root, exactly as the
    /// boot anti-drift tests resolve it, so the payload seam runs the
    /// real pinned bytes (size + SHA-256 verified) like production.
    fn resources_dir() -> PathBuf {
        PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../assets/resources"
        ))
    }

    /// The test payload seam: the same pinned payloads production
    /// loads, from the asset directory instead of resolution.
    fn dir_payloads(resource: Resource) -> Result<Payload> {
        crate::boot::load_from(&resources_dir(), resource)
    }

    /// Write `bytes` to `path`, creating parent directories.
    fn write_file(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().expect("a path with a parent"))
            .expect("parent directories create");
        std::fs::write(path, bytes).expect("the file writes");
    }

    /// Read a file as bytes, failing the test when absent.
    fn read_file(path: &Path) -> Vec<u8> {
        std::fs::read(path).expect("the file reads")
    }

    /// The record at the media root, parsed tolerantly like the loader.
    fn record_entries(root: &Path) -> Vec<Md5Entry> {
        let text = std::fs::read_to_string(root.join(RECORD_NAME)).expect("the record reads");
        parse_md5sum(&text)
    }

    #[test]
    fn validation_on_installs_loader_and_writes_the_record() {
        let scratch = tempfile::tempdir().expect("scratch creates");
        let root = scratch.path();
        let loader_bytes = b"the media's own fallback loader";
        write_file(&root.join("efi/boot/bootx64.efi"), loader_bytes);
        write_file(&root.join("sources/install.wim"), b"windows image bytes");

        let mut reporter = VecReporter::new();
        apply(
            root,
            Some(WindowsArch::Amd64),
            true,
            &[],
            &dir_payloads,
            &mut reporter,
            &|| false,
        )
        .expect("the pass runs");

        // The payload took the loader's place, the media's own loader
        // is preserved under the `_original` name.
        let payload = dir_payloads(Resource::UefiMd5sumX64).expect("the pinned payload loads");
        assert_eq!(
            read_file(&root.join("efi/boot/bootx64.efi")),
            payload.bytes(),
            "the uefi-md5sum payload sits at the fallback loader's path"
        );
        assert_eq!(
            read_file(&root.join("efi/boot/bootx64_original.efi")),
            loader_bytes,
            "the media's loader is kept as the _original file"
        );

        // The record lists the whole tree (loader, original, media
        // files), each with the right digest.
        let entries = record_entries(root);
        assert_eq!(entries.len(), 3, "loader + original + media file");
        for path in ["efi/boot/bootx64.efi", "efi/boot/bootx64_original.efi"] {
            assert_eq!(
                entries.iter().filter(|entry| entry.path == path).count(),
                1,
                "{path} appears exactly once"
            );
        }
        let installed = entries
            .iter()
            .find(|entry| entry.path == "efi/boot/bootx64.efi")
            .expect("the loader entry exists");
        assert_eq!(installed.digest, md5_digest(payload.bytes()));
        let original = entries
            .iter()
            .find(|entry| entry.path == "efi/boot/bootx64_original.efi")
            .expect("the original entry exists");
        assert_eq!(original.digest, md5_digest(loader_bytes));
    }

    #[test]
    fn validation_off_without_shipped_record_leaves_the_tree_alone() {
        let scratch = tempfile::tempdir().expect("scratch creates");
        let root = scratch.path();
        let loader_bytes = b"the media's own fallback loader";
        write_file(&root.join("efi/boot/bootx64.efi"), loader_bytes);
        write_file(&root.join("sources/install.wim"), b"windows image bytes");

        let mut reporter = VecReporter::new();
        apply(
            root,
            Some(WindowsArch::Amd64),
            false,
            &[],
            &dir_payloads,
            &mut reporter,
            &|| false,
        )
        .expect("the pass no-ops");

        assert!(
            !root.join(RECORD_NAME).exists(),
            "no record is written when nothing ships one"
        );
        assert_eq!(
            read_file(&root.join("efi/boot/bootx64.efi")),
            loader_bytes,
            "the media's loader is untouched"
        );
        assert!(
            !root.join("efi/boot/bootx64_original.efi").exists(),
            "no loader is installed and nothing is renamed"
        );
    }

    #[test]
    fn shipped_record_is_tolerated_and_its_valid_entries_kept() {
        let scratch = tempfile::tempdir().expect("scratch creates");
        let root = scratch.path();
        let file_bytes = b"the shipped file furus never touched";
        write_file(&root.join("sources/file1.txt"), file_bytes);
        write_file(&root.join("efi/boot/bootx64.efi"), b"the media loader");
        // A shipped record in the Rufus layout with CRLF endings, a
        // comment, and two garbage lines (one non-hex, one no path).
        let shipped = format!(
            "# md5sum_totalbytes = 0x0\r\n{}  ./sources/file1.txt\r\nnot a digest line\r\n{}  \r\n",
            hex(&md5_digest(file_bytes)),
            "0123456789abcdef0123456789abcdef"
        );
        write_file(&root.join(RECORD_NAME), shipped.as_bytes());

        let mut reporter = VecReporter::new();
        // Validation off: the record is kept true, no loader install.
        apply(
            root,
            Some(WindowsArch::Amd64),
            false,
            &[],
            &dir_payloads,
            &mut reporter,
            &|| false,
        )
        .expect("the pass runs");

        assert_eq!(
            read_file(&root.join("efi/boot/bootx64.efi")),
            b"the media loader",
            "no loader is installed without validation"
        );
        assert!(!root.join("efi/boot/bootx64_original.efi").exists());
        let entries = record_entries(root);
        // The unchanged file keeps its shipped digest; the loader (not
        // in the shipped record) is hashed fresh; garbage and comments
        // are gone.
        assert_eq!(entries.len(), 2, "file1 + loader, nothing else");
        let kept = entries
            .iter()
            .find(|entry| entry.path == "sources/file1.txt")
            .expect("the shipped entry survives");
        assert_eq!(kept.digest, md5_digest(file_bytes));
        assert!(
            entries
                .iter()
                .any(|entry| entry.path == "efi/boot/bootx64.efi")
        );
    }

    #[test]
    fn rerun_is_idempotent_and_lists_the_loader_once() {
        let scratch = tempfile::tempdir().expect("scratch creates");
        let root = scratch.path();
        let loader_bytes = b"the media's own fallback loader";
        write_file(&root.join("efi/boot/bootx64.efi"), loader_bytes);

        let mut reporter = VecReporter::new();
        apply(
            root,
            Some(WindowsArch::Amd64),
            true,
            &[],
            &dir_payloads,
            &mut reporter,
            &|| false,
        )
        .expect("the first pass runs");
        apply(
            root,
            Some(WindowsArch::Amd64),
            true,
            &[],
            &dir_payloads,
            &mut reporter,
            &|| false,
        )
        .expect("the rerun also runs");

        // The second pass must not rename again: the `_original` file
        // still holds the media's bytes (a second rename would have
        // layered the payload over it and lost them).
        let payload = dir_payloads(Resource::UefiMd5sumX64).expect("the pinned payload loads");
        assert_eq!(
            read_file(&root.join("efi/boot/bootx64_original.efi")),
            loader_bytes,
            "the original bytes survive the rerun"
        );
        assert_eq!(
            read_file(&root.join("efi/boot/bootx64.efi")),
            payload.bytes(),
            "the payload is still in place"
        );
        let entries = record_entries(root);
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.path == "efi/boot/bootx64.efi")
                .count(),
            1,
            "the loader is listed exactly once after the rerun"
        );
        assert_eq!(entries.len(), 2, "loader + original, no duplicates");
    }

    #[test]
    fn shipped_escape_entry_never_touches_outside_the_root() {
        let scratch = tempfile::tempdir().expect("scratch creates");
        let root = scratch.path();
        write_file(&root.join("sources/file1.txt"), b"a media file");
        // The path `../escape` would resolve to the scratch parent;
        // plant a marker there whose bytes must never move or change.
        let escape = scratch
            .path()
            .parent()
            .expect("the scratch parent")
            .join("escape");
        let escape_bytes = b"outside the media, never touched";
        write_file(&escape, escape_bytes);
        let shipped = format!(
            "{}  ../escape\n{}  ./sources/file1.txt\n",
            hex(&md5_digest(escape_bytes)),
            hex(&md5_digest(b"a media file"))
        );
        write_file(&root.join(RECORD_NAME), shipped.as_bytes());

        let mut reporter = VecReporter::new();
        apply(
            root,
            None,
            false,
            &[],
            &dir_payloads,
            &mut reporter,
            &|| false,
        )
        .expect("the pass runs");

        assert_eq!(
            read_file(&escape),
            escape_bytes,
            "the outside file is neither read nor rewritten"
        );
        assert!(
            !root.join("escape").exists(),
            "no escape file is created inside the root either"
        );
        let entries = record_entries(root);
        assert!(
            !entries.iter().any(|entry| entry.path.contains("escape")),
            "the `..` entry is rejected, not honoured: {entries:?}"
        );
        assert_eq!(entries.len(), 1, "only the in-root file is listed");
    }

    #[test]
    fn header_matches_the_summed_sizes_and_is_absent_for_an_empty_tree() {
        let scratch = tempfile::tempdir().expect("scratch creates");
        let root = scratch.path();
        write_file(&root.join("efi/boot/bootx64.efi"), b"the media loader");
        write_file(&root.join("sources/install.wim"), b"windows image bytes");

        let mut reporter = VecReporter::new();
        apply(
            root,
            Some(WindowsArch::Amd64),
            true,
            &[],
            &dir_payloads,
            &mut reporter,
            &|| false,
        )
        .expect("the pass runs");

        let text = std::fs::read_to_string(root.join(RECORD_NAME)).expect("the record reads");
        let header_line = text
            .lines()
            .find(|line| line.starts_with(TOTALBYTES_HEADER))
            .expect("the header is present for a non-empty tree");
        let total: u64 = u64::from_str_radix(
            header_line
                .strip_prefix(TOTALBYTES_HEADER)
                .expect("the prefix was just matched"),
            16,
        )
        .expect("the header value is hexadecimal");
        let entries = record_entries(root);
        // The parsed record carries no sizes (the format doesn't);
        // the header must instead total the real sizes of the files
        // the entries name.
        let summed: u64 = entries
            .iter()
            .map(|entry| {
                std::fs::metadata(root.join(&entry.path))
                    .expect("each entry names a real file")
                    .len()
            })
            .sum();
        assert_eq!(total, summed, "the header totals the listed sizes");
        assert!(summed > 0, "the tree has real bytes to account for");

        // An empty tree (no efi/boot for a payload to land in, no
        // image arch) still writes its record — with no header.
        let empty = tempfile::tempdir().expect("scratch creates");
        let mut reporter = VecReporter::new();
        apply(
            empty.path(),
            None,
            true,
            &[],
            &dir_payloads,
            &mut reporter,
            &|| false,
        )
        .expect("the pass runs");
        let text = std::fs::read_to_string(empty.path().join(RECORD_NAME)).expect("it reads");
        assert!(
            !text.lines().any(|line| line.starts_with(TOTALBYTES_HEADER)),
            "the header is omitted when the total is zero: {text:?}"
        );
        assert!(record_entries(empty.path()).is_empty());
    }

    /// Lowercase hex of a digest, as the record spells digests.
    fn hex(digest: &[u8; 16]) -> String {
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
