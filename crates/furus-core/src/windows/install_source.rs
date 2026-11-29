//! Windows To Go edition-payload resolution (S40, Rufus 4.16 parity).
//!
//! The plan's image may be a standalone WIM/ESD *or* an image volume
//! (an ISO9660/UDF ISO, a raw UDF volume) whose edition payload —
//! `sources/install.wim`, `sources/install.esd` or the split set
//! `sources/install.swm` + `installN.swm` — has to be found before
//! wimlib can apply an edition. wimlib opens a *host path*, so the
//! volume case is materialised: the payload is streamed out of the
//! image tree into a private scratch directory
//! ([`ScratchDir`](super::scratch::ScratchDir)) and the apply opens the
//! extracted file. The guard lives in the returned
//! [`WindowsWimSource`], so the scratch tree is removed exactly when
//! the caller is done with it (success, error or cancellation) and
//! never before the apply has finished.
//!
//! The payload search reuses the classification's own marker lists
//! ([`INSTALL_WIM_PATHS`](crate::report::INSTALL_WIM_PATHS) and
//! friends) instead of inventing a second set of paths, so the
//! detection and the apply always agree on where the payload lives.
//! Names match ASCII-case-insensitively, directories and symlinks are
//! never descended into or followed, and the preference order is the
//! documented one: plain WIM, then ESD, then the SWM set (opening the
//! first part makes wimlib discover its siblings in the same
//! directory; a missing numbered part is refused by name).
//!
//! Before any byte moves, the free space on the scratch filesystem is
//! checked against the payload size (a short filesystem refuses rather
//! than failing halfway); the stream copies in
//! [`CHUNK`](crate::pipeline::write::CHUNK)-sized pieces with the write
//! step's progress cadence ([`Event::Progress`] under the running
//! `"bootloader"` step) and checks cancellation every chunk, so a
//! cancelled copy yields [`CoreError::Cancelled`].

use std::io::Write as _;
use std::path::Path;
use std::path::PathBuf;
use std::time::Instant;

use furus_proto::ImageKind;
use furus_proto::ImageRef;

use crate::copy::Source;
use crate::copy::open_image_source;
use crate::error::CoreError;
use crate::error::Result;
use crate::pipeline::event::Reporter;
use crate::pipeline::write::CHUNK;
use crate::pipeline::write::RateEma;
use crate::pipeline::write::emit_progress_to;
use crate::report::INSTALL_ESD_PATHS;
use crate::report::INSTALL_SWM_PATHS;
use crate::report::INSTALL_WIM_PATHS;
use crate::windows::scratch::ScratchDir;
use crate::windows::scratch::free_bytes;
use crate::windows::wim;

/// The resolved edition payload: a host path wimlib can open, plus the
/// scratch guard that keeps the materialised tree alive for as long as
/// this value does. A standalone WIM needs no scratch tree (`scratch`
/// stays `None` and `path` is the plan image's own path).
pub(crate) struct WindowsWimSource {
    path: PathBuf,
    _scratch: Option<ScratchDir>,
}

impl WindowsWimSource {
    /// The WIM file to open: the extracted first part (or single
    /// payload) in the scratch tree, or the plan image's own path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl std::fmt::Debug for WindowsWimSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Only the path (the stable, log-safe half) shows in debug
        // output; the scratch guard is an RAII detail.
        formatter
            .debug_struct("WindowsWimSource")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Resolve the edition payload for the plan image: direct open for a
/// standalone WIM/ESD file, search-and-extract for an image volume.
pub(crate) fn resolve_wim(
    image: &ImageRef,
    reporter: &mut dyn Reporter,
    cancelled: &dyn Fn() -> bool,
) -> Result<WindowsWimSource> {
    if cancelled() {
        return Err(CoreError::Cancelled);
    }
    let path = Path::new(&image.path);
    if image.kind != ImageKind::Iso && path.is_file() {
        // A standalone WIM/ESD: the old direct-open behaviour, no temp
        // copy — wimlib reads the plan image itself.
        return Ok(WindowsWimSource {
            path: path.to_path_buf(),
            _scratch: None,
        });
    }
    let source = open_image_source(path, &image.kind, "windows")?;
    let Some(payload) = locate_payload(source.as_ref())? else {
        return Err(CoreError::invalid(format!(
            "windows could not find an edition payload in the image: looked for {} (root, x64 and x86 trees): refusing",
            candidate_names()
        )));
    };
    extract_payload(source.as_ref(), &payload, reporter, cancelled)
}

/// Pick the 1-based image index to apply: the plan's explicit choice
/// wins, then the WIM's own boot index, then 1. Both `0` and anything
/// past `image_count` refuse naming the requested index and the count.
pub(crate) fn resolve_image_index(requested: Option<u32>, info: &wim::Info) -> Result<u32> {
    let index = match requested {
        Some(index) => index,
        None => {
            if info.boot_index != 0 {
                info.boot_index
            } else {
                1
            }
        }
    };
    if index == 0 {
        return Err(CoreError::invalid(format!(
            "windows image index 0 is out of range: indices start at 1 and the WIM holds {} image(s): refusing",
            info.image_count
        )));
    }
    if index > info.image_count {
        return Err(CoreError::invalid(format!(
            "windows image index {index} is out of range: the WIM holds {} image(s): refusing",
            info.image_count
        )));
    }
    Ok(index)
}

/// One payload hit: where the bytes live in the image tree, how big the
/// whole payload is, and every part in part order.
struct Payload {
    /// Path from the root to the first part, name bytes as stored.
    path: Vec<Vec<u8>>,
    /// Total bytes across every part.
    size: u64,
    /// Every part in part order: (stored name, size). One entry for a
    /// plain WIM/ESD, the split set for an SWM payload.
    parts: Vec<(Vec<u8>, u64)>,
}

/// Which extraction name each part gets in the scratch tree.
enum PayloadKind {
    Wim,
    Esd,
    Swm,
}

/// The ASCII name part `index` (0-based) is extracted as: canonical
/// lowercase, so wimlib's sibling discovery for a split set works
/// whatever case the image stored.
fn part_file_name(kind: &PayloadKind, index: usize) -> String {
    match kind {
        PayloadKind::Wim => "install.wim".to_string(),
        PayloadKind::Esd => "install.esd".to_string(),
        PayloadKind::Swm => {
            if index == 0 {
                "install.swm".to_string()
            } else {
                format!("install{}.swm", index + 1)
            }
        }
    }
}

/// The candidate paths a "nothing found" refusal lists, from the same
/// marker lists the search walked (`"/x64/sources/install.wim"` reads
/// as `"sources/install.wim"`: the classification markers lead with
/// the tree, the refusal names the payload paths a reader looks for).
fn candidate_names() -> String {
    [INSTALL_WIM_PATHS, INSTALL_ESD_PATHS, INSTALL_SWM_PATHS]
        .into_iter()
        .flatten()
        .map(|marker| {
            let trimmed = marker.trim_start_matches('/');
            trimmed.split_once('/').map_or(trimmed, |(_, rest)| rest)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Walk one classification marker through the tree, ASCII-case-
/// insensitively. Directory components must be directories and never
/// symlinks; the final component must be a plain file (a symlinked
/// payload is not ours to read). Returns the full name-byte path plus
/// the file size, or `None` when the marker does not resolve.
fn walk_marker(source: &dyn Source, marker: &str) -> Result<Option<(Vec<Vec<u8>>, u64)>> {
    let components: Vec<&[u8]> = marker
        .split('/')
        .filter(|part| !part.is_empty())
        .map(|part| part.as_bytes())
        .collect();
    let Some((file, directories)) = components.split_last() else {
        return Ok(None);
    };
    let mut path: Vec<Vec<u8>> = Vec::new();
    for &component in directories {
        let children = source.child_entries(&path)?;
        let Some(entry) = children.iter().find(|entry| {
            entry.is_dir && !entry.is_symlink() && entry.name.eq_ignore_ascii_case(component)
        }) else {
            return Ok(None);
        };
        path.push(entry.name.clone());
    }
    let children = source.child_entries(&path)?;
    let Some(entry) = children.into_iter().find(|entry| {
        !entry.is_dir && !entry.is_symlink() && entry.name.eq_ignore_ascii_case(file)
    }) else {
        return Ok(None);
    };
    let size = entry.size;
    path.push(entry.name);
    Ok(Some((path, size)))
}

/// Find the edition payload in preference order: plain WIM, then ESD,
/// then the split SWM set (first part via the marker list, then every
/// numbered sibling in the same directory, contiguous, or the refusal
/// names the first missing part).
fn locate_payload(source: &dyn Source) -> Result<Option<Payload>> {
    for list in [INSTALL_WIM_PATHS, INSTALL_ESD_PATHS] {
        for marker in list {
            if let Some((path, size)) = walk_marker(source, marker)? {
                let name = path.last().cloned().unwrap_or_default();
                return Ok(Some(Payload {
                    path,
                    size,
                    parts: vec![(name, size)],
                }));
            }
        }
    }
    for marker in INSTALL_SWM_PATHS {
        let Some((path, size)) = walk_marker(source, marker)? else {
            continue;
        };
        let dir = path[..path.len() - 1].to_vec();
        let children = source.child_entries(&dir)?;
        // Numbered siblings: `installN.swm` for N >= 2, case variants
        // folded, digits only between the stem and the extension.
        let mut numbered: Vec<(u32, Vec<u8>, u64)> = children
            .into_iter()
            .filter(|entry| !entry.is_dir && !entry.is_symlink())
            .filter_map(|entry| {
                let lower = entry.name.to_ascii_lowercase();
                let stem = lower.strip_prefix(b"install")?;
                let digits = stem.strip_suffix(b".swm")?;
                if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                let text = std::str::from_utf8(digits).ok()?;
                let part = text.parse::<u32>().ok()?;
                if part < 2 {
                    return None;
                }
                Some((part, entry.name.clone(), entry.size))
            })
            .collect();
        numbered.sort_by_key(|(part, _, _)| *part);
        // The first part exists, so the set must continue with
        // `install2.swm` upward: a missing number breaks wimlib's
        // sibling discovery, so refuse naming the first absent part.
        if let Some(highest) = numbered.last().map(|(part, _, _)| *part) {
            let mut parts = vec![(path.last().cloned().unwrap_or_default(), size)];
            for (expected, (part, name, part_size)) in (2u32..).zip(numbered.iter()) {
                if *part != expected {
                    return Err(CoreError::invalid(format!(
                        "the split windows payload is missing part install{expected}.swm (install.swm and install{highest}.swm are present): refusing"
                    )));
                }
                parts.push((name.clone(), *part_size));
            }
            let total = parts.iter().map(|(_, size)| *size).sum();
            return Ok(Some(Payload {
                path,
                size: total,
                parts,
            }));
        }
        return Err(CoreError::invalid(
            "the split windows payload is missing part install2.swm: only install.swm is present: refusing"
                .to_string(),
        ));
    }
    Ok(None)
}

/// Stream the payload out of the image into a fresh scratch directory
/// and return the source that keeps it alive. Free space is checked
/// first; every chunk re-checks cancellation; progress rides the
/// running `"bootloader"` step with the write step's cadence.
fn extract_payload(
    source: &dyn Source,
    payload: &Payload,
    reporter: &mut dyn Reporter,
    cancelled: &dyn Fn() -> bool,
) -> Result<WindowsWimSource> {
    let name = payload.path.last().cloned().unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    let kind = if lower.ends_with(b".esd") {
        PayloadKind::Esd
    } else if lower.ends_with(b".swm") {
        PayloadKind::Swm
    } else {
        PayloadKind::Wim
    };
    let scratch = ScratchDir::new()?;
    let available = free_bytes(scratch.path())?;
    if available < payload.size {
        return Err(CoreError::invalid(format!(
            "the scratch filesystem holds {available} free bytes but the windows payload needs {} bytes: refusing",
            payload.size
        )));
    }
    let first_name = part_file_name(&kind, 0);
    let first_path = scratch.path().join(&first_name);
    let mut ema = RateEma::new();
    let mut last_emit = Instant::now();
    let mut copied = 0u64;
    for (index, (stored_name, size)) in payload.parts.iter().enumerate() {
        let dest_name = part_file_name(&kind, index);
        let mut stack = payload.path[..payload.path.len() - 1].to_vec();
        stack.push(stored_name.clone());
        copy_one(
            source,
            &stack,
            *size,
            &scratch.path().join(dest_name),
            &mut copied,
            payload.size,
            reporter,
            cancelled,
            &mut ema,
            &mut last_emit,
        )?;
    }
    Ok(WindowsWimSource {
        path: first_path,
        _scratch: Some(scratch),
    })
}

/// Copy one part out of the image tree in [`CHUNK`] pieces, folding
/// every chunk into the shared rate average and reporting progress
/// against the whole payload.
#[allow(clippy::too_many_arguments)]
fn copy_one(
    source: &dyn Source,
    stack: &[Vec<u8>],
    size: u64,
    dest: &Path,
    copied: &mut u64,
    total: u64,
    reporter: &mut dyn Reporter,
    cancelled: &dyn Fn() -> bool,
    ema: &mut RateEma,
    last_emit: &mut Instant,
) -> Result<()> {
    let mut file = std::fs::File::create(dest).map_err(|error| CoreError::io(dest, error))?;
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;
    while done < size {
        if cancelled() {
            return Err(CoreError::Cancelled);
        }
        let placed = source.read_bytes(stack, done, &mut buf)?;
        if placed == 0 {
            return Err(CoreError::invalid(format!(
                "the windows payload copy ends at {} of {} bytes: refusing a short read",
                done + *copied,
                total
            )));
        }
        file.write_all(&buf[..placed])
            .map_err(|error| CoreError::io(dest, error))?;
        ema.observe(placed as u64, last_emit.elapsed());
        *copied += placed as u64;
        done += placed as u64;
        emit_progress_to(
            reporter,
            "bootloader",
            *copied,
            Some(total),
            ema,
            last_emit,
            *copied >= total,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;
    use crate::test_support::INSTALL_XML_TWO;
    use crate::test_support::set_image_volume;
    use crate::test_support::wim_file;

    fn info(count: u32, boot: u32) -> wim::Info {
        wim::Info {
            image_count: count,
            boot_index: boot,
            total_bytes: 1,
            compression: "none".to_string(),
            is_split: false,
        }
    }

    #[test]
    fn index_resolution_prefers_the_request_then_boot_then_one() {
        assert_eq!(
            resolve_image_index(Some(2), &info(3, 1)).expect("some wins"),
            2
        );
        assert_eq!(
            resolve_image_index(None, &info(3, 2)).expect("boot wins"),
            2
        );
        assert_eq!(
            resolve_image_index(None, &info(3, 0)).expect("one fallback"),
            1
        );
    }

    #[test]
    fn index_resolution_refuses_zero_and_past_the_count() {
        let err = resolve_image_index(Some(0), &info(2, 1)).expect_err("zero refuses");
        assert!(
            matches!(err, CoreError::InvalidInput { .. }),
            "must be InvalidInput, got {err}"
        );
        let text = err.to_string();
        assert!(text.contains("indices start at 1"), "{text}");
        assert!(text.contains("2 image(s)"), "{text}");
        assert!(text.is_ascii(), "{text}");

        let err = resolve_image_index(Some(99), &info(2, 1)).expect_err("past the count refuses");
        assert!(
            matches!(err, CoreError::InvalidInput { .. }),
            "must be InvalidInput, got {err}"
        );
        let text = err.to_string();
        assert!(text.contains("99"), "{text}");
        assert!(text.contains("2 image(s)"), "{text}");
        assert!(text.is_ascii(), "{text}");

        // The fallbacks refuse the same way when the WIM itself is empty.
        let err = resolve_image_index(None, &info(0, 0)).expect_err("empty wim refuses");
        assert!(matches!(err, CoreError::InvalidInput { .. }), "{err}");
    }

    /// An ISO image whose `SOURCES/` holds one uppercase payload file
    /// (plus an optional decoy), registered as the volume the source
    /// opener must use for `image_path`.
    fn iso_with_payload(image_path: &Path, files: &[(&str, &[u8])]) {
        let root = vec![
            crate::test_support::encode_record(
                crate::test_support::ROOT_SECTOR,
                crate::iso::SECTOR_BYTES as u32,
                crate::iso::FLAG_DIRECTORY,
                b"\x00",
            ),
            crate::test_support::encode_record(
                crate::test_support::ROOT_SECTOR,
                crate::iso::SECTOR_BYTES as u32,
                crate::iso::FLAG_DIRECTORY,
                b"\x01",
            ),
            crate::test_support::encode_record(
                21,
                crate::iso::SECTOR_BYTES as u32,
                crate::iso::FLAG_DIRECTORY,
                b"SOURCES",
            ),
        ];
        let mut sources = vec![
            crate::test_support::encode_record(
                21,
                crate::iso::SECTOR_BYTES as u32,
                crate::iso::FLAG_DIRECTORY,
                b"\x00",
            ),
            crate::test_support::encode_record(
                crate::test_support::ROOT_SECTOR,
                crate::iso::SECTOR_BYTES as u32,
                crate::iso::FLAG_DIRECTORY,
                b"\x01",
            ),
        ];
        let mut writes: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut next_sector = 23u32;
        for (name, bytes) in files {
            let sector = next_sector;
            next_sector += 1 + u32::try_from(bytes.len().div_ceil(crate::iso::SECTOR_BYTES))
                .expect("payload fits a u32 sector count");
            sources.push(crate::test_support::encode_record(
                sector,
                u32::try_from(bytes.len()).expect("payload fits u32"),
                0,
                name.as_bytes(),
            ));
            writes.push((sector, bytes.to_vec()));
        }
        let mut image = crate::test_support::image_with(&[
            (
                16,
                crate::test_support::primary_sector(
                    "TESTVOL",
                    crate::test_support::ROOT_SECTOR,
                    crate::iso::SECTOR_BYTES as u32,
                )
                .to_vec(),
            ),
            (17, crate::test_support::terminator_sector().to_vec()),
            (21, crate::test_support::dir_sector(&sources).to_vec()),
            (
                crate::test_support::ROOT_SECTOR,
                crate::test_support::dir_sector(&root).to_vec(),
            ),
        ]);
        // Grow the 32-sector base so every payload write lands inside
        // the image.
        for (sector, bytes) in writes {
            let end = (sector as usize + 1) * crate::iso::SECTOR_BYTES;
            if image.len() < end {
                image.resize(end, 0);
            }
            let base = sector as usize * crate::iso::SECTOR_BYTES;
            image[base..base + bytes.len()].copy_from_slice(&bytes);
        }
        let volume =
            Rc::new(crate::test_support::memory_volume(&image)) as Rc<dyn crate::fs::Volume>;
        set_image_volume(image_path, volume);
    }

    fn image_ref(path: &Path, kind: ImageKind) -> ImageRef {
        ImageRef {
            path: path.display().to_string(),
            size_bytes: 0,
            sha256: String::new(),
            kind,
        }
    }

    fn no_cancel() -> impl Fn() -> bool {
        || false
    }

    /// The sorted `furus-scratch-*` entry names in the system temp
    /// dir. Compared before and after an operation: the shared temp
    /// dir may legitimately hold a leftover from a killed run or a
    /// tree created by another process, so a test asserts that nothing
    /// *new* appears rather than that the dir is empty.
    fn scratch_snapshot() -> Vec<String> {
        let mut names = Vec::new();
        if let Ok(listing) = std::fs::read_dir(std::env::temp_dir()) {
            for entry in listing.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && name.starts_with("furus-scratch-")
                {
                    names.push(name.to_string());
                }
            }
        }
        names.sort();
        names
    }

    #[test]
    fn iso_payload_is_found_case_insensitively_and_extracted() {
        let _scratch_lock = crate::windows::scratch::test_hooks::lock_scratch();
        let before = scratch_snapshot();
        let scratch_dir = tempfile::tempdir().expect("scratch root");
        let image_path = scratch_dir.path().join("windows.iso");
        let payload = wim_file(INSTALL_XML_TWO);
        iso_with_payload(&image_path, &[("INSTALL.WIM", &payload)]);
        let mut reporter = crate::pipeline::event::VecReporter::new();
        let resolved = resolve_wim(
            &image_ref(&image_path, ImageKind::Iso),
            &mut reporter,
            &no_cancel(),
        )
        .expect("the payload resolves");
        assert_eq!(
            resolved.path().file_name().and_then(|n| n.to_str()),
            Some("install.wim"),
            "the extraction uses the canonical lowercase name"
        );
        let bytes = std::fs::read(resolved.path()).expect("the extracted payload reads");
        assert_eq!(bytes, payload, "the extraction is byte-exact");
        let tree = resolved
            .path()
            .parent()
            .expect("the scratch tree")
            .to_path_buf();
        drop(resolved);
        assert!(
            !tree.exists(),
            "the scratch tree is removed when the guard drops"
        );
        assert_eq!(
            scratch_snapshot(),
            before,
            "no scratch entries beyond the snapshot"
        );
    }

    #[test]
    fn a_cancelled_resolution_reports_cancelled_and_cleans_up() {
        let _scratch_lock = crate::windows::scratch::test_hooks::lock_scratch();
        let before = scratch_snapshot();
        let scratch_dir = tempfile::tempdir().expect("scratch root");
        let image_path = scratch_dir.path().join("windows.iso");
        let payload = wim_file(INSTALL_XML_TWO);
        iso_with_payload(&image_path, &[("INSTALL.WIM", &payload)]);
        let mut reporter = crate::pipeline::event::VecReporter::new();
        let err = resolve_wim(
            &image_ref(&image_path, ImageKind::Iso),
            &mut reporter,
            &|| true,
        )
        .expect_err("a pre-cancelled run refuses");
        assert!(
            matches!(err, CoreError::Cancelled),
            "cancellation must be Cancelled, got {err}"
        );
        assert_eq!(
            scratch_snapshot(),
            before,
            "the scratch tree is removed on the cancelled path too"
        );
    }

    #[test]
    fn a_volume_without_a_payload_refuses_naming_the_candidates() {
        let _scratch_lock = crate::windows::scratch::test_hooks::lock_scratch();
        let scratch_dir = tempfile::tempdir().expect("scratch root");
        let image_path = scratch_dir.path().join("windows.iso");
        iso_with_payload(&image_path, &[("BOOT.WIM", b"not the payload")]);
        let mut reporter = crate::pipeline::event::VecReporter::new();
        let err = resolve_wim(
            &image_ref(&image_path, ImageKind::Iso),
            &mut reporter,
            &no_cancel(),
        )
        .expect_err("a payload-less volume refuses");
        assert!(
            matches!(err, CoreError::InvalidInput { .. }),
            "must be InvalidInput, got {err}"
        );
        let text = err.to_string();
        assert!(text.contains("install.wim"), "{text}");
        assert!(text.contains("install.esd"), "{text}");
        assert!(text.contains("install.swm"), "{text}");
        assert!(text.is_ascii(), "{text}");
    }

    #[test]
    fn a_short_scratch_filesystem_refuses_before_copying() {
        let _scratch_lock = crate::windows::scratch::test_hooks::lock_scratch();
        let before = scratch_snapshot();
        let payload = Payload {
            path: vec![b"SOURCES".to_vec(), b"INSTALL.WIM".to_vec()],
            size: u64::MAX,
            parts: vec![(b"INSTALL.WIM".to_vec(), u64::MAX)],
        };
        let mut reporter = crate::pipeline::event::VecReporter::new();
        let scratch_dir = tempfile::tempdir().expect("scratch root");
        let image_path = scratch_dir.path().join("windows.iso");
        // Any source will do: the space check fires before the copy.
        iso_with_payload(&image_path, &[("INSTALL.WIM", b"tiny")]);
        let mut source =
            open_image_source(&image_path, &ImageKind::Iso, "windows").expect("the fixture opens");
        let err = extract_payload(source.as_mut(), &payload, &mut reporter, &no_cancel())
            .expect_err("an impossible payload size refuses");
        assert!(
            matches!(err, CoreError::InvalidInput { .. }),
            "must be InvalidInput, got {err}"
        );
        let text = err.to_string();
        assert!(text.contains("free bytes"), "{text}");
        assert!(text.is_ascii(), "{text}");
        assert_eq!(
            scratch_snapshot(),
            before,
            "the refused extraction leaves no scratch tree"
        );
    }

    /// The sorted file names inside the still-alive scratch tree.
    fn listing(path: &Path) -> Vec<String> {
        let mut names = std::fs::read_dir(path)
            .expect("the scratch tree lists")
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    #[test]
    fn a_contiguous_swm_set_is_extracted_into_the_scratch_dir() {
        let _scratch_lock = crate::windows::scratch::test_hooks::lock_scratch();
        let before = scratch_snapshot();
        let scratch_dir = tempfile::tempdir().expect("scratch root");
        let image_path = scratch_dir.path().join("windows.iso");
        iso_with_payload(
            &image_path,
            &[
                ("install.swm", b"first".as_slice()),
                ("install2.swm", b"second"),
                ("install3.swm", b"third"),
            ],
        );
        let mut reporter = crate::pipeline::event::VecReporter::new();
        let resolved = resolve_wim(
            &image_ref(&image_path, ImageKind::Iso),
            &mut reporter,
            &no_cancel(),
        )
        .expect("the contiguous set resolves");
        assert_eq!(
            resolved.path().file_name().and_then(|n| n.to_str()),
            Some("install.swm"),
            "the extraction opens the canonical first part"
        );
        let dir = resolved.path().parent().expect("the scratch tree");
        assert_eq!(
            listing(dir),
            vec!["install.swm", "install2.swm", "install3.swm"],
            "every part extracts in part order"
        );
        assert_eq!(
            std::fs::read(dir.join("install.swm")).expect("part one reads"),
            b"first",
            "part one is byte-exact"
        );
        assert_eq!(
            std::fs::read(dir.join("install2.swm")).expect("part two reads"),
            b"second",
            "part two is byte-exact"
        );
        assert_eq!(
            std::fs::read(dir.join("install3.swm")).expect("part three reads"),
            b"third",
            "part three is byte-exact"
        );
        let tree = dir.to_path_buf();
        drop(resolved);
        assert!(
            !tree.exists(),
            "the scratch tree is removed when the guard drops"
        );
        assert_eq!(
            scratch_snapshot(),
            before,
            "no scratch entries beyond the snapshot"
        );
    }

    #[test]
    fn a_gapped_swm_set_refuses_naming_the_missing_part() {
        let _scratch_lock = crate::windows::scratch::test_hooks::lock_scratch();
        let before = scratch_snapshot();
        let scratch_dir = tempfile::tempdir().expect("scratch root");
        let image_path = scratch_dir.path().join("windows.iso");
        iso_with_payload(
            &image_path,
            &[
                ("install.swm", b"first".as_slice()),
                ("install2.swm", b"second"),
                ("install4.swm", b"fourth"),
            ],
        );
        let mut reporter = crate::pipeline::event::VecReporter::new();
        let err = resolve_wim(
            &image_ref(&image_path, ImageKind::Iso),
            &mut reporter,
            &no_cancel(),
        )
        .expect_err("a gapped set refuses");
        assert!(
            matches!(err, CoreError::InvalidInput { .. }),
            "must be InvalidInput, got {err}"
        );
        let text = err.to_string();
        assert!(text.contains("install3.swm"), "{text}");
        assert!(text.contains("install4.swm"), "{text}");
        assert!(text.is_ascii(), "{text}");
        assert_eq!(
            scratch_snapshot(),
            before,
            "the refused set leaves no scratch tree"
        );
    }

    #[test]
    fn install_swm_alone_refuses_naming_the_missing_part() {
        let _scratch_lock = crate::windows::scratch::test_hooks::lock_scratch();
        let before = scratch_snapshot();
        let scratch_dir = tempfile::tempdir().expect("scratch root");
        let image_path = scratch_dir.path().join("windows.iso");
        iso_with_payload(&image_path, &[("install.swm", b"first")]);
        let mut reporter = crate::pipeline::event::VecReporter::new();
        let err = resolve_wim(
            &image_ref(&image_path, ImageKind::Iso),
            &mut reporter,
            &no_cancel(),
        )
        .expect_err("an unpaired first part refuses");
        assert!(
            matches!(err, CoreError::InvalidInput { .. }),
            "must be InvalidInput, got {err}"
        );
        let text = err.to_string();
        assert!(text.contains("install2.swm"), "{text}");
        assert!(text.is_ascii(), "{text}");
        assert_eq!(
            scratch_snapshot(),
            before,
            "the refused set leaves no scratch tree"
        );
    }

    #[test]
    fn mixed_case_swm_media_extracts_under_canonical_lowercase_names() {
        let _scratch_lock = crate::windows::scratch::test_hooks::lock_scratch();
        let scratch_dir = tempfile::tempdir().expect("scratch root");
        let image_path = scratch_dir.path().join("windows.iso");
        iso_with_payload(
            &image_path,
            &[
                ("Install.SWM", b"first".as_slice()),
                ("INSTALL2.swm", b"second"),
                ("install3.SwM", b"third"),
            ],
        );
        let mut reporter = crate::pipeline::event::VecReporter::new();
        let resolved = resolve_wim(
            &image_ref(&image_path, ImageKind::Iso),
            &mut reporter,
            &no_cancel(),
        )
        .expect("the mixed-case set resolves");
        let dir = resolved.path().parent().expect("the scratch tree");
        assert_eq!(
            listing(dir),
            vec!["install.swm", "install2.swm", "install3.swm"],
            "the extraction renames every part to the canonical lowercase \
             spelling whatever the media stored"
        );
        assert_eq!(
            std::fs::read(dir.join("install.swm")).expect("part one reads"),
            b"first",
            "part one is byte-exact"
        );
        assert_eq!(
            std::fs::read(dir.join("install2.swm")).expect("part two reads"),
            b"second",
            "part two is byte-exact"
        );
        assert_eq!(
            std::fs::read(dir.join("install3.swm")).expect("part three reads"),
            b"third",
            "part three is byte-exact"
        );
    }
}
