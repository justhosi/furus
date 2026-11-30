//! The in-place-upgrade `setup.exe` wrapper and the `appraiserres.dll`
//! swap (S40, Rufus 4.16 parity, slice 3 part c; upstream `src/wue.c`
//! `ApplyWindowsCustomization` ~1136–1225).
//!
//! When a Standard Install carries the TPM/Secure-Boot/RAM bypass and
//! the applied media is Windows 11 24H2 or newer (build ≥ 26000),
//! Rufus swaps the media's root `setup.exe`: the original is renamed to
//! `setup.dll` and an embedded wrapper payload (resource 503 for
//! x86-64, 504 for ARM64) is written as the new `setup.exe`, so an
//! in-place upgrade run from the stick goes through the wrapper
//! instead of the stock installer. The same bypass path renames
//! `sources/appraiserres.dll` to `sources/appraiserres.bak` and leaves
//! an empty `appraiserres.dll` placeholder, so setup does not extract
//! its own hardware-assessment DLL. This is media-side data placement
//! only: nothing here executes the wrapper, and nothing touches the
//! Windows To Go path (upstream never applies it there).
//!
//! The architecture is the image arch the write step detected from the
//! EFI loader, not a PE sniff of `setup.exe`: it is the same machine
//! in practice, [`WindowsArch::X86`] has no wrapper resource and takes
//! the upstream "unsupported arch" warn-and-skip branch. The payloads
//! are the pinned [`Resource::SetupWrapperX64`] /
//! [`Resource::SetupWrapperArm64`] — size and SHA-256 verified at load
//! — never raw bytes from the image.
//!
//! Sequential gates, each skipping the whole remaining flow with one
//! message: build below 26000 (or unknown), root `setup.exe` absent,
//! x86 arch, `setup.dll` already present (a second run must not rename
//! the wrapper over the original). The `appraiserres` action runs
//! last, only once the wrapper path proceeded — which is also what
//! makes it idempotent across runs, because an applied wrapper skips
//! out before reaching it.

use std::io::Write as _;
use std::path::Path;

use crate::boot::Payload;
use crate::boot::Resource;
use crate::error::CoreError;
use crate::error::Result;
use crate::pipeline::event::Event;
use crate::pipeline::event::Reporter;
use crate::report::windows_build_at_path;
use crate::windows::arch::WindowsArch;
use crate::windows::safe_paths::find_case_insensitive;
use crate::windows::safe_paths::refuse_symlink_chain;

/// The build that tightened the in-place-upgrade checks the wrapper
/// and the empty `appraiserres.dll` exist for (Windows 11 24H2).
const BUILD_FLOOR: u32 = 26000;

/// Production entry: load the embedded wrapper for the image arch and
/// run the gated flow through [`apply_with`].
///
/// The payload loads before the build gate (a 150 KiB pinned read plus
/// digest, only when the bypass is on): keeping the gate inside
/// [`apply_with`] means tests drive the exact production sequence, and
/// the pinned assets always resolve in a real run.
///
/// Returns the media-relative paths the flow rewrote — empty when a
/// gate skipped it (see [`apply_with`]).
pub(crate) fn apply(
    reporter: &mut dyn Reporter,
    root: &Path,
    arch: WindowsArch,
) -> Result<Vec<String>> {
    let payload = match arch {
        WindowsArch::Amd64 => Some(crate::boot::load(Resource::SetupWrapperX64)?),
        WindowsArch::Arm64 => Some(crate::boot::load(Resource::SetupWrapperArm64)?),
        // X86 has no wrapper resource; the core takes the warn branch.
        WindowsArch::X86 => None,
    };
    apply_with(reporter, root, arch, payload.as_ref())
}

/// The gated flow over an already-verified payload, so tests inject
/// the assets-directory bytes instead of the runtime asset tree.
///
/// `payload` must carry exactly the arch's own resource — the check
/// below refuses a mismatch by name, because a wrong wrapper written
/// over `setup.exe` would be worse than none.
///
/// Returns the media-relative paths the flow rewrote: `setup.exe` and
/// `setup.dll` once the wrapper landed, plus
/// `sources/appraiserres.dll` when that swap ran. Every gate's skip
/// branch returns an empty list, so an empty return means "nothing on
/// this media was touched".
pub(crate) fn apply_with(
    reporter: &mut dyn Reporter,
    root: &Path,
    arch: WindowsArch,
    payload: Option<&Payload>,
) -> Result<Vec<String>> {
    // Gate 1 — the build. The applied tree's install payload is the
    // source of truth (the plan carries no build; see
    // `windows_build_at_path`). Unknown or below the floor: one info
    // line, nothing written — upstream swaps `appraiserres.dll`
    // unconditionally in the bypass path, but the checks it defeats
    // only exist from 26000 on, so below the floor there is nothing to
    // bypass and no write is made.
    let build = windows_build_at_path(root)?;
    match build {
        Some(build) if build >= BUILD_FLOOR => {}
        Some(build) => {
            info(
                reporter,
                &format!(
                    "windows: skipping the in-place upgrade setup.exe wrapper: image build {build} is below the {BUILD_FLOOR} floor"
                ),
            );
            return Ok(Vec::new());
        }
        None => {
            info(
                reporter,
                &format!(
                    "windows: skipping the in-place upgrade setup.exe wrapper: unknown build (the {BUILD_FLOOR} floor applies)"
                ),
            );
            return Ok(Vec::new());
        }
    }
    // Gate 2 — the root `setup.exe`. Rufus reads the root file only: an
    // ISO that keeps its installer under `sources/` simply gets no
    // wrapper. `find_case_insensitive` refuses a symlinked component
    // (leaf included) as `InvalidInput`, which propagates — a crafted
    // image must not redirect the rename.
    let setup_exe = find_case_insensitive(root, "setup.exe")?;
    match std::fs::symlink_metadata(&setup_exe) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            info(
                reporter,
                "windows: root setup.exe is not a regular file; skipping the in-place upgrade wrapper",
            );
            return Ok(Vec::new());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            info(
                reporter,
                "windows: no setup.exe at the root of the mounted tree; skipping the in-place upgrade wrapper",
            );
            return Ok(Vec::new());
        }
        Err(error) => return Err(CoreError::io(&setup_exe, error)),
    }
    // Gate 3 — the architecture. Upstream warns once and adds nothing.
    let expected = match arch {
        WindowsArch::Amd64 => Resource::SetupWrapperX64,
        WindowsArch::Arm64 => Resource::SetupWrapperArm64,
        WindowsArch::X86 => {
            warn(
                reporter,
                "windows: unsupported image arch x86 -- in-place upgrade wrapper will not be added",
            );
            return Ok(Vec::new());
        }
    };
    let payload = match payload {
        Some(payload) if payload.resource() == expected => payload,
        Some(payload) => {
            return Err(CoreError::invalid(format!(
                "the in-place upgrade wrapper needs the embedded {} payload but got {}",
                expected.label(),
                payload.resource().label()
            )));
        }
        None => {
            return Err(CoreError::invalid(format!(
                "the in-place upgrade wrapper needs the embedded {} payload but none was supplied",
                expected.label()
            )));
        }
    };
    // Idempotence — `setup.dll` beside `setup.exe` means a previous run
    // already renamed the original; renaming again would layer the
    // wrapper over itself (or lose the original). Checked with
    // `symlink_metadata`, so even a symlink named `setup.dll` counts
    // as "already there" and is never followed.
    let setup_dll = match setup_exe.parent() {
        Some(parent) => parent.join("setup.dll"),
        None => {
            return Err(CoreError::invalid(format!(
                "path {} has no parent directory to hold setup.dll",
                setup_exe.display()
            )));
        }
    };
    if std::fs::symlink_metadata(&setup_dll).is_ok() {
        info(
            reporter,
            "windows: the in-place upgrade setup.exe wrapper is already applied (setup.dll is present)",
        );
        return Ok(Vec::new());
    }
    // Rename the original out of the way first, then write the
    // wrapper: the reverse order would strand the original bytes with
    // nowhere to go. The rename destination sits in a chain
    // `find_case_insensitive` already verified symlink-free down to
    // `setup.exe`, and the leaf is absent (checked above).
    refuse_symlink_chain(root, &setup_dll, "write", "setup.dll")?;
    std::fs::rename(&setup_exe, &setup_dll).map_err(|error| CoreError::io(&setup_dll, error))?;
    info(reporter, "windows: renamed setup.exe to setup.dll");
    // Write the wrapper to a sibling temp name and rename it into
    // place: `rename` replaces the directory entry itself and never
    // follows a symlink at the destination, so the wrapper cannot be
    // tricked into writing through a link.
    let temp = match setup_dll.parent() {
        Some(parent) => parent.join(format!(".furus-setup-wrapper-{}", std::process::id())),
        None => {
            return Err(CoreError::invalid(format!(
                "path {} has no parent directory to hold a temp file",
                setup_dll.display()
            )));
        }
    };
    refuse_symlink_chain(root, &temp, "write", "the setup.exe wrapper temp file")?;
    write_file(&temp, payload.bytes())?;
    std::fs::rename(&temp, &setup_exe).map_err(|error| CoreError::io(&setup_exe, error))?;
    info(
        reporter,
        &format!(
            "windows: wrote the embedded in-place upgrade setup.exe wrapper ({})",
            expected.label()
        ),
    );
    // The `appraiserres` half (upstream `src/wue.c` ~1171): the real
    // DLL becomes `.bak` (an existing `.bak` is replaced, as upstream's
    // `MOVEFILE_REPLACE_EXISTING` does) and an empty placeholder takes
    // its place so setup does not extract its own. Runs last, so a
    // media that skipped out above is never touched here. A symlinked
    // component refuses with `InvalidInput` and propagates — never
    // followed.
    let mut touched = vec!["setup.exe".to_string(), "setup.dll".to_string()];
    if let Some(dll) = apply_appraiserres(reporter, root)? {
        touched.push(dll);
    }
    Ok(touched)
}

/// The `appraiserres.dll` half of the bypass: rename the real DLL to
/// `appraiserres.bak` and create the empty placeholder.
///
/// Returns the media-relative path of the swapped placeholder
/// (`sources/appraiserres.dll`), or `None` when the half skipped: an
/// absent or non-regular DLL is reported and left alone, and an empty
/// DLL (whatever produced it — an earlier run's placeholder, or a
/// media that ships one) is already the applied state — renaming a
/// 0-byte file over the `.bak` would destroy the real DLL behind it.
/// A DLL that does not resolve is simply reported — upstream creates
/// the placeholder even when the DLL is absent, but this flow's only
/// prescribed writes are the rename-plus-placeholder pair and the
/// already-applied case, and an ISO without the DLL is not a bypass
/// target's shape.
fn apply_appraiserres(reporter: &mut dyn Reporter, root: &Path) -> Result<Option<String>> {
    // The `appraiserres` half ...
    let dll = find_case_insensitive(root, "sources/appraiserres.dll")?;
    let meta = match std::fs::symlink_metadata(&dll) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            info(
                reporter,
                "windows: sources/appraiserres.dll is absent; leaving it as is",
            );
            return Ok(None);
        }
        Err(error) => return Err(CoreError::io(&dll, error)),
    };
    if !meta.is_file() {
        info(
            reporter,
            "windows: sources/appraiserres.dll is not a regular file; leaving it as is",
        );
        return Ok(None);
    }
    if meta.len() == 0 {
        info(
            reporter,
            "windows: the appraiserres bypass is already applied (the placeholder is empty)",
        );
        return Ok(None);
    }
    let bak = match dll.parent() {
        Some(parent) => parent.join("appraiserres.bak"),
        None => {
            return Err(CoreError::invalid(format!(
                "path {} has no parent directory to hold appraiserres.bak",
                dll.display()
            )));
        }
    };
    refuse_symlink_chain(root, &bak, "write", "appraiserres.bak")?;
    std::fs::rename(&dll, &bak).map_err(|error| CoreError::io(&bak, error))?;
    std::fs::File::create(&dll).map_err(|error| CoreError::io(&dll, error))?;
    info(
        reporter,
        "windows: renamed sources/appraiserres.dll to sources/appraiserres.bak and created an empty appraiserres.dll placeholder",
    );
    Ok(Some("sources/appraiserres.dll".to_string()))
}

/// Create (or truncate) `path` and write `bytes` whole, naming the
/// path on any refusal.
fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = std::fs::File::create(path).map_err(|error| CoreError::io(path, error))?;
    file.write_all(bytes)
        .map_err(|error| CoreError::io(path, error))
}

/// One info-level [`Event::Message`], the copy step's style.
fn info(reporter: &mut dyn Reporter, text: &str) {
    reporter.event(Event::Message {
        level: "info",
        text: text.to_string(),
    });
}

/// One warn-level [`Event::Message`], the copy step's style.
fn warn(reporter: &mut dyn Reporter, text: &str) {
    reporter.event(Event::Message {
        level: "warn",
        text: text.to_string(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Algo;
    use crate::hash::hash_reader;
    use crate::pipeline::event::VecReporter;
    use crate::test_support::wim_file;
    use std::path::PathBuf;

    /// `assets/resources/` next to the workspace root, the same
    /// anti-drift-free path the boot tests load through, so the test
    /// bytes are the pinned payloads and never the runtime asset
    /// resolution.
    fn resources_dir() -> PathBuf {
        PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../assets/resources"
        ))
    }

    fn payload(resource: Resource) -> Payload {
        crate::boot::load_from(&resources_dir(), resource).expect("the pinned payload loads")
    }

    /// A minimal install-payload XML naming `build`.
    fn install_xml(build: u32) -> String {
        format!(
            "<WIM><TOTALBYTES>1</TOTALBYTES><IMAGE INDEX=\"1\"><NAME>Windows 11 Pro</NAME>\
             <DISPLAYNAME>Windows 11 Pro</DISPLAYNAME><WINDOWS><VERSION><MAJOR>10</MAJOR>\
             <MINOR>0</MINOR><BUILD>{build}</BUILD><REVISION>1</REVISION></VERSION></WINDOWS>\
             </IMAGE></WIM>"
        )
    }

    /// A synthetic applied tree: `sources/install.wim` carrying the
    /// build, a root `setup.exe`, and `sources/appraiserres.dll`, each
    /// present only when asked.
    fn tree(
        build: Option<u32>,
        setup: Option<&[u8]>,
        appraiser: Option<&[u8]>,
    ) -> (tempfile::TempDir, PathBuf) {
        let scratch = tempfile::tempdir().expect("scratch fits");
        let root = scratch.path().to_path_buf();
        if let Some(build) = build {
            std::fs::create_dir_all(root.join("sources")).expect("sources creates");
            std::fs::write(
                root.join("sources/install.wim"),
                wim_file(&install_xml(build)),
            )
            .expect("install.wim writes");
        }
        if let Some(bytes) = setup {
            std::fs::write(root.join("setup.exe"), bytes).expect("setup.exe writes");
        }
        if let Some(bytes) = appraiser {
            std::fs::write(root.join("sources/appraiserres.dll"), bytes)
                .expect("appraiserres writes");
        }
        (scratch, root)
    }

    fn texts(reporter: &VecReporter, level: &str) -> Vec<String> {
        reporter
            .events()
            .iter()
            .filter_map(|event| match event {
                Event::Message { level: found, text } if *found == level => Some(text.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn build_26100_x64_swaps_setup_and_appraiserres() {
        let original = b"original windows setup.exe bytes".to_vec();
        let appraiser = b"real appraiserres.dll bytes".to_vec();
        let (scratch, root) = tree(Some(26100), Some(&original), Some(&appraiser));
        let mut reporter = VecReporter::new();
        apply_with(
            &mut reporter,
            &root,
            WindowsArch::Amd64,
            Some(&payload(Resource::SetupWrapperX64)),
        )
        .expect("the wrapper applies");
        // The original installer is preserved as setup.dll.
        assert_eq!(
            std::fs::read(root.join("setup.dll")).expect("setup.dll reads"),
            original,
            "setup.dll holds the original bytes"
        );
        // setup.exe is byte-for-byte the pinned wrapper, and its digest
        // matches the pinned SHA-256.
        let setup = std::fs::read(root.join("setup.exe")).expect("setup.exe reads");
        assert_eq!(
            setup,
            payload(Resource::SetupWrapperX64).bytes(),
            "setup.exe is the pinned wrapper payload"
        );
        let digest = hash_reader(Algo::Sha256, setup.as_slice()).expect("the wrapper hashes");
        assert_eq!(
            digest,
            Resource::SetupWrapperX64.sha256(),
            "the written wrapper matches the pinned SHA-256"
        );
        // The appraiserres swap: original as .bak, empty placeholder.
        assert_eq!(
            std::fs::read(root.join("sources/appraiserres.bak")).expect("the .bak reads"),
            appraiser,
            "the original dll is preserved as .bak"
        );
        assert_eq!(
            std::fs::symlink_metadata(root.join("sources/appraiserres.dll"))
                .expect("the placeholder exists")
                .len(),
            0,
            "the placeholder is empty"
        );
        let infos = texts(&reporter, "info");
        assert!(
            infos
                .iter()
                .any(|text| text.contains("renamed setup.exe to setup.dll")),
            "the rename is reported: {infos:?}"
        );
        assert!(
            infos.iter().any(|text| text.contains("setup.exe wrapper")),
            "the wrapper write is reported: {infos:?}"
        );
        assert!(
            infos.iter().any(|text| text.contains("appraiserres.bak")),
            "the appraiserres swap is reported: {infos:?}"
        );
        assert!(
            infos.iter().all(|text| text.is_ascii()),
            "messages stay ASCII: {infos:?}"
        );
        drop(scratch);
    }

    #[test]
    fn build_19041_writes_nothing() {
        let original = b"original setup".to_vec();
        let appraiser = b"real dll".to_vec();
        let (scratch, root) = tree(Some(19041), Some(&original), Some(&appraiser));
        let mut reporter = VecReporter::new();
        apply_with(
            &mut reporter,
            &root,
            WindowsArch::Amd64,
            Some(&payload(Resource::SetupWrapperX64)),
        )
        .expect("below the floor skips cleanly");
        assert_eq!(
            std::fs::read(root.join("setup.exe")).expect("setup.exe still reads"),
            original,
            "setup.exe is untouched"
        );
        assert!(!root.join("setup.dll").exists(), "no rename happened");
        assert_eq!(
            std::fs::read(root.join("sources/appraiserres.dll")).expect("the dll still reads"),
            appraiser,
            "appraiserres.dll is untouched"
        );
        assert!(
            !root.join("sources/appraiserres.bak").exists(),
            "no appraiserres rename happened"
        );
        let infos = texts(&reporter, "info");
        assert!(
            infos.len() == 1 && infos[0].contains("19041") && infos[0].contains("26000"),
            "one info line names the build and the floor: {infos:?}"
        );
        drop(scratch);
    }

    #[test]
    fn unknown_build_writes_nothing() {
        let original = b"original setup".to_vec();
        // No install payload at all: the build cannot be read.
        let (scratch, root) = tree(None, Some(&original), None);
        let mut reporter = VecReporter::new();
        apply_with(
            &mut reporter,
            &root,
            WindowsArch::Amd64,
            Some(&payload(Resource::SetupWrapperX64)),
        )
        .expect("an unknown build skips cleanly");
        assert_eq!(
            std::fs::read(root.join("setup.exe")).expect("setup.exe still reads"),
            original,
            "setup.exe is untouched"
        );
        assert!(!root.join("setup.dll").exists(), "no rename happened");
        let infos = texts(&reporter, "info");
        assert!(
            infos.len() == 1 && infos[0].contains("unknown build"),
            "one info line names the unknown build: {infos:?}"
        );
        drop(scratch);
    }

    #[test]
    fn missing_root_setup_exe_writes_nothing() {
        // Many ISOs keep setup.exe only under sources/: Rufus reads the
        // root file only, so the wrapper is skipped with one info line.
        let (scratch, root) = tree(Some(26100), None, None);
        let mut reporter = VecReporter::new();
        apply_with(
            &mut reporter,
            &root,
            WindowsArch::Amd64,
            Some(&payload(Resource::SetupWrapperX64)),
        )
        .expect("an absent root setup.exe skips cleanly");
        assert!(!root.join("setup.dll").exists(), "no rename happened");
        assert!(
            !root.join("sources/appraiserres.dll").exists()
                && !root.join("sources/appraiserres.bak").exists(),
            "nothing was written at all"
        );
        let infos = texts(&reporter, "info");
        assert!(
            infos.len() == 1 && infos[0].contains("setup.exe"),
            "one info line explains the skip: {infos:?}"
        );
        drop(scratch);
    }

    #[test]
    fn setup_dll_already_present_skips_the_wrapper() {
        let original = b"original setup".to_vec();
        let appraiser = b"real dll".to_vec();
        let (scratch, root) = tree(Some(26100), Some(&original), Some(&appraiser));
        std::fs::write(root.join("setup.dll"), b"the preserved original")
            .expect("setup.dll writes");
        let mut reporter = VecReporter::new();
        apply_with(
            &mut reporter,
            &root,
            WindowsArch::Amd64,
            Some(&payload(Resource::SetupWrapperX64)),
        )
        .expect("an applied wrapper skips cleanly");
        assert_eq!(
            std::fs::read(root.join("setup.dll")).expect("setup.dll reads"),
            b"the preserved original",
            "the second run must not rename the wrapper over the original"
        );
        assert_eq!(
            std::fs::read(root.join("setup.exe")).expect("setup.exe reads"),
            original,
            "setup.exe is untouched"
        );
        assert!(
            !root.join("sources/appraiserres.bak").exists(),
            "the skip happens before the appraiserres half"
        );
        let infos = texts(&reporter, "info");
        assert!(
            infos.len() == 1 && infos[0].contains("already applied"),
            "one info line names the applied state: {infos:?}"
        );
        drop(scratch);
    }

    #[test]
    fn arm64_image_arch_gets_the_arm64_wrapper() {
        let original = b"original setup".to_vec();
        let (scratch, root) = tree(Some(26100), Some(&original), None);
        let mut reporter = VecReporter::new();
        apply_with(
            &mut reporter,
            &root,
            WindowsArch::Arm64,
            Some(&payload(Resource::SetupWrapperArm64)),
        )
        .expect("the arm64 wrapper applies");
        let setup = std::fs::read(root.join("setup.exe")).expect("setup.exe reads");
        assert_eq!(
            setup,
            payload(Resource::SetupWrapperArm64).bytes(),
            "setup.exe is the ARM64 wrapper payload"
        );
        let digest = hash_reader(Algo::Sha256, setup.as_slice()).expect("the wrapper hashes");
        assert_eq!(
            digest,
            Resource::SetupWrapperArm64.sha256(),
            "the written wrapper matches the pinned SHA-256"
        );
        assert!(
            texts(&reporter, "info")
                .iter()
                .any(|text| text.contains("(ARM64)")),
            "the message names the arm64 wrapper: {:?}",
            texts(&reporter, "info")
        );
        drop(scratch);
    }

    #[test]
    fn x86_image_arch_warns_and_renames_nothing() {
        let original = b"original setup".to_vec();
        let appraiser = b"real dll".to_vec();
        let (scratch, root) = tree(Some(26100), Some(&original), Some(&appraiser));
        let mut reporter = VecReporter::new();
        apply_with(&mut reporter, &root, WindowsArch::X86, None)
            .expect("an x86 image skips cleanly");
        assert_eq!(
            std::fs::read(root.join("setup.exe")).expect("setup.exe still reads"),
            original,
            "setup.exe is untouched"
        );
        assert!(!root.join("setup.dll").exists(), "no rename happened");
        assert!(
            !root.join("sources/appraiserres.bak").exists(),
            "the warn branch happens before the appraiserres half"
        );
        let warns = texts(&reporter, "warn");
        assert!(
            warns.len() == 1 && warns[0].contains("unsupported image arch x86"),
            "one warn line, upstream's wording: {warns:?}"
        );
        drop(scratch);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_setup_exe_refuses_and_is_never_followed() {
        let outside = b"host-side victim".to_vec();
        let (scratch, root) = tree(Some(26100), None, None);
        let target = scratch.path().join("outside.exe");
        std::fs::write(&target, &outside).expect("the outside file writes");
        std::os::unix::fs::symlink(&target, root.join("setup.exe")).expect("the link creates");
        let mut reporter = VecReporter::new();
        let error = apply_with(
            &mut reporter,
            &root,
            WindowsArch::Amd64,
            Some(&payload(Resource::SetupWrapperX64)),
        )
        .expect_err("a symlinked setup.exe refuses");
        let text = error.to_string();
        assert!(
            text.contains("symlink") && text.contains("setup.exe"),
            "the refusal names the path: {text}"
        );
        assert_eq!(
            std::fs::read(&target).expect("the target still reads"),
            outside,
            "the link was never followed"
        );
        assert!(!root.join("setup.dll").exists(), "no rename happened");
        drop(scratch);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_appraiserres_dll_refuses_and_is_never_followed() {
        let outside = b"host-side victim".to_vec();
        let original = b"original setup".to_vec();
        let (scratch, root) = tree(Some(26100), Some(&original), None);
        std::fs::create_dir_all(root.join("sources")).expect("sources creates");
        let target = scratch.path().join("outside.dll");
        std::fs::write(&target, &outside).expect("the outside file writes");
        std::os::unix::fs::symlink(&target, root.join("sources/appraiserres.dll"))
            .expect("the link creates");
        let mut reporter = VecReporter::new();
        let error = apply_with(
            &mut reporter,
            &root,
            WindowsArch::Amd64,
            Some(&payload(Resource::SetupWrapperX64)),
        )
        .expect_err("a symlinked appraiserres.dll refuses");
        let text = error.to_string();
        assert!(
            text.contains("symlink") && text.contains("appraiserres.dll"),
            "the refusal names the path: {text}"
        );
        assert_eq!(
            std::fs::read(&target).expect("the target still reads"),
            outside,
            "the link was never followed"
        );
        // The wrapper half ran first and stays applied; only the
        // appraiserres half refused.
        assert_eq!(
            std::fs::read(root.join("setup.dll")).expect("setup.dll reads"),
            original,
            "the original installer is preserved as setup.dll"
        );
        drop(scratch);
    }
}
