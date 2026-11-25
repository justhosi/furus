//! Detect the Windows image architecture from its EFI loader file name
//! (S40, slice 6 of 12).
//!
//! Neither the plan nor the protobuf carries an image architecture, so
//! both WUE rendering and the ESP fallback loader used to assume amd64
//! unconditionally. The image itself does carry the answer: an install
//! medium keeps the firmware fallback as
//! `EFI/Boot/BOOTX64.EFI`, `BOOTAA64.EFI` or `BOOTIA32.EFI`, so
//! [`WindowsArch::from_source`] reads that directory through the copy
//! engine's [`Source`] and [`WindowsArch::from_tree`] reads the same
//! path on an applied filesystem tree. Both feed one case-insensitive
//! file-name matcher, and both fall back to [`WindowsArch::Amd64`] when
//! no loader is found — the historical behaviour, now an explicit
//! fallback rather than an assumption (synthetic images keep working).
//!
//! PE/COFF machine-type sniffing would also work but needs a header
//! reader for a file the source only exposes through chunked reads;
//! the file name is what the firmware itself uses, so it is enough here.

use std::path::Path;

use crate::copy::Source;

use super::safe_paths::find_case_insensitive;

/// The three firmware fallback loaders Windows ships, and the
/// architecture each one names. The order is fixed: it is the search
/// order when several are present (a hybrid medium), so two runs of
/// the same image pick the same architecture.
const LOADERS: [(&str, WindowsArch); 3] = [
    ("bootx64.efi", WindowsArch::Amd64),
    ("bootaa64.efi", WindowsArch::Arm64),
    ("bootia32.efi", WindowsArch::X86),
];

/// Architecture of a Windows image, derived from its EFI loader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowsArch {
    /// x86-64 (`BOOTX64.EFI`).
    Amd64,
    /// AArch64 / ARM64 (`BOOTAA64.EFI`).
    Arm64,
    /// 32-bit x86 (`BOOTIA32.EFI`).
    X86,
}

impl WindowsArch {
    /// Architecture used when the image has no recognisable loader.
    /// Keeping the old amd64 behaviour means a synthetic or truncated
    /// tree still renders the same answer file and boot file as before.
    pub(crate) const FALLBACK: Self = Self::Amd64;

    /// The `processorArchitecture` WUE understands. WUE renders only
    /// amd64 or arm64 components; an x86 image still renders amd64
    /// (the generator's own normalisation) while its boot file name is
    /// correctly `BOOTIA32.EFI`.
    pub(crate) fn wue_arch(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::Amd64 | Self::X86 => "amd64",
        }
    }

    /// Name of the firmware fallback loader to place on the ESP.
    pub(crate) fn firmware_loader_name(self) -> &'static str {
        match self {
            Self::Amd64 => "BOOTX64.EFI",
            Self::Arm64 => "BOOTAA64.EFI",
            Self::X86 => "BOOTIA32.EFI",
        }
    }

    /// One matcher for both detectors: walk the known loader names in
    /// [`LOADERS`] order, so a medium carrying more than one loader
    /// resolves the same way whichever API found it.
    fn from_names<'a>(names: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let names: Vec<&[u8]> = names.into_iter().collect();
        LOADERS
            .iter()
            .find_map(|(known, arch)| {
                if names
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(known.as_bytes()))
                {
                    Some(*arch)
                } else {
                    None
                }
            })
            .unwrap_or(Self::FALLBACK)
    }

    /// Detect from the image tree the copy engine will walk. Only the
    /// `EFI/Boot` directory is inspected: that is where the firmware
    /// fallback lives. A listing failure or a symlinked component falls
    /// back to amd64 rather than reading outside the image.
    pub(crate) fn from_source(source: &dyn Source) -> Self {
        let root = match source.root_entries() {
            Ok(root) => root,
            Err(_) => return Self::FALLBACK,
        };
        let Some(efi) = root
            .iter()
            .find(|entry| entry.is_dir && entry.name.eq_ignore_ascii_case(b"efi"))
        else {
            return Self::FALLBACK;
        };
        let efi_dir = [efi.name.clone()];
        let boot = match source.child_entries(&efi_dir) {
            Ok(children) => children
                .into_iter()
                .find(|entry| entry.is_dir && entry.name.eq_ignore_ascii_case(b"boot")),
            Err(_) => None,
        };
        let Some(boot) = boot else {
            return Self::FALLBACK;
        };
        let boot_dir = [efi.name.clone(), boot.name];
        let children = match source.child_entries(&boot_dir) {
            Ok(children) => children,
            Err(_) => return Self::FALLBACK,
        };
        Self::from_names(
            children
                .iter()
                .filter(|entry| !entry.is_symlink())
                .map(|entry| entry.name.as_slice()),
        )
    }

    /// Detect from an applied image directory (the Windows To Go path).
    /// The same `EFI/Boot` directory is resolved case-insensitively with
    /// the shared path guard, so a symlinked component never redirects
    /// the read outside the mount.
    pub(crate) fn from_tree(root: &Path) -> Self {
        let boot = match find_case_insensitive(root, "EFI/Boot") {
            Ok(path) => path,
            Err(_) => return Self::FALLBACK,
        };
        let listing = match std::fs::read_dir(&boot) {
            Ok(listing) => listing,
            Err(_) => return Self::FALLBACK,
        };
        let mut names: Vec<Vec<u8>> = Vec::new();
        for entry in listing.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_file() {
                use std::os::unix::ffi::OsStrExt as _;
                names.push(entry.file_name().as_bytes().to_vec());
            }
        }
        Self::from_names(names.iter().map(Vec::as_slice))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use crate::copy::Entry;
    use crate::error::Result;

    use super::*;

    /// One directory's children, keyed by its path bytes.
    type DirChildren = Vec<(Vec<Vec<u8>>, Vec<Entry>)>;

    /// A tiny Source over `(path bytes, is_dir)` entries, with every
    /// directory mapped to a supplied child list.
    struct FakeSource {
        root: Vec<Entry>,
        children: RefCell<DirChildren>,
    }

    impl FakeSource {
        fn new(root: Vec<Entry>, children: DirChildren) -> Self {
            Self {
                root,
                children: RefCell::new(children),
            }
        }

        fn file(name: &[u8]) -> Entry {
            Entry {
                name: name.to_vec(),
                is_dir: false,
                size: 1,
                mode: None,
                modified: None,
                accessed: None,
                link: None,
            }
        }

        fn dir(name: &[u8]) -> Entry {
            Entry {
                is_dir: true,
                ..Self::file(name)
            }
        }
    }

    impl Source for FakeSource {
        fn root_entries(&self) -> Result<Vec<Entry>> {
            Ok(self.root.clone())
        }

        fn child_entries(&self, dir: &[Vec<u8>]) -> Result<Vec<Entry>> {
            Ok(self
                .children
                .borrow()
                .iter()
                .find(|(path, _)| path == dir)
                .map(|(_, entries)| entries.clone())
                .unwrap_or_default())
        }

        fn read_bytes(&self, _file: &[Vec<u8>], _offset: u64, _buf: &mut [u8]) -> Result<usize> {
            Ok(0)
        }
    }

    /// An image tree whose `EFI/Boot` holds the given loader name.
    fn tree_with_loader(name: &str) -> tempfile::TempDir {
        let scratch = tempfile::tempdir().expect("scratch must create");
        let boot = scratch.path().join("EFI/Boot");
        std::fs::create_dir_all(&boot).expect("boot dir must create");
        std::fs::write(boot.join(name), b"loader").expect("loader must write");
        scratch
    }

    #[test]
    fn source_detection_maps_every_loader_and_falls_back() {
        for (name, expected) in [
            ("BOOTX64.EFI", WindowsArch::Amd64),
            ("bootaa64.efi", WindowsArch::Arm64),
            ("BOOTIA32.efi", WindowsArch::X86),
            ("bootmgr.efi", WindowsArch::FALLBACK),
        ] {
            let source = FakeSource::new(
                vec![FakeSource::dir(b"Efi")],
                vec![
                    (vec![b"Efi".to_vec()], vec![FakeSource::dir(b"BOOT")]),
                    (
                        vec![b"Efi".to_vec(), b"BOOT".to_vec()],
                        vec![FakeSource::file(name.as_bytes())],
                    ),
                ],
            );
            assert_eq!(
                WindowsArch::from_source(&source),
                expected,
                "{name} must select {expected:?}"
            );
        }
        let empty = FakeSource::new(Vec::new(), Vec::new());
        assert_eq!(WindowsArch::from_source(&empty), WindowsArch::Amd64);
    }

    #[test]
    fn tree_detection_reads_the_loader_case_insensitively() {
        for (name, expected) in [
            ("BOOTAA64.EFI", WindowsArch::Arm64),
            ("bootia32.efi", WindowsArch::X86),
            ("bootx64.efi", WindowsArch::Amd64),
        ] {
            let tree = tree_with_loader(name);
            assert_eq!(
                WindowsArch::from_tree(tree.path()),
                expected,
                "{name} must select {expected:?}"
            );
            assert_eq!(
                expected.firmware_loader_name().to_ascii_lowercase(),
                name.to_ascii_lowercase()
            );
        }
        let bare = tempfile::tempdir().expect("bare scratch must create");
        assert_eq!(WindowsArch::from_tree(bare.path()), WindowsArch::Amd64);
    }

    #[cfg(unix)]
    #[test]
    fn tree_detection_never_follows_a_symlinked_efi_component() {
        let scratch = tempfile::tempdir().expect("scratch must create");
        let outside = tree_with_loader("BOOTAA64.EFI");
        std::os::unix::fs::symlink(outside.path().join("EFI"), scratch.path().join("EFI"))
            .expect("EFI symlink must create");
        assert_eq!(
            WindowsArch::from_tree(scratch.path()),
            WindowsArch::Amd64,
            "a symlinked component must never steer detection"
        );
    }

    #[test]
    fn wue_and_firmware_names_follow_the_detected_architecture() {
        assert_eq!(WindowsArch::Amd64.wue_arch(), "amd64");
        assert_eq!(WindowsArch::Arm64.wue_arch(), "arm64");
        assert_eq!(WindowsArch::X86.wue_arch(), "amd64");
        assert_eq!(WindowsArch::Amd64.firmware_loader_name(), "BOOTX64.EFI");
        assert_eq!(WindowsArch::Arm64.firmware_loader_name(), "BOOTAA64.EFI");
        assert_eq!(WindowsArch::X86.firmware_loader_name(), "BOOTIA32.EFI");
    }
}
