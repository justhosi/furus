//! The Syslinux loader-stage skip (`copy::Replacer`).
//!
//! The Syslinux install writes `/ldlinux.sys` whole — the family's
//! embedded core, freshly patched over the volume's own sector map
//! (see [`install_payloads`](super::install_payloads)) — and refuses
//! when the volume already carries one. An image tree that ships its
//! own `ldlinux.sys` must therefore never pre-place it: at the root it
//! would block the install outright, anywhere else it would survive
//! next to the bundled stage as a mixed-version set. [`StageSkip`]
//! answers [`Replacement::Skip`](crate::copy::Replacement::Skip) for
//! that one file name so the copy drops it and the installer's bundled
//! payload lands alone; every other file copies verbatim. It takes no
//! bytes and no logger: the walk logs the skip itself, the same way it
//! logs a payload replacement.

use crate::copy::Replacement;
use crate::copy::Replacer;

/// The stage file name the skip matches, ASCII case-insensitively.
const STAGE_FILE: &[u8] = b"ldlinux.sys";

/// Drop the image's own `ldlinux.sys` from the copy: the one
/// [`Replacer`](crate::copy::Replacer) the Syslinux install needs that
/// the copy layer can compute. The bundled stage is a core patched
/// over the target volume's sector list — bytes the copy cannot know
/// when it runs — so the only honest answer is to not copy the source
/// file at all and let the installer write its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StageSkip;

impl Replacer for StageSkip {
    /// [`Replacement::Skip`] for a file named `ldlinux.sys`, `None`
    /// for everything else. `source_path` is ignored on purpose: the
    /// installer lays the stage at the volume root whatever directory
    /// the payload sits in, so a stage name anywhere in the tree is a
    /// stale pre-placement — the same name-only matching the obsolete
    /// module policy uses. The walker consults this only for direct
    /// regular-file entries: a directory or a symlink of the name is
    /// never matched and never dereferenced into a match.
    fn replacement(&self, _source_path: &[u8], name: &[u8]) -> Option<Replacement> {
        if name.eq_ignore_ascii_case(STAGE_FILE) {
            Some(Replacement::Skip)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::copy::CopyOptions;
    use crate::copy::Entry;
    use crate::copy::Progress;
    use crate::copy::Source;
    use crate::copy::walk;
    use crate::error::CoreError;
    use crate::error::Result as TestResult;
    use std::collections::HashMap;

    #[test]
    fn skip_matches_the_stage_name_case_insensitively() {
        let skip = StageSkip;
        for name in [
            &b"ldlinux.sys"[..],
            &b"LDLINUX.SYS"[..],
            &b"LdLinux.Sys"[..],
        ] {
            assert_eq!(
                skip.replacement(b"isolinux", name),
                Some(Replacement::Skip),
                "the stage name skips wherever it sits: {}",
                String::from_utf8_lossy(name)
            );
            assert_eq!(
                skip.replacement(b"", name),
                Some(Replacement::Skip),
                "the root matches too: {}",
                String::from_utf8_lossy(name)
            );
        }
        assert!(
            skip.replacement(b"isolinux", b"ldlinux.c32").is_none(),
            "the core library is an ordinary file"
        );
        assert!(
            skip.replacement(b"isolinux", b"isolinux.bin").is_none(),
            "the BIOS loader is an ordinary file"
        );
        assert!(
            skip.replacement(b"isolinux", b"ldlinux.bss").is_none(),
            "the VBR image is an ordinary file"
        );
    }

    /// In-memory [`Source`] over explicit listings and file bytes, the
    /// same pattern the `copy` and obsolete-module tests use.
    struct MemSource {
        dirs: HashMap<Vec<Vec<u8>>, Vec<Entry>>,
        files: HashMap<Vec<Vec<u8>>, Vec<u8>>,
    }

    impl MemSource {
        fn new() -> Self {
            Self {
                dirs: HashMap::new(),
                files: HashMap::new(),
            }
        }

        fn with_dir(mut self, dir: &[&[u8]], entries: Vec<Entry>) -> Self {
            let key: Vec<Vec<u8>> = dir.iter().map(|part| part.to_vec()).collect();
            self.dirs.insert(key, entries);
            self
        }

        fn with_file(mut self, path: &[&[u8]], bytes: &[u8]) -> Self {
            let key: Vec<Vec<u8>> = path.iter().map(|part| part.to_vec()).collect();
            self.files.insert(key, bytes.to_vec());
            self
        }
    }

    fn file_entry(name: &[u8], bytes: &[u8]) -> Entry {
        Entry {
            name: name.to_vec(),
            is_dir: false,
            size: bytes.len() as u64,
            mode: Some(0o644),
            modified: None,
            accessed: None,
            link: None,
        }
    }

    fn dir_entry(name: &[u8]) -> Entry {
        Entry {
            name: name.to_vec(),
            is_dir: true,
            size: 0,
            mode: Some(0o755),
            modified: None,
            accessed: None,
            link: None,
        }
    }

    fn link_entry(name: &[u8], target: &[u8]) -> Entry {
        Entry {
            name: name.to_vec(),
            is_dir: false,
            size: 0,
            mode: None,
            modified: None,
            accessed: None,
            link: Some(target.to_vec()),
        }
    }

    impl Source for MemSource {
        fn root_entries(&self) -> TestResult<Vec<Entry>> {
            self.child_entries(&[])
        }

        fn child_entries(&self, dir: &[Vec<u8>]) -> TestResult<Vec<Entry>> {
            self.dirs
                .get(dir)
                .cloned()
                .ok_or_else(|| CoreError::invalid("test source has no such directory".to_string()))
        }

        fn read_bytes(&self, file: &[Vec<u8>], offset: u64, buf: &mut [u8]) -> TestResult<usize> {
            let bytes = self
                .files
                .get(file)
                .ok_or_else(|| CoreError::invalid("test source has no such file".to_string()))?;
            let at = usize::try_from(offset).expect("the test offset fits usize");
            if at > bytes.len() {
                return Err(CoreError::invalid(
                    "test read runs past its file".to_string(),
                ));
            }
            let rest = bytes.get(at..).expect("the test window fits");
            let take = rest.len().min(buf.len());
            let (head, _) = rest.split_at(take);
            let dest = buf.get_mut(..take).expect("the test buffer fits");
            dest.copy_from_slice(head);
            Ok(take)
        }
    }

    /// A recording [`Progress`]: every warning line, in order.
    #[derive(Debug, Default)]
    struct Recorder {
        warns: Vec<String>,
    }

    impl Progress for Recorder {
        fn report(&mut self, _done_bytes: u64, _total_bytes: u64) {}

        fn warn(&mut self, text: &str) {
            self.warns.push(text.to_string());
        }
    }

    #[test]
    fn walk_drops_the_stage_and_copies_the_rest() {
        // A stage at the root and one in the payload directory, plus a
        // config: both stages drop (each with one skip warning, in
        // traversal order), the config copies verbatim, and neither
        // the file nor the byte counts see the dropped entries.
        let source = MemSource::new()
            .with_dir(
                &[],
                vec![dir_entry(b"isolinux"), file_entry(b"ldlinux.sys", b"stale")],
            )
            .with_dir(
                &[b"isolinux"],
                vec![
                    file_entry(b"isolinux.cfg", b"cfg"),
                    file_entry(b"ldlinux.sys", b"stale-in-dir"),
                ],
            )
            .with_file(&[b"ldlinux.sys"], b"stale")
            .with_file(&[b"isolinux", b"ldlinux.sys"], b"stale-in-dir")
            .with_file(&[b"isolinux", b"isolinux.cfg"], b"cfg");
        let skip = StageSkip;
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let mut progress = Recorder::default();
        let options = CopyOptions {
            free_bytes: None,
            replacer: Some(&skip),
            fat32_limit: false,
        };
        let summary = walk(&source, scratch.path(), &options, &mut progress, &|| false)
            .expect("the walk runs");
        assert_eq!(summary.files, 1, "only the config is written");
        assert_eq!(summary.bytes, 3, "the dropped stages count nothing");
        assert_eq!(
            std::fs::read(scratch.path().join("isolinux").join("isolinux.cfg"))
                .expect("the config reads"),
            b"cfg",
            "the ordinary file copies verbatim"
        );
        assert!(
            !scratch.path().join("ldlinux.sys").exists(),
            "the root stage never lands"
        );
        assert!(
            !scratch.path().join("isolinux").join("ldlinux.sys").exists(),
            "the payload-dir stage never lands"
        );
        assert_eq!(
            progress.warns,
            vec![
                "copy skips 'isolinux/ldlinux.sys': the Syslinux install writes the loader stage \
                 itself"
                    .to_string(),
                "copy skips 'ldlinux.sys': the Syslinux install writes the loader stage itself"
                    .to_string(),
            ],
            "one skip warning per dropped stage, in traversal order"
        );
    }

    #[test]
    fn walk_never_consults_the_skip_for_a_symlink() {
        // A symlink named like the stage is outside the replacer's
        // contract (the walker never consults it for links, not even
        // dereferenced ones): it dereferences like any other link and
        // lands with its target's bytes — no skip warning, no drop.
        let source = MemSource::new()
            .with_dir(
                &[],
                vec![
                    dir_entry(b"isolinux"),
                    link_entry(b"ldlinux.sys", b"isolinux/config.cfg"),
                ],
            )
            .with_dir(
                &[b"isolinux"],
                vec![file_entry(b"config.cfg", b"cfg-bytes")],
            )
            .with_file(&[b"isolinux", b"config.cfg"], b"cfg-bytes");
        let skip = StageSkip;
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let mut progress = Recorder::default();
        let options = CopyOptions {
            free_bytes: None,
            replacer: Some(&skip),
            fat32_limit: false,
        };
        let summary = walk(&source, scratch.path(), &options, &mut progress, &|| false)
            .expect("the walk runs");
        assert_eq!(
            summary.files, 2,
            "the dereferenced link lands plus the ordinary config"
        );
        assert_eq!(
            std::fs::read(scratch.path().join("ldlinux.sys")).expect("the dereferenced link reads"),
            b"cfg-bytes",
            "the link carries its target's bytes, not a skip"
        );
        assert!(
            progress.warns.is_empty(),
            "no warnings: {:?}",
            progress.warns
        );
    }
}
