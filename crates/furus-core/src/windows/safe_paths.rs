//! Shared guards for paths written into a mounted Windows tree (S40, slice 6 of 12).
//!
//! The image is untrusted: a crafted WIM or ISO can restore a directory as
//! a symlink, so checking only the destination leaf (or only its nearest
//! existing ancestor) is not enough — `create_dir_all` and `File::create`
//! follow a symlinked *ancestor* component and write outside the mount.
//! [`refuse_symlink_chain`] checks every component from the mount root down
//! with [`std::fs::symlink_metadata`], which never follows a link, and
//! [`find_case_insensitive`] uses the same rule while resolving the mixed
//! case `EFI/Boot` path an installer image may carry.
//!
//! All paths are lexical relative to a caller-supplied root; a `..`
//! component or a target outside the root refuses rather than being
//! normalised into something that looks safe. A missing component is not
//! a symlink — the callers create it later and re-check before writing.

use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use crate::error::CoreError;
use crate::error::Result;

/// The refusal shared by every caller: same shape, so tests and logs can
/// recognise a redirected write whatever the path.
fn redirected(verb: &str, what: &str, path: &Path) -> CoreError {
    CoreError::invalid(format!(
        "refusing to {verb} {what} through a symlink at {}: a crafted image must not redirect writes outside the mounted partition",
        path.display()
    ))
}

/// True when `path` itself is a symlink, without ever following it. A
/// missing path is not a symlink; a metadata error is real and surfaces.
fn is_symlink(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.file_type().is_symlink()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(CoreError::io(path, error)),
    }
}

/// True when any existing component of `target`, from `root` down and
/// including `target` itself, is a symlink.
///
/// `target` must be lexically under `root`: a `..` component or a target
/// outside the root refuses with [`CoreError::InvalidInput`] instead of
/// being followed. Nothing is canonicalised here — the point is to look
/// at each component with `symlink_metadata` before the OS resolves any
/// of them.
pub(crate) fn symlink_in_chain(root: &Path, target: &Path) -> Result<bool> {
    let relative = match target.strip_prefix(root) {
        Ok(relative) => relative,
        Err(_) => {
            return Err(CoreError::invalid(format!(
                "refusing path {}: it is outside the mounted root {}",
                target.display(),
                root.display()
            )));
        }
    };
    let mut probe = root.to_path_buf();
    if is_symlink(&probe)? {
        return Ok(true);
    }
    for component in relative.components() {
        match component {
            Component::Normal(name) => probe.push(name),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CoreError::invalid(format!(
                    "refusing path {}: it escapes the mounted root {}",
                    target.display(),
                    root.display()
                )));
            }
        }
        if is_symlink(&probe)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Refuse with [`CoreError::InvalidInput`] when any component of `target`
/// from `root` down is a symlink. `verb` is `"read"` or `"write"` and
/// `what` names the thing being accessed, so the refusal stays specific.
pub(crate) fn refuse_symlink_chain(
    root: &Path,
    target: &Path,
    verb: &str,
    what: &str,
) -> Result<()> {
    if symlink_in_chain(root, target)? {
        return Err(redirected(verb, what, target));
    }
    Ok(())
}

/// Resolve the `/`-separated relative path `rel` under `root`, matching
/// existing components ASCII-case-insensitively. Missing components keep
/// the spelling in `rel`, so the caller can create them afterwards; an
/// existing component that is a symlink refuses, as does a `..` or
/// absolute component.
///
/// A case-sensitive tree can hold several case variants of one component
/// (an ISO can, even though FAT cannot). Each variant is tried and the
/// one that resolves the most of the remaining path wins; ties keep the
/// byte-wise smallest name, so two runs of the same tree agree.
pub(crate) fn find_case_insensitive(root: &Path, rel: &str) -> Result<PathBuf> {
    let parts: Vec<&str> = rel.split('/').filter(|part| !part.is_empty()).collect();
    if parts
        .iter()
        .any(|part| *part == "." || *part == ".." || part.contains('\\'))
    {
        return Err(CoreError::invalid(format!(
            "refusing path {rel}: it is not a plain relative path"
        )));
    }
    // The score counts how many components actually existed, so a
    // partial match under one case variant cannot beat a full one under
    // another.
    fn walk(current: &Path, parts: &[&str], rel: &str) -> Result<(PathBuf, usize)> {
        if parts.is_empty() {
            return Ok((current.to_path_buf(), 0));
        }
        if is_symlink(current)? {
            return Err(redirected("write", &format!("'{rel}'"), current));
        }
        let part = parts[0];
        let mut variants: Vec<PathBuf> = Vec::new();
        if current.is_dir() {
            let listing =
                std::fs::read_dir(current).map_err(|error| CoreError::io(current, error))?;
            for entry in listing {
                let entry = entry.map_err(|error| CoreError::io(current, error))?;
                if entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(part)
                {
                    if is_symlink(&entry.path())? {
                        return Err(redirected("write", &format!("'{rel}'"), &entry.path()));
                    }
                    variants.push(entry.path());
                }
            }
        }
        variants.sort();
        let mut best: Option<(PathBuf, usize)> = None;
        for variant in variants {
            let (path, rest) = walk(&variant, &parts[1..], rel)?;
            let score = rest + 1;
            if best.as_ref().is_none_or(|(_, seen)| score > *seen) {
                best = Some((path, score));
            }
        }
        match best {
            Some(best) => Ok(best),
            None => {
                let (path, rest) = walk(&current.join(part), &parts[1..], rel)?;
                Ok((path, rest))
            }
        }
    }
    Ok(walk(root, &parts, rel)?.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn symlinked_ancestor_refuses_even_when_the_leaf_is_absent() {
        let scratch = tempfile::tempdir().expect("scratch must create");
        let root = scratch.path().join("root");
        let outside = scratch.path().join("outside");
        std::fs::create_dir_all(root.join("Windows/System32/config"))
            .expect("plain chain must create");
        std::fs::create_dir_all(&outside).expect("outside must create");
        std::fs::write(outside.join("BCD-Template"), b"host").expect("outside file must write");
        let target = root.join("Windows/System32/config/BCD-Template");
        assert!(
            !symlink_in_chain(&root, &target).expect("plain chain must check"),
            "a plain chain is not a symlink"
        );
        let system = root.join("Windows/System32");
        std::fs::remove_dir_all(&system).expect("plain dir must be replaced");
        std::os::unix::fs::symlink(&outside, root.join("Windows/System32"))
            .expect("ancestor symlink must create");
        assert!(
            symlink_in_chain(&root, &target).expect("symlinked chain must check"),
            "the symlinked ancestor must be found even though the leaf is gone"
        );
        let error = refuse_symlink_chain(&root, &target, "read", "the BCD template")
            .expect_err("the chain must refuse");
        assert!(matches!(error, CoreError::InvalidInput { .. }), "{error}");
        let text = error.to_string();
        assert!(text.contains("the BCD template"), "{text}");
        assert!(text.contains(&target.display().to_string()), "{text}");
        assert!(
            text.contains("crafted image must not redirect writes"),
            "{text}"
        );
        assert!(text.is_ascii(), "{text}");
        assert_eq!(
            std::fs::read(outside.join("BCD-Template")).expect("outside must read"),
            b"host",
            "nothing was written through the link"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_root_and_escaping_paths_refuse() {
        let scratch = tempfile::tempdir().expect("scratch must create");
        let root = scratch.path().join("root");
        let outside = scratch.path().join("outside");
        std::fs::create_dir_all(&root).expect("root must create");
        std::fs::create_dir_all(&outside).expect("outside must create");
        std::os::unix::fs::symlink(&outside, root.join("Panther")).expect("link must create");
        assert!(
            symlink_in_chain(&root, &root.join("Panther/unattend.xml")).expect("chain must check"),
            "a symlinked first component is caught"
        );
        let linked_root = scratch.path().join("linked-root");
        std::os::unix::fs::symlink(&outside, &linked_root).expect("root link must create");
        assert!(
            symlink_in_chain(&linked_root, &linked_root.join("file")).expect("chain must check"),
            "the root itself is checked"
        );
        assert!(
            refuse_symlink_chain(&root, &outside.join("file"), "write", "a file").is_err(),
            "a target outside the root refuses"
        );
        assert!(
            refuse_symlink_chain(&root, &root.join("../outside/file"), "write", "a file").is_err(),
            "a parent component refuses"
        );
    }

    #[test]
    fn find_case_insensitive_keeps_the_spelling_of_missing_components() {
        let scratch = tempfile::tempdir().expect("scratch must create");
        let root = scratch.path();
        std::fs::create_dir_all(root.join("Efi/bOoT")).expect("mixed case dirs must create");
        let found = find_case_insensitive(root, "EFI/Boot/BOOTX64.EFI")
            .expect("case-insensitive lookup must succeed");
        assert_eq!(
            found,
            root.join("Efi/bOoT/BOOTX64.EFI"),
            "existing components keep their on-disk spelling"
        );
        let absent = find_case_insensitive(root, "efi/microsoft/boot/BCD")
            .expect("missing components are left alone");
        assert_eq!(absent, root.join("Efi/microsoft/boot/BCD"));
        assert!(
            find_case_insensitive(root, "../outside").is_err(),
            "a parent component refuses"
        );
    }

    #[cfg(unix)]
    #[test]
    fn find_case_insensitive_refuses_a_symlinked_component() {
        let scratch = tempfile::tempdir().expect("scratch must create");
        let root = scratch.path();
        let outside = scratch.path().join("outside");
        std::fs::create_dir_all(&outside).expect("outside must create");
        std::os::unix::fs::symlink(&outside, root.join("EFI")).expect("link must create");
        let error = find_case_insensitive(root, "efi/Boot/BOOTX64.EFI")
            .expect_err("a symlinked component refuses");
        assert!(matches!(error, CoreError::InvalidInput { .. }), "{error}");
        assert!(error.to_string().contains("symlink"), "{error}");
    }
}
