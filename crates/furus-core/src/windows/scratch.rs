//! A private scratch directory under the system temp dir (S40).
//!
//! wimlib opens a *path*, so any WIM bytes that live inside an image
//! volume (an ISO or a raw UDF volume) must be materialised into a real
//! host file before [`Wim::open`](super::wim::Wim::open) can take them.
//! [`ScratchDir`] owns that host directory: a unique name under
//! `std::env::temp_dir`, mode `0o700` (the payload can be tens of
//! gigabytes of user data — private to this process and its user),
//! and removal on every path, including cancellation and early errors,
//! because the drop guard runs whenever the owner goes out of scope.
//!
//! Shared by both consumers that stream image bytes into a scratch
//! file: the FAT32 split path in `pipeline::write` and the Windows To
//! Go source resolver ([`install_source`](super::install_source)) —
//! one guard, one removal policy, no duplicated RAII.

use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::path::PathBuf;

use crate::error::CoreError;
use crate::error::Result;

/// A private scratch directory, removed when the guard drops.
///
/// The name is unique per instance (`furus-scratch-<uuid>`), so two
/// runs — or two concurrently resolving payloads — never collide, and
/// a leftover from a killed process never matches a fresh run.
pub(crate) struct ScratchDir(PathBuf);

impl ScratchDir {
    /// Create the directory with mode `0o700`, applied atomically at
    /// create time so no umask-default window exists. A create failure
    /// surfaces as an I/O error naming the path.
    pub(crate) fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("furus-scratch-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| CoreError::io(&path, error))?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Free bytes an unprivileged writer may use on the filesystem holding
/// `path`: `f_bavail * f_frsize` from [`rustix::fs::statvfs`], the same
/// rule `furus-linux`'s mount pre-flight applies (`f_bavail`, not
/// `f_bfree`, because the kernel's reserve is not ours to spend). The
/// multiply saturates: an overflowing product is an absurdly large
/// filesystem, reported as `u64::MAX` rather than wrapped.
pub(crate) fn free_bytes(path: &Path) -> Result<u64> {
    let stats = rustix::fs::statvfs(path)
        .map_err(std::io::Error::from)
        .map_err(|error| CoreError::io(path, error))?;
    Ok(stats.f_bavail.saturating_mul(stats.f_frsize))
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::sync::Mutex;
    use std::sync::MutexGuard;
    use std::sync::OnceLock;

    static SCRATCH_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    /// Serialise every test that creates a scratch directory or scans
    /// the temp dir for leftover scratch trees: the trees live under
    /// the one shared system temp dir, so parallel tests would
    /// otherwise see each other's live trees and fail spuriously.
    pub(crate) fn lock_scratch() -> MutexGuard<'static, ()> {
        SCRATCH_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn scratch_dir_is_private_and_removed_on_drop() {
        let _scratch_lock = test_hooks::lock_scratch();
        let scratch = ScratchDir::new().expect("the scratch dir creates");
        let path = scratch.path().to_path_buf();
        let meta = std::fs::metadata(&path).expect("the scratch dir exists");
        assert!(meta.is_dir(), "a directory was created");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o700,
            "the scratch dir must be private to the user"
        );
        assert!(
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("furus-scratch-")),
            "the name is namespaced and unique: {path:?}"
        );
        drop(scratch);
        assert!(!path.exists(), "the drop guard removes the scratch dir");
    }

    #[test]
    fn free_bytes_reports_a_nonzero_budget_for_a_real_directory() {
        let _scratch_lock = test_hooks::lock_scratch();
        let scratch = ScratchDir::new().expect("the scratch dir creates");
        let free = free_bytes(scratch.path()).expect("the statvfs read succeeds");
        assert!(free > 0, "a writable temp filesystem has free bytes");
    }

    #[test]
    fn free_bytes_refuses_a_missing_path() {
        let error = free_bytes(Path::new("/no-such-furus-scratch-path"))
            .expect_err("a missing path cannot be statvfs'd");
        assert!(matches!(error, CoreError::Io { .. }), "{error:?}");
    }
}
