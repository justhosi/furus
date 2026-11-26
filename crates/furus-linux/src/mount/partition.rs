//! One mounted data partition for the copy step (copy wiring part 2).
//!
//! [`mount`] mounts the freshly formatted partition node at a fresh
//! single-level directory under [`std::env::temp_dir`], hands back a
//! [`Mounted`] guard that owns the mount, and answers the copy
//! pre-flight through `statvfs`. The kernel filesystem names are pinned
//! here: `Fat32` mounts as `"vfat"`, `Exfat` as `"exfat"`, `Ntfs` as
//! `"ntfs3"` (the in-kernel read-write driver); every other
//! [`Filesystem`] refuses before anything is created or mounted (copy
//! onto ext/UDF is not wired).
//!
//! The guard is generic over [`MountOps`] so tests can drive it with a
//! fake backend: the mount call happens exactly once per guard, and the
//! free-bytes answer comes from an injected `fn(&Path) -> Result<u64>`
//! probe (the real one is [`statvfs_free`]). [`Mounted::release`] is
//! the explicit teardown — [`Recorder::unmount_all`] (with its busy to
//! detach fallback) and then a single-level directory removal — while
//! [`Drop`] repeats the same release best-effort, ignoring errors and
//! never panicking. Core sees only
//! [`MountedPartition`](furus_core::pipeline::MountedPartition): the
//! mount point for bytes, `free_bytes` for the pre-flight, `release`
//! for the fallible teardown.

use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use furus_core::error::CoreError;
use furus_core::error::Result;
use furus_core::pipeline::MountedPartition;
use furus_core::text::device_text;
use furus_proto::Filesystem;
use uuid::Uuid;

use super::LiveOps;
use super::MountOps;
use super::MountRecord;
use super::Recorder;
use super::unmount_with_fallback;
use crate::mounts::MountTable;
use crate::mounts::unmount_order;

/// How many fresh mount-point names to try before refusing: the pid
/// plus a process-wide counter collide only with a leftover directory
/// from a crashed run, so a small bound is honest — anything more is a
/// stuck temp directory, not bad luck.
const MAX_MOUNT_DIR_ATTEMPTS: u32 = 16;

/// Process-wide mount-point counter, mixed with the pid into the
/// directory name so concurrent mounts in one process never share a
/// name.
static MOUNT_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The kernel filesystem type to mount for `filesystem`: `Fat32` is
/// `"vfat"` on Linux, `Exfat` is `"exfat"`, `Ntfs` is `"ntfs3"` (the
/// in-kernel read-write driver the UEFI:NTFS data partition needs).
/// Every other variant refuses with an ASCII message naming the
/// filesystem: copy onto ext/UDF is not wired, so mounting one would
/// only waste a mount point.
fn fstype_of(filesystem: &Filesystem) -> Result<&'static str> {
    match filesystem {
        Filesystem::Fat32 => Ok("vfat"),
        Filesystem::Exfat => Ok("exfat"),
        Filesystem::Ntfs => Ok("ntfs3"),
        Filesystem::Ext2 => Err(CoreError::invalid(
            "copy onto ext2 is not wired: the data partition mount refuses ext2 (fat32, exfat and ntfs only)".to_string(),
        )),
        Filesystem::Ext3 => Err(CoreError::invalid(
            "copy onto ext3 is not wired: the data partition mount refuses ext3 (fat32, exfat and ntfs only)".to_string(),
        )),
        Filesystem::Ext4 => Err(CoreError::invalid(
            "copy onto ext4 is not wired: the data partition mount refuses ext4 (fat32, exfat and ntfs only)".to_string(),
        )),
        Filesystem::Udf => Err(CoreError::invalid(
            "copy onto udf is not wired: the data partition mount refuses udf (fat32, exfat and ntfs only)".to_string(),
        )),
    }
}

/// A fresh single-level mount-point directory under
/// [`std::env::temp_dir`]: `furus-mount-<pid>-<uuid>-<counter>`, mode
/// `0o700`, created with [`std::fs::DirBuilder`] (never
/// `create_dir_all`, so a missing temp root fails instead of being
/// rebuilt) and retried on `AlreadyExists` up to
/// [`MAX_MOUNT_DIR_ATTEMPTS`].
///
/// The uuid is the security boundary (S40 slice 8): a purely sequential
/// name lets a local attacker plant a symlink or a world-writable
/// directory at the *next* name, and `mount` would then land on the
/// attacker's directory. A fresh v4 uuid is unpredictable, and `0o700`
/// keeps other users out even if a directory is left behind by a
/// crashed run. The pid/counter remain as human-readable diagnostics;
/// the single level keeps teardown to one [`std::fs::remove_dir`].
fn fresh_mount_dir() -> Result<PathBuf> {
    fresh_mount_dir_in(&std::env::temp_dir(), || {
        let id = MOUNT_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        format!("{}-{}", Uuid::new_v4().simple(), id)
    })
}

/// The test seam for [`fresh_mount_dir`]: an injected base directory and
/// suffix source. `create` (not `create_dir_all`) plus mode `0o700`
/// applies here too, so a fixture proves the real directory's
/// permissions and collision behaviour without touching the host temp.
fn fresh_mount_dir_in(base: &Path, mut suffix: impl FnMut() -> String) -> Result<PathBuf> {
    let pid = std::process::id();
    for _ in 0..MAX_MOUNT_DIR_ATTEMPTS {
        let dir = base.join(format!("furus-mount-{pid}-{}", suffix()));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(CoreError::io(&dir, error)),
        }
    }
    Err(CoreError::invalid(format!(
        "could not create a fresh mount directory under '{}' after {MAX_MOUNT_DIR_ATTEMPTS} attempts: the temp directory holds stale furus-mount entries",
        base.display()
    )))
}

/// Free bytes for unprivileged writers on the filesystem holding
/// `path`: `f_bavail * f_frsize` from [`rustix::fs::statvfs`].
/// `f_bavail` (not `f_bfree`) is what the copy pre-flight wants: blocks
/// the writer may actually use, not blocks the filesystem keeps in
/// reserve. The multiply saturates: an overflowing product means an
/// absurdly large filesystem, reported as `u64::MAX` rather than
/// wrapped.
fn statvfs_free(path: &Path) -> Result<u64> {
    let stats = rustix::fs::statvfs(path)
        .map_err(std::io::Error::from)
        .map_err(|error| CoreError::io(path, error))?;
    Ok(stats.f_bavail.saturating_mul(stats.f_frsize))
}

/// The mount guard: owns one mount of `source` on `dir` through `ops`,
/// with the single [`MountRecord`] taken out of a transient
/// [`Recorder`] (so the mount call happens exactly once and the
/// release reuses [`Recorder::unmount_all`] with its detach fallback
/// instead of duplicating the policy). `probe` answers `free_bytes`;
/// `released` plus `record: None` marks a completed teardown so a
/// second [`release`](Mounted::release) (or the [`Drop`]) is a no-op.
#[derive(Debug)]
pub struct Mounted<M: MountOps> {
    ops: M,
    dir: PathBuf,
    record: Option<MountRecord>,
    released: bool,
    probe: fn(&Path) -> Result<u64>,
}

impl<M: MountOps> Mounted<M> {
    /// Mount `source` on the existing directory `dir` as `fstype`
    /// through `ops`, answering `free_bytes` from `probe`. The test
    /// seam: the directory is supplied (a scratch subdir), never
    /// created here, and nothing here requires privilege when `ops` is
    /// a fake. The mount goes through a transient [`Recorder`] so the
    /// seam sees exactly one mount call; the single record is moved
    /// into the guard for the later [`Recorder::unmount_all`].
    pub(crate) fn mount_with_ops(
        source: &Path,
        dir: &Path,
        fstype: &str,
        mut ops: M,
        probe: fn(&Path) -> Result<u64>,
    ) -> Result<Self> {
        let record = {
            let mut recorder = Recorder::new(&mut ops as &mut dyn MountOps);
            recorder
                .mount(source, dir, Some(fstype))
                .map_err(|error| CoreError::io(dir, error))?;
            // Take the one record out: the transient recorder drops
            // with empty books (a no-op sweep), and the guard keeps the
            // record for its explicit release.
            let mut taken = std::mem::take(&mut recorder.mounted);
            match taken.pop() {
                Some(record) => record,
                None => {
                    return Err(CoreError::invalid(
                        "the mount recorder kept no record of a successful mount".to_string(),
                    ));
                }
            }
        };
        Ok(Self {
            ops,
            dir: dir.to_path_buf(),
            record: Some(record),
            released: false,
            probe,
        })
    }

    /// The mount-point directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Unmount explicitly and remove the mount-point directory: first
    /// [`Recorder::unmount_all`] (busy targets get the detach fallback
    /// there), then one [`std::fs::remove_dir`]. A second call is
    /// `Ok(())` without touching anything. An unmount failure returns
    /// the error and leaves the directory alone for a later attempt;
    /// a removal failure returns after the unmount already succeeded.
    pub fn release(&mut self) -> Result<()> {
        if self.released {
            return Ok(());
        }
        let Some(record) = self.record.take() else {
            self.released = true;
            return Ok(());
        };
        // Borrow the backend for the transient recorder: disjoint from
        // `record`/`released`/`dir`, so the guard keeps owning it.
        let unmount_result = {
            let mut recorder = Recorder::new(&mut self.ops as &mut dyn MountOps);
            recorder.mounted.push(record);
            let outcome = recorder
                .unmount_all()
                .map_err(|error| CoreError::io(&self.dir, error));
            // On failure the recorder keeps the failed entry (and
            // anything unreached): take it back before its drop runs,
            // so the drop sweeps nothing and the guard stays retryable.
            if outcome.is_err() {
                let mut remaining = std::mem::take(&mut recorder.mounted);
                if let Some(first) = remaining.pop() {
                    self.record = Some(first);
                }
            }
            outcome
        };
        unmount_result?;
        std::fs::remove_dir(&self.dir).map_err(|error| CoreError::io(&self.dir, error))?;
        self.released = true;
        Ok(())
    }
}

impl<M: MountOps> MountedPartition for Mounted<M> {
    fn path(&self) -> &Path {
        self.dir()
    }

    fn free_bytes(&self) -> Result<u64> {
        (self.probe)(&self.dir)
    }

    fn release(&mut self) -> Result<()> {
        self.release()
    }
}

impl<M: MountOps> Drop for Mounted<M> {
    /// Best-effort [`release`](Mounted::release): errors ignored, never
    /// panicking. After a successful explicit release this does
    /// nothing.
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Release any existing mount of `source` before the pipeline mounts
/// the node itself.
///
/// A desktop automounter mounts the freshly formatted partition as
/// soon as the kernel announces it, and ntfs3 refuses a second mount
/// of the same node with EBUSY — so mounting without releasing first
/// fails on a desktop session. Each table entry whose source names
/// `source` is unmounted once through
/// [`unmount_with_fallback`](super::unmount_with_fallback) (busy
/// targets get the detach fallback there); entries for other devices
/// are untouched. The syscall target is the entry's **raw** mountpoint
/// ([`MountEntry::unmount_path`](crate::mounts::MountEntry::unmount_path)),
/// never the report-sanitised one — a bind/stacked mount's real path
/// can contain characters the sanitiser rewrites, and unmounting the
/// sanitised spelling would target the wrong inode (S40 slice 8).
/// Targets go through [`unmount_order`] so a stacked mount is released
/// deepest-first with one attempt per distinct path. A failed release
/// reports a sanitised mount point it could not free.
fn release_existing_mounts(
    table: &MountTable,
    source: &Path,
    ops: &mut dyn MountOps,
) -> Result<()> {
    let wanted = source.display().to_string();
    let targets = unmount_order(
        table
            .entries()
            .iter()
            .filter(|entry| entry.source == wanted)
            .map(|entry| entry.mountpoint_raw.clone()),
    );
    for mountpoint in targets {
        let target = Path::new(&mountpoint);
        unmount_with_fallback(ops, target).map_err(|error| {
            // The raw path is the syscall identity, but a report string
            // must be sanitised before it reaches a log line.
            CoreError::io(PathBuf::from(device_text(&mountpoint)), error)
        })?;
    }
    Ok(())
}

/// Mount `source` (a partition node) for `filesystem` on a fresh
/// mount-point directory and return the owning guard.
///
/// The mount table comes from
/// [`MountTable::read_thread_mountinfo`], not `/proc/self/mountinfo`:
/// the helper runs its worker on a thread that may have unshared its
/// mount namespace, and the leader's table would then list mounts from
/// the wrong namespace. `thread_path`/`fallback_path` are the fixture
/// seam; production passes `None`/`None` for the kernel paths (S40
/// slice 8).
///
/// Refusals (an unwired filesystem) happen before the mount table is
/// read, before any directory is created and before any mount is
/// attempted; then any existing mount of the same node is released (a
/// desktop automounter mount would make the pipeline mount fail with
/// EBUSY), and only then is the fresh directory created and mounted. A
/// failed release reports the mount point it could not free; a failed
/// mount removes the directory it just created, so no empty mount point
/// is left behind.
pub fn mount(source: &Path, filesystem: &Filesystem) -> Result<Mounted<LiveOps>> {
    mount_with_mountinfo(source, filesystem, None, None)
}

/// The fixture seam for [`mount`]: injectable mountinfo paths so a test
/// can prove thread-self precedence without touching the host's mount
/// table or requiring privilege for the mount itself.
fn mount_with_mountinfo(
    source: &Path,
    filesystem: &Filesystem,
    thread_path: Option<&Path>,
    fallback_path: Option<&Path>,
) -> Result<Mounted<LiveOps>> {
    let fstype = fstype_of(filesystem)?;
    let table = MountTable::read_thread_mountinfo(thread_path, fallback_path)?;
    {
        let mut live = LiveOps;
        release_existing_mounts(&table, source, &mut live)?;
    }
    let dir = fresh_mount_dir()?;
    match Mounted::mount_with_ops(source, &dir, fstype, LiveOps, statvfs_free) {
        Ok(guard) => Ok(guard),
        Err(error) => {
            let _ = std::fs::remove_dir(&dir);
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::Mutex;

    use super::*;

    /// A recording [`MountOps`] with a shared call log (cloneable, so
    /// the test keeps observing after moving one clone into the
    /// guard), plus knobs for the failure branches. The fake never
    /// touches a real mount: `mount` records, `unmount` records and
    /// answers from the knobs.
    #[derive(Debug, Clone)]
    struct FakeOps {
        calls: Arc<Mutex<Vec<FakeCall>>>,
        busy: Vec<String>,
        locked: Vec<String>,
        detach_fails: bool,
    }

    /// The seam arguments as recorded.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum FakeCall {
        Mount {
            source: String,
            target: String,
            fstype: Option<String>,
        },
        Unmount {
            target: String,
            detach: bool,
        },
    }

    impl FakeOps {
        fn new() -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                busy: Vec::new(),
                locked: Vec::new(),
                detach_fails: false,
            }
        }

        fn mounts(&self) -> Vec<FakeCall> {
            self.calls
                .lock()
                .expect("fake log locks")
                .iter()
                .filter(|call| matches!(call, FakeCall::Mount { .. }))
                .cloned()
                .collect()
        }

        fn unmounts(&self) -> Vec<(String, bool)> {
            self.calls
                .lock()
                .expect("fake log locks")
                .clone()
                .into_iter()
                .filter_map(|call| match call {
                    FakeCall::Unmount { target, detach } => Some((target, detach)),
                    FakeCall::Mount { .. } => None,
                })
                .collect()
        }

        fn call_count(&self) -> usize {
            self.calls.lock().expect("fake log locks").len()
        }
    }

    impl MountOps for FakeOps {
        fn mount(&mut self, source: &Path, target: &Path, fstype: Option<&str>) -> io::Result<()> {
            self.calls
                .lock()
                .expect("fake log locks")
                .push(FakeCall::Mount {
                    source: source.display().to_string(),
                    target: target.display().to_string(),
                    fstype: fstype.map(str::to_string),
                });
            Ok(())
        }

        fn unmount(&mut self, target: &Path, detach: bool) -> io::Result<()> {
            // The release must unmount before removing the directory:
            // the mount point still exists at every unmount call.
            assert!(
                target.exists(),
                "unmount runs before the directory removal: {}",
                target.display()
            );
            let name = target.display().to_string();
            self.calls
                .lock()
                .expect("fake log locks")
                .push(FakeCall::Unmount {
                    target: name.clone(),
                    detach,
                });
            if self.locked.contains(&name) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "fake hard failure",
                ));
            }
            let busy_target = self.busy.contains(&name);
            if busy_target && (!detach || self.detach_fails) {
                return Err(io::Error::from(io::ErrorKind::ResourceBusy));
            }
            Ok(())
        }
    }

    /// A scratch mount-point subdir under `temp`: created here (the
    /// guard never creates in the fake path), removed by the guard's
    /// release.
    fn scratch_dir(temp: &tempfile::TempDir, name: &str) -> PathBuf {
        let dir = temp.path().join(name);
        std::fs::create_dir(&dir).expect("scratch mount point creates");
        dir
    }

    fn fake_free_bytes(_: &Path) -> Result<u64> {
        Ok(1_234_567)
    }

    fn failing_free_bytes(path: &Path) -> Result<u64> {
        Err(CoreError::io(
            path,
            io::Error::other("fake statvfs failure"),
        ))
    }

    /// Mount a fake guard over a scratch subdir; the caller keeps
    /// `fake` (a clone shares the log) for the assertions.
    fn fake_guard(
        temp: &tempfile::TempDir,
        name: &str,
        fstype: &str,
        fake: FakeOps,
        probe: fn(&Path) -> Result<u64>,
    ) -> Mounted<FakeOps> {
        let dir = scratch_dir(temp, name);
        let source = Path::new("/dev/furus-test-part");
        Mounted::mount_with_ops(source, &dir, fstype, fake, probe).expect("fake mount lands")
    }

    #[test]
    fn fake_mount_calls_once_with_vfat_and_releases_in_order() {
        let temp = tempfile::tempdir().expect("scratch fits");
        let fake = FakeOps::new();
        let dir = scratch_dir(&temp, "mnt");
        let source = Path::new("/dev/furus-test-part");
        let mut guard =
            Mounted::mount_with_ops(source, &dir, "vfat", fake.clone(), fake_free_bytes)
                .expect("fake mount lands");
        assert_eq!(guard.path(), dir);
        assert_eq!(guard.free_bytes().expect("probe answers"), 1_234_567);
        // The mount call happened exactly once, with the expected
        // source, dir and fstype.
        assert_eq!(
            fake.mounts(),
            [FakeCall::Mount {
                source: source.display().to_string(),
                target: dir.display().to_string(),
                fstype: Some("vfat".to_string()),
            }]
        );
        guard.release().expect("release unmounts");
        assert!(
            !dir.exists(),
            "release removes the directory after unmounting"
        );
        assert_eq!(fake.unmounts(), [(dir.display().to_string(), false)]);
        // A second release does nothing: no new seam calls, still Ok.
        let calls = fake.call_count();
        guard.release().expect("second release is Ok");
        assert_eq!(fake.call_count(), calls, "second release touches nothing");
        // The drop after a release does nothing either.
        drop(guard);
        assert_eq!(
            fake.call_count(),
            calls,
            "drop after release touches nothing"
        );
        // Exactly one mount across the whole life.
        assert_eq!(fake.mounts().len(), 1);
    }

    #[test]
    fn fake_mount_passes_exfat_through() {
        let temp = tempfile::tempdir().expect("scratch fits");
        let fake = FakeOps::new();
        let dir = scratch_dir(&temp, "mnt");
        let source = Path::new("/dev/furus-test-part");
        let mut guard =
            Mounted::mount_with_ops(source, &dir, "exfat", fake.clone(), fake_free_bytes)
                .expect("fake mount lands");
        assert_eq!(
            fake.mounts(),
            [FakeCall::Mount {
                source: source.display().to_string(),
                target: dir.display().to_string(),
                fstype: Some("exfat".to_string()),
            }]
        );
        guard.release().expect("release lands");
        assert_eq!(
            fake.mounts().len(),
            1,
            "the mount call happens exactly once"
        );
    }

    #[test]
    fn fake_mount_passes_ntfs3_through() {
        // `Ntfs` mounts as `ntfs3`: the seam sees the fstype the
        // mapping pins, exactly once.
        let temp = tempfile::tempdir().expect("scratch fits");
        let fake = FakeOps::new();
        let dir = scratch_dir(&temp, "mnt");
        let source = Path::new("/dev/furus-test-part");
        let mut guard =
            Mounted::mount_with_ops(source, &dir, "ntfs3", fake.clone(), fake_free_bytes)
                .expect("fake mount lands");
        assert_eq!(
            fake.mounts(),
            [FakeCall::Mount {
                source: source.display().to_string(),
                target: dir.display().to_string(),
                fstype: Some("ntfs3".to_string()),
            }]
        );
        guard.release().expect("release lands");
        assert_eq!(
            fake.mounts().len(),
            1,
            "the mount call happens exactly once"
        );
    }

    #[test]
    fn drop_without_release_still_unmounts() {
        let temp = tempfile::tempdir().expect("scratch fits");
        let fake = FakeOps::new();
        let dir = scratch_dir(&temp, "mnt");
        let source = Path::new("/dev/furus-test-part");
        {
            let _guard =
                Mounted::mount_with_ops(source, &dir, "vfat", fake.clone(), fake_free_bytes)
                    .expect("fake mount lands");
            // No explicit release: the drop below owns the teardown.
        }
        assert_eq!(fake.unmounts(), [(dir.display().to_string(), false)]);
        assert!(!dir.exists(), "the drop removes the directory too");
        assert_eq!(fake.mounts().len(), 1);
    }

    #[test]
    fn busy_target_gets_the_detach_fallback() {
        let temp = tempfile::tempdir().expect("scratch fits");
        let mut fake = FakeOps::new();
        let dir = scratch_dir(&temp, "mnt");
        fake.busy = vec![dir.display().to_string()];
        let source = Path::new("/dev/furus-test-part");
        let mut guard =
            Mounted::mount_with_ops(source, &dir, "vfat", fake.clone(), fake_free_bytes)
                .expect("fake mount lands");
        guard.release().expect("busy unmounts detached");
        assert_eq!(
            fake.unmounts(),
            [
                (dir.display().to_string(), false),
                (dir.display().to_string(), true),
            ]
        );
        assert!(!dir.exists());
    }

    #[test]
    fn unmount_failure_surfaces_in_release_and_is_swallowed_by_drop() {
        // Explicit release surfaces the failure and leaves the
        // directory alone for a later attempt.
        let temp = tempfile::tempdir().expect("scratch fits");
        let mut fake = FakeOps::new();
        let dir = scratch_dir(&temp, "mnt");
        fake.locked = vec![dir.display().to_string()];
        let source = Path::new("/dev/furus-test-part");
        let mut guard =
            Mounted::mount_with_ops(source, &dir, "vfat", fake.clone(), fake_free_bytes)
                .expect("fake mount lands");
        let error = guard
            .release()
            .expect_err("a hard unmount failure surfaces");
        let text = error.to_string();
        assert!(text.contains(&dir.display().to_string()), "{text}");
        assert!(text.is_ascii(), "{text}");
        assert!(dir.exists(), "a failed release leaves the directory alone");
        // The failed guard stays retryable: unlocking then releasing
        // finishes the teardown with no second mount call.
        guard.ops.locked.clear();
        guard.release().expect("the retry lands");
        assert!(!dir.exists());
        assert_eq!(fake.mounts().len(), 1);

        // The drop swallows the same failure (no panic): the directory
        // is left alone, and the test completing is the proof.
        let temp = tempfile::tempdir().expect("scratch fits");
        let mut fake = FakeOps::new();
        let dir = scratch_dir(&temp, "mnt2");
        fake.locked = vec![dir.display().to_string()];
        {
            let _guard =
                Mounted::mount_with_ops(source, &dir, "vfat", fake.clone(), fake_free_bytes)
                    .expect("fake mount lands");
        }
        assert!(
            dir.exists(),
            "the drop leaves the directory after a failed unmount"
        );
        assert_eq!(fake.mounts().len(), 1);
    }

    #[test]
    fn free_bytes_come_from_the_injected_probe() {
        let temp = tempfile::tempdir().expect("scratch fits");
        let fake = FakeOps::new();
        let mut guard = fake_guard(&temp, "mnt", "vfat", fake, fake_free_bytes);
        assert_eq!(guard.free_bytes().expect("probe answers"), 1_234_567);
        // Through the core trait object too.
        let trait_object: &dyn MountedPartition = &guard;
        assert_eq!(trait_object.free_bytes().expect("trait answers"), 1_234_567);
        assert_eq!(trait_object.path(), guard.path());
        guard.release().expect("release lands");

        // A failing probe surfaces instead of a number.
        let fake = FakeOps::new();
        let mut guard = fake_guard(&temp, "mnt2", "vfat", fake, failing_free_bytes);
        let error = guard.free_bytes().expect_err("a failing probe surfaces");
        assert!(error.to_string().contains("fake statvfs"), "{error:?}");
        guard.release().expect("release lands");
    }

    #[test]
    fn fstype_mapping_maps_fat32_exfat_and_ntfs() {
        assert_eq!(fstype_of(&Filesystem::Fat32).expect("fat32 maps"), "vfat");
        assert_eq!(fstype_of(&Filesystem::Exfat).expect("exfat maps"), "exfat");
        assert_eq!(
            fstype_of(&Filesystem::Ntfs).expect("ntfs maps"),
            "ntfs3",
            "ntfs mounts through the in-kernel read-write driver"
        );
        for filesystem in [Filesystem::Ext4, Filesystem::Udf] {
            let error = fstype_of(&filesystem).expect_err("unwired filesystems refuse");
            let text = error.to_string();
            let name = match filesystem {
                Filesystem::Ext4 => "ext4",
                Filesystem::Udf => "udf",
                _ => "unreachable",
            };
            assert!(text.contains(name), "{text}");
            assert!(text.contains("ntfs"), "the refusal lists ntfs: {text}");
            assert!(text.is_ascii(), "{text}");
        }
        // The remaining tool-based variants refuse the same way.
        for filesystem in [Filesystem::Ext2, Filesystem::Ext3] {
            let error = fstype_of(&filesystem).expect_err("ext2/3 refuse too");
            assert!(error.to_string().is_ascii());
        }
    }

    #[test]
    fn mount_refuses_unwired_filesystems_before_mounting_anything() {
        // The refusal happens before any directory is created or any
        // mount is attempted, so these run unprivileged: `LiveOps`
        // never sees the call.
        for filesystem in [Filesystem::Ext4, Filesystem::Udf] {
            let error = mount(Path::new("/dev/furus-test-part"), &filesystem).expect_err("refuses");
            let name = match filesystem {
                Filesystem::Ext4 => "ext4",
                Filesystem::Udf => "udf",
                _ => "unreachable",
            };
            let text = error.to_string();
            assert!(text.contains(name), "{text}");
            assert!(text.is_ascii(), "{text}");
        }
    }

    #[test]
    fn pre_mount_release_frees_only_the_same_node_in_table_order() {
        // The desktop automounter case: the same node mounted twice
        // (two mountpoints, standing in for /run/media/u/A and
        // /run/media/u/B) plus one unrelated device. The helper must
        // release exactly the two matching mounts, in table order.
        let temp = tempfile::tempdir().expect("scratch fits");
        let first_mp = temp.path().join("a");
        std::fs::create_dir(&first_mp).expect("scratch mountpoint creates");
        let second_mp = temp.path().join("b");
        std::fs::create_dir(&second_mp).expect("scratch mountpoint creates");
        let other_mp = temp.path().join("other");
        std::fs::create_dir(&other_mp).expect("scratch mountpoint creates");
        let node = "/dev/furus-test-part";
        let text = format!(
            "1 0 8:1 / {} rw - vfat {} rw\n2 0 8:2 / {} rw - vfat /dev/other rw\n3 0 8:1 / {} rw - vfat {} rw\n",
            first_mp.display(),
            node,
            other_mp.display(),
            second_mp.display(),
            node
        );
        let table = crate::mounts::MountTable::parse(&text).expect("fixture table parses");
        let mut fake = FakeOps::new();
        release_existing_mounts(&table, Path::new(node), &mut fake).expect("releases land");
        assert_eq!(
            fake.unmounts(),
            vec![
                (first_mp.display().to_string(), false),
                (second_mp.display().to_string(), false),
            ],
            "releases exactly the same node mounts in table order"
        );

        // A table with no entry for the node releases nothing.
        let clean_text = format!("1 0 8:2 / {} rw - vfat /dev/other rw\n", other_mp.display());
        let clean = crate::mounts::MountTable::parse(&clean_text).expect("fixture table parses");
        let mut clean_fake = FakeOps::new();
        release_existing_mounts(&clean, Path::new(node), &mut clean_fake).expect("no match is ok");
        assert!(
            clean_fake.unmounts().is_empty(),
            "no entry for the node releases nothing"
        );
    }

    #[test]
    fn pre_mount_release_failure_names_the_mountpoint() {
        let temp = tempfile::tempdir().expect("scratch fits");
        let first_mp = temp.path().join("a");
        std::fs::create_dir(&first_mp).expect("scratch mountpoint creates");
        let node = "/dev/furus-test-part";
        let text = format!("1 0 8:1 / {} rw - vfat {} rw\n", first_mp.display(), node);
        let table = crate::mounts::MountTable::parse(&text).expect("fixture table parses");
        let mut fake = FakeOps::new();
        fake.locked = vec![first_mp.display().to_string()];
        let error = release_existing_mounts(&table, Path::new(node), &mut fake)
            .expect_err("a hard unmount failure surfaces");
        let text = error.to_string();
        assert!(text.contains(&first_mp.display().to_string()), "{text}");
        assert!(text.is_ascii(), "{text}");
    }

    #[test]
    fn fresh_mount_dirs_are_single_level_pid_namespaced_and_distinct() {
        // Two fresh dirs share the temp parent (single level), carry
        // the pid, and never repeat: the counter moves even back to
        // back.
        let first = fresh_mount_dir().expect("first creates");
        let second = fresh_mount_dir().expect("second creates");
        assert_ne!(first, second);
        for dir in [&first, &second] {
            assert_eq!(
                dir.parent().expect("single level has a parent"),
                std::env::temp_dir().as_path()
            );
            let name = dir
                .file_name()
                .expect("single level has a name")
                .to_string_lossy();
            assert!(name.contains(&std::process::id().to_string()), "{name}");
            assert!(name.starts_with("furus-mount-"), "{name}");
            assert!(dir.is_dir());
        }
        std::fs::remove_dir(&first).expect("cleanup removes");
        std::fs::remove_dir(&second).expect("cleanup removes");
    }

    #[test]
    fn pre_mount_release_uses_the_raw_mountpoint_and_deepest_first_order() {
        let temp = tempfile::tempdir().expect("scratch fits");
        let base = temp.path().join("media");
        let deep = base.join("my\tstick"); // a literal tab, as in a bind mount
        std::fs::create_dir_all(&deep).expect("raw mountpoint dirs create");
        let node = "/dev/furus-test-part";
        // The kernel spells a literal tab in a field as `\011`.
        let escaped = deep.display().to_string().replace('\t', "\\011");
        let text = format!(
            "1 0 8:1 / {} rw - vfat {node} rw\n\
             2 0 8:2 / {} rw - vfat {node} rw\n",
            escaped,
            base.display()
        );
        let table = crate::mounts::MountTable::parse(&text).expect("fixture parses");
        let mut fake = FakeOps::new();
        release_existing_mounts(&table, Path::new(node), &mut fake).expect("releases land");
        assert_eq!(
            fake.unmounts(),
            vec![
                (deep.display().to_string(), false),
                (base.display().to_string(), false),
            ],
            "the decoded raw path is the syscall target, children before parents"
        );
    }

    #[test]
    fn mount_uses_the_thread_table_and_falls_back_only_when_it_is_absent() {
        let scratch = tempfile::tempdir().expect("scratch");
        let thread = scratch.path().join("thread");
        let fallback = scratch.path().join("fallback");
        let node = "/dev/furus-test-part";
        // The authoritative (thread) table carries a stale mount of the
        // node at a directory that is not really mounted: the release
        // fails there, before any real mount/dir creation. That proves
        // the thread table was used without needing privilege.
        let thread_mp = scratch.path().join("from-thread");
        std::fs::write(
            &thread,
            format!("1 0 8:1 / {} rw - vfat {node} rw\n", thread_mp.display()),
        )
        .expect("thread fixture");
        std::fs::write(&fallback, "1 0 8:2 / / rw - vfat /dev/other rw\n")
            .expect("fallback fixture");
        let error = mount_with_mountinfo(
            Path::new(node),
            &Filesystem::Fat32,
            Some(&thread),
            Some(&fallback),
        )
        .expect_err("the stale mount surfaces from the thread table");
        assert!(
            error.to_string().contains(&thread_mp.display().to_string()),
            "the thread mountpoint is named: {error}"
        );

        // A corrupt authoritative table is never hidden by a valid
        // fallback: that could release mounts from the wrong namespace.
        std::fs::write(&thread, "not mountinfo").expect("corrupt thread fixture");
        let error = mount_with_mountinfo(
            Path::new(node),
            &Filesystem::Fat32,
            Some(&thread),
            Some(&fallback),
        )
        .expect_err("a corrupt thread table refuses");
        assert!(error.to_string().contains("malformed"), "{error}");

        // With the thread path absent the fallback is authoritative.
        std::fs::remove_file(&thread).expect("simulate no thread-self");
        let fallback_mp = scratch.path().join("from-fallback");
        std::fs::write(
            &fallback,
            format!("1 0 8:2 / {} rw - vfat {node} rw\n", fallback_mp.display()),
        )
        .expect("fallback fixture with a stale mount");
        let error = mount_with_mountinfo(
            Path::new(node),
            &Filesystem::Fat32,
            Some(&thread),
            Some(&fallback),
        )
        .expect_err("the fallback's stale mount surfaces");
        assert!(
            error
                .to_string()
                .contains(&fallback_mp.display().to_string()),
            "the fallback mountpoint is named: {error}"
        );
    }

    #[test]
    fn fresh_mount_dir_in_retries_a_collision_and_sets_0700() {
        let scratch = tempfile::tempdir().expect("scratch");
        let pid = std::process::id();
        let planted = scratch.path().join(format!("furus-mount-{pid}-taken"));
        std::fs::create_dir(&planted).expect("plant the collision");
        let mut suffixes = ["taken".to_owned(), "fresh".to_owned()].into_iter();
        let made = fresh_mount_dir_in(scratch.path(), || {
            suffixes.next().expect("the test supplies two suffixes")
        })
        .expect("the second name is free");
        assert_eq!(
            made,
            scratch.path().join(format!("furus-mount-{pid}-fresh")),
            "the collision was retried with the next suffix"
        );
        let mode = std::fs::metadata(&made).expect("metadata").mode() & 0o777;
        assert_eq!(mode, 0o700, "only the owner may enter a mount directory");
    }

    #[test]
    fn fresh_mount_dir_in_gives_up_after_the_attempt_budget() {
        let scratch = tempfile::tempdir().expect("scratch");
        let pid = std::process::id();
        // Every name the suffix source produces is already occupied.
        for attempt in 0..MAX_MOUNT_DIR_ATTEMPTS {
            std::fs::create_dir(
                scratch
                    .path()
                    .join(format!("furus-mount-{pid}-occupied-{attempt}")),
            )
            .expect("plant a collision");
        }
        let mut used = 0;
        let error = fresh_mount_dir_in(scratch.path(), || {
            let suffix = format!("occupied-{used}");
            used += 1;
            suffix
        })
        .expect_err("every attempt collides");
        assert_eq!(used, MAX_MOUNT_DIR_ATTEMPTS, "one attempt per name");
        assert!(
            error.to_string().contains("stale furus-mount"),
            "the refusal names the stuck temp directory: {error}"
        );
    }
}
