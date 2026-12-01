//! Session directories and the single-session lock (S06).
//!
//! One helper run owns one artefact tree under [`SESSION_ROOT`]
//! (`/run/furus-linux` on a real box):
//!
//! ```text
//! /run/furus-linux/          root (main passes SESSION_ROOT here)
//! ├── .lock                  single-session lock; ASCII decimal pid + \n
//! └── <32-hex-id>/           one session, mode 0700
//!     ├── pid                this run's pid, ASCII decimal + \n
//!     └── plan.json          the canonical plan bytes this run executes
//! ```
//!
//! The lock protocol in one paragraph, because it is the contract that
//! keeps two helpers from ever driving the box at once (PLAN §6 "one
//! session at a time"): root/`.lock` is opened **once** with `O_CREAT`
//! (and `O_NOFOLLOW`) and one exclusive `flock` is held on that single
//! fd for the whole run. The file stores *the locking run's own pid* —
//! chosen over a pid in the session directory because the lock may
//! already be the only on-disk trace of a run that died before it got a
//! session id. A second helper's non-blocking `flock` fails while a
//! live run holds the lock (fail with code `"busy"`, naming the pid
//! written there when it can be read). When a holder dies the kernel
//! drops its flock automatically, so the next opener takes the **same
//! inode** and overwrites the stale pid in place. The lock file is
//! never unlinked: unlinking a path another process still holds a
//! flock on would let that process and a fresh claimant both own a
//! lock, which is the race this protocol exists to prevent.
//!
//! [`sweep`] runs before every claim and clears the crash leftovers
//! this implies: session directories whose `pid` names a dead process.
//! It never touches `.lock` (only the flock decides ownership), never
//! follows symlinks (`symlink_metadata` throughout), never removes
//! anything that is not a directory directly under `root`, and ignores
//! errors that merely mean "already gone" — two helpers sweeping
//! concurrently is a normal race, not an incident.

use std::fmt;
use std::fs;
use std::io;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::path::PathBuf;

use furus_core::error::CoreError;
use furus_core::text::device_text;
use furus_proto::Plan;
use rustix::fs::FlockOperation;

/// The default session root a real helper uses. [`Session::create`]
/// deliberately takes the root as a parameter so the unit tests can
/// point it at a scratch `tempfile` directory instead.
pub const SESSION_ROOT: &str = "/run/furus-linux";

/// Bytes of session randomness: 16 drawn → 32 hex characters.
const ID_BYTES: usize = 16;
/// Name of the single-session lock inside `root` (dot-prefixed, so a
/// directory listing of the session root shows only sessions).
const LOCK_NAME: &str = ".lock";
/// Name of the plan copy inside a session directory.
const PLAN_FILENAME: &str = "plan.json";
/// Name of the pid record inside a session directory.
const PID_FILENAME: &str = "pid";
/// The entropy source for session ids. Never a predictable fallback:
/// an open or short-read failure is a hard error, never a made-up id.
const RANDOM_SOURCE: &str = "/dev/urandom";

/// A session id: 32 lowercase hex characters from 16 fresh random
/// bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionId {
    hex: String,
}

impl SessionId {
    /// The hex form: the directory name and every event's `session`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.hex
    }

    /// Consume the id into the opaque hex string.
    fn into_inner(self) -> String {
        self.hex
    }

    /// Draw 16 random bytes and hex-encode them (lowercase).
    ///
    /// This fails hard — never falls back, never truncates, never
    /// yields a "best effort" id — when the entropy source cannot be
    /// opened or delivers fewer bytes than requested: a predictable
    /// session id would let a second helper mistake someone else's
    /// session directory for its own.
    fn generate() -> Result<Self, SessionError> {
        let mut bytes = [0u8; ID_BYTES];
        fs::File::open(RANDOM_SOURCE)
            .and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(|source| SessionError::random(&source))?;
        // String's fmt::Write is infallible; its Result is a
        // trait-bound artefact, hence the discard.
        let mut hex = String::with_capacity(ID_BYTES * 2);
        for &byte in &bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        Ok(Self { hex })
    }
}

/// Errors of the session half, shaped like
/// [`Reject`](crate::validate::Reject) (code plus ASCII message)
/// because `CoreError` carries no machine-readable code. The codes are
/// stable snake_case strings a front end keys off: `"busy"` (another
/// live session holds the lock), `"random"` (`/dev/urandom` failed —
/// session ids are never guessed) and `"io"` (everything
/// filesystem-side: root, session or lock creation, pid/plan writes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionError {
    /// Machine-readable class, e.g. `"busy"`.
    pub code: String,
    /// ASCII explanation for the human half (sanitised on the way in).
    pub message: String,
}

impl SessionError {
    fn io(path: &Path, what: &str, source: io::Error) -> Self {
        Self {
            code: "io".to_string(),
            message: device_text(&format!("cannot {what} {}: {source}", path.display())),
        }
    }

    fn random(source: &io::Error) -> Self {
        Self {
            code: "random".to_string(),
            message: device_text(&format!(
                "cannot read the session id from {RANDOM_SOURCE}: {source}"
            )),
        }
    }

    /// The single-session lock is held — by a live process (its pid is
    /// named in the message when it could be read) or by a claim whose
    /// owner could not be read even after one clean retry.
    fn busy(pid: Option<u32>) -> Self {
        let tail = match pid {
            Some(pid) => format!("pid {pid}"),
            None => "its owner cannot be read".to_string(),
        };
        Self {
            code: "busy".to_string(),
            message: format!("another session is running ({tail})"),
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SessionError {}

/// Bridge into [`CoreError`] for callers that only speak furus-core
/// errors; the session wording survives there (`CoreError` has no code
/// slot, so under this bridge the class lives in the message only).
impl From<SessionError> for CoreError {
    fn from(err: SessionError) -> Self {
        CoreError::invalid(err.message)
    }
}

/// One live session: id, directory and the one fd holding the lock.
#[derive(Debug)]
pub struct Session {
    id: String,
    /// The path [`Drop`] cleans up, stored as built (never re-derived
    /// at drop time) so buggy re-derivation can never widen the
    /// cleanup to the root.
    dir: PathBuf,
    /// Declared last so the flock outlives every cleanup step: dropping
    /// this file is what releases the lock. The `.lock` path itself is
    /// deliberately left in place for the next run to reclaim in place.
    _lock: SessionLock,
}

/// The single-session flock, held on the one fd opened for `.lock`.
/// There is no `Drop` impl on purpose: closing the fd releases the
/// kernel lock, and unlinking the path here would race a new claimant.
#[derive(Debug)]
struct SessionLock {
    // Kept solely to hold the flock; closing it releases the lock.
    _file: fs::File,
}

impl Session {
    /// Claim the single-session lock and prepare the session directory
    /// for `plan`.
    ///
    /// `plan` is the canonical plan JSON the run executes; a **save**
    /// run (S40 4.16 slice 9b) has no plan — its request rides the
    /// `StartSave` D-Bus call — and passes `None`, which records only
    /// the pid (there is nothing to seal).
    ///
    /// Fail-closed properties (PLAN §2): the session id comes from
    /// fresh entropy or the run aborts; the directory mode is 0700
    /// regardless of the umask; the plan copy is the canonical JSON the
    /// confirm hash covers (so an executor, S17+, can prove it runs the
    /// validated bytes); and any failure after the lock was claimed
    /// releases the lock again, so an EACCES can never wedge the box.
    pub fn create(root: &Path, plan: Option<&Plan>) -> Result<Session, SessionError> {
        // Fresh randomness first: a run without a real id aborts before
        // it touches any filesystem state.
        let id = SessionId::generate()?;
        fs::create_dir_all(root).map_err(|source| SessionError::io(root, "create", source))?;
        // The root itself is where live session ids are listed, so it is
        // owner-only too — a session id is a cancellation handle, and
        // nobody but root has business enumerating them.
        ensure_owner_only(root)?;
        // Dead-run leftovers go away before the lock is claimed.
        sweep(root);

        let lock_path = root.join(LOCK_NAME);
        let lock = claim_lock(&lock_path).map_err(ClaimFailure::into_error)?;

        let dir = root.join(id.as_str());
        if let Err(err) = prepare_dir(&dir, plan) {
            // The lock and any partial directory are ours alone;
            // returning drops the flock, so no other run is wedged.
            let _ = fs::remove_dir_all(&dir);
            return Err(err);
        }

        Ok(Session {
            id: id.into_inner(),
            dir,
            _lock: lock,
        })
    }

    /// The session id (echoed as `session` in every emitted event).
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The session directory (`root/<id>`, mode 0700).
    #[allow(dead_code)] // consumers: unit tests now, the executor proof path in S17
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Where the canonical plan copy lives, for executors (S17+) that
    /// want to prove they run the validated bytes.
    #[allow(dead_code)] // consumed by the writing executor in S17; tests pin it meanwhile
    #[must_use]
    pub fn plan_path(&self) -> PathBuf {
        self.dir.join(PLAN_FILENAME)
    }
}

impl Drop for Session {
    /// Remove the session directory, best effort. The lock file stays:
    /// its inode is the rendezvous, and dropping `_lock` releases the
    /// flock. Unlinking the path here could remove a new owner's lock.
    ///
    /// Every error is ignored — cleanup runs on the way out of failed
    /// runs and must never mask an original error with a panic. Only
    /// the directory path stored at creation is touched; the root and
    /// the lock are never removed.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Why a claim could not be taken: a live holder (its pid when
/// readable) or a filesystem failure. A successful claim carries its
/// [`SessionLock`] so `Session::create` can keep the flock alive.
#[derive(Debug)]
enum ClaimFailure {
    Busy(Option<u32>),
    Broken(SessionError),
}

impl ClaimFailure {
    fn into_error(self) -> SessionError {
        match self {
            Self::Busy(pid) => SessionError::busy(pid),
            Self::Broken(err) => err,
        }
    }

    fn broken(lock: &Path, source: io::Error) -> Self {
        Self::Broken(SessionError::io(lock, "create the session lock", source))
    }
}

/// Take the lock for this run (see the module docs for the protocol).
/// The path is opened once and the same fd holds the flock throughout;
/// neither this function nor `sweep` ever unlinks it.
fn claim_lock(lock: &Path) -> Result<SessionLock, ClaimFailure> {
    let mut file = lock_open(lock).map_err(|source| ClaimFailure::broken(lock, source))?;
    if let Err(source) = rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
        return Err(if source.kind() == io::ErrorKind::WouldBlock {
            // A live holder owns this inode; its pid text is only a
            // hint for the message, never the authority to take over.
            ClaimFailure::Busy(read_pid_text(lock))
        } else {
            ClaimFailure::broken(lock, source.into())
        });
    }
    // We own the inode now. Overwrite whatever a crashed holder left
    // (including a partially written pid) in place; killing the lock
    // file would let a dying holder and a new claimant both succeed.
    if let Err(source) = write_claim(&mut file) {
        return Err(ClaimFailure::broken(lock, source));
    }
    Ok(SessionLock { _file: file })
}

/// Replace the lock's pid with this run's, from offset zero, in place.
fn write_claim(file: &mut fs::File) -> io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(format!("{}\n", std::process::id()).as_bytes())?;
    file.flush()
}

/// Open the lock path exactly once, refusing a symlink plant at the
/// kernel boundary: a root helper must never write its pid through a
/// link planted by another user.
fn lock_open(lock: &Path) -> io::Result<fs::File> {
    let fd = rustix::fs::open(
        lock,
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::from_raw_mode(0o600),
    )?;
    Ok(fs::File::from(fd))
}

/// Make the session root owner-only, tolerating a directory that is
/// already 0700 (the common case after the first run).
fn ensure_owner_only(root: &Path) -> Result<(), SessionError> {
    match fs::set_permissions(root, fs::Permissions::from_mode(0o700)) {
        Ok(()) => Ok(()),
        // A root we do not own cannot be re-moded; that is fine as long
        // as it is already closed.
        Err(err) => match fs::metadata(root) {
            Ok(meta) if meta.permissions().mode() & 0o777 == 0o700 => Ok(()),
            _ => Err(SessionError::io(root, "set the 0700 mode on", err)),
        },
    }
}

/// Build the session directory: the box, its mode, the pid record and —
/// when a plan was given — the canonical plan copy. Everything it does
/// is per-session state under `dir`; on failure `create` removes the
/// partial directory.
fn prepare_dir(dir: &Path, plan: Option<&Plan>) -> Result<(), SessionError> {
    fs::create_dir(dir)
        .map_err(|source| SessionError::io(dir, "create the session directory", source))?;
    // The umask must never loosen the session directory.
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|source| SessionError::io(dir, "set the 0700 mode on", source))?;
    fs::write(dir.join(PID_FILENAME), format!("{}\n", std::process::id()))
        .map_err(|source| SessionError::io(dir, "record the run's pid in", source))?;
    let Some(plan) = plan else {
        // A save session carries no plan: its request rode the D-Bus
        // call, and there is nothing to seal or re-read later.
        return Ok(());
    };
    // Canonical compact JSON, exactly what `Plan::confirm` hashes.
    let bytes = serde_json::to_vec(plan).map_err(|source| SessionError {
        code: "io".to_string(),
        message: device_text(&format!("cannot serialise the session plan: {source}")),
    })?;
    fs::write(dir.join(PLAN_FILENAME), &bytes)
        .map_err(|source| SessionError::io(dir, "copy the plan into", source))?;
    Ok(())
}

/// Best-effort cleanup of dead-run leftovers: every session directory
/// whose `pid` names a dead process. The `.lock` file is deliberately
/// left alone — only its flock owner may replace its contents, and
/// unlinking it here would race a live claim (see the module docs).
/// Never follows symlinks, never touches anything that is not a
/// directory directly under `root`, and ignores "already gone" errors.
pub fn sweep(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return; // nothing to list (the root is yet to be created et al)
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            // Not a name we can reason about; only UTF-8 names below
            // are ever considered, and only a dead pid makes one
            // removable.
            continue;
        };
        if name == LOCK_NAME {
            continue;
        }
        let path = entry.path();
        // lstat: a symlink (even one pointing at a directory) is never
        // a session of ours — no traversal, no removal through it.
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        // An unreadable or missing pid proves nothing (fail closed):
        // leave the directory for a run that still exists.
        let Some(pid) = read_pid_text(&path.join(PID_FILENAME)) else {
            continue;
        };
        if pid_alive(pid) {
            continue;
        }
        let _ = fs::remove_dir_all(&path);
    }
}

/// `true` while `/proc/<pid>` exists — the kernel's own answer to "is
/// this holder still running".
fn pid_alive(pid: u32) -> bool {
    Path::new("/proc").join(pid.to_string()).exists()
}

/// The pid a lock or session `pid` file states, when it states one.
fn read_pid_text(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::process;

    use furus_proto::DeviceRef;
    use furus_proto::Filesystem;
    use furus_proto::ImageKind;
    use furus_proto::ImageRef;
    use furus_proto::Options;
    use furus_proto::Plan;
    use furus_proto::Scheme;
    use furus_proto::Step;
    use furus_proto::Target;

    use super::ClaimFailure;
    use super::SESSION_ROOT;
    use super::Session;
    use super::SessionId;
    use super::claim_lock;
    use super::sweep;

    // The pin: the default root is the documented one.
    #[test]
    fn session_root_const_matches_the_documented_path() {
        assert_eq!(SESSION_ROOT, "/run/furus-linux");
    }

    /// A minimal, schema-valid plan for the session half (the
    /// validation rules live in `validate`'s tests; here the plan is
    /// opaque cargo the session copies around).
    fn sample_plan() -> Plan {
        Plan {
            version: furus_proto::PLAN_VERSION,
            created_by: "furus-helper tests".to_string(),
            device: DeviceRef {
                path: "/dev/sdz".to_string(),
                block_device: true,
                size_bytes: Some(8),
                serial: None,
                model: None,
                sysfs: None,
            },
            image: ImageRef {
                path: "x.iso".to_string(),
                size_bytes: 4,
                sha256: "0".repeat(64),
                kind: ImageKind::Raw,
            },
            options: Options {
                scheme: Scheme::Mbr,
                target: Target::Uefi,
                filesystem: Filesystem::Fat32,
                label: None,
                cluster_bytes: None,
                quick_format: false,
                bad_blocks: false,
                verify: false,
                persistence: false,
                show_all: false,
                confirmed_serial: None,
                msdos_dir: None,
                windows_customization: None,
                wim_image_index: None,
                runtime_validation: false,
                extended_label: false,
            },
            steps: vec![Step::Finalize],
            confirm: String::new(),
        }
    }

    // -- SessionId -------------------------------------------------------

    #[test]
    fn session_id_is_fresh_lowercase_hex() {
        let first = SessionId::generate().expect("entropy source readable");
        assert_eq!(first.as_str().len(), 32, "16 bytes → 32 hex chars");
        assert!(
            first
                .as_str()
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "lowercase hex only: {}",
            first.as_str()
        );
        let second = SessionId::generate().expect("entropy again");
        assert_ne!(
            first.as_str(),
            second.as_str(),
            "two draws must never collide"
        );
    }

    #[test]
    fn the_session_root_is_owner_only() {
        let scratch = tempfile::tempdir().expect("scratch dir");
        let root = scratch.path().join("run");
        let plan = sample_plan();

        let session = Session::create(&root, Some(&plan)).expect("a fresh root claims the lock");
        let meta = fs::metadata(&root).expect("root exists");
        assert_eq!(
            meta.mode() & 0o777,
            0o700,
            "live session ids are a cancellation handle: root only"
        );
        drop(session);
    }

    // -- Session::create -------------------------------------------------

    #[test]
    fn create_builds_a_0700_dir_with_pid_and_canonical_plan_copy() {
        let scratch = tempfile::tempdir().expect("scratch dir");
        let root = scratch.path();
        let plan = sample_plan();

        let session =
            Session::create(root, Some(&plan)).expect("a fresh root claims the lock at once");

        assert_eq!(session.id().len(), 32, "the id rides on the session");
        let meta = fs::symlink_metadata(session.dir()).expect("session dir exists");
        assert!(
            meta.is_dir(),
            "the session artefact is a real directory, not a link"
        );
        assert_eq!(
            meta.mode() & 0o777,
            0o700,
            "0700 no matter what the umask says"
        );
        assert_eq!(
            fs::read_to_string(session.dir().join("pid")).expect("pid file"),
            format!("{}\n", process::id()),
            "the pid record names this run"
        );
        let plan_bytes = fs::read(session.plan_path()).expect("plan copy");
        assert_eq!(
            plan_bytes,
            serde_json::to_vec(&plan).expect("canonical serialisation"),
            "plan.json holds the canonical compact bytes"
        );
    }

    #[test]
    fn second_create_while_the_first_is_alive_is_busy() {
        let scratch = tempfile::tempdir().expect("scratch dir");
        let root = scratch.path();
        let plan = sample_plan();
        let first = Session::create(root, Some(&plan)).expect("first session claims");

        let err =
            Session::create(root, Some(&plan)).expect_err("the lock is held by the first run");
        assert_eq!(err.code, "busy");
        assert!(
            err.message.contains("another session is running"),
            "the message names the condition: {}",
            err.message
        );
        assert!(
            err.message.contains(&process::id().to_string()),
            "the message names the holder pid: {err}"
        );

        // The refused run left no session directory behind.
        let lock_name = std::ffi::OsString::from(".lock");
        let dirs: Vec<std::path::PathBuf> = fs::read_dir(root)
            .expect("root lists")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name() != lock_name)
            .map(|entry| entry.path())
            .collect();
        assert_eq!(dirs, vec![first.dir().to_path_buf()], "one session only");
    }

    #[test]
    fn drop_removes_the_session_dir_but_keeps_the_lock_inode() {
        let scratch = tempfile::tempdir().expect("scratch dir");
        let root = scratch.path();
        let session = Session::create(root, Some(&sample_plan())).expect("fresh session");
        let dir_path = session.dir().to_path_buf();
        let lock = root.join(".lock");
        assert!(dir_path.exists());
        assert!(lock.exists());
        let inode = fs::metadata(&lock).expect("lock exists").ino();

        drop(session); // explicit: this is the contract under test
        assert!(!dir_path.exists(), "the session directory is gone");
        assert!(lock.exists(), "the lock inode stays for in-place reclaim");
        assert_eq!(fs::metadata(&lock).expect("lock remains").ino(), inode);
        assert!(root.exists(), "the root itself is never removed");
        // The flock was released by dropping the session: the same
        // path is claimable again without unlinking anything.
        let reclaimed = claim_lock(&lock).expect("the dead holder's flock is gone");
        assert_eq!(fs::metadata(&lock).expect("lock exists").ino(), inode);
        drop(reclaimed);
    }

    // -- claim_lock (the single-session flock) ---------------------------

    /// Two acquisitions on one path serialize deterministically: the
    /// second non-blocking flock fails while the first fd is open, no
    /// sleeps, processes or devices involved.
    #[test]
    fn claim_lock_serializes_two_acquisitions_on_one_inode() {
        let scratch = tempfile::tempdir().expect("scratch dir");
        let lock = scratch.path().join(".lock");

        let first = claim_lock(&lock).expect("the first claim takes the flock");
        let inode = fs::metadata(&lock).expect("lock exists").ino();
        assert_eq!(
            fs::read_to_string(&lock).expect("pid text").trim(),
            process::id().to_string(),
            "the holder writes its own pid"
        );

        match claim_lock(&lock).expect_err("a second flock cannot be taken") {
            ClaimFailure::Busy(Some(pid)) => {
                assert_eq!(pid, process::id(), "busy names the live holder");
            }
            other => panic!("expected Busy with the holder pid, got {other:?}"),
        }
        assert_eq!(
            fs::metadata(&lock).expect("lock remains").ino(),
            inode,
            "no unlink/recreate while a live lock is held"
        );

        drop(first); // the kernel releases the flock on fd close
        let again = claim_lock(&lock).expect("the same inode is claimable again");
        assert_eq!(
            fs::metadata(&lock).expect("lock exists").ino(),
            inode,
            "reclaim is in place, never a new inode"
        );
        drop(again);
    }

    /// Pid text is a diagnostic, not the lock: a stale (or tampered)
    /// pid while a flock is held must not let a second claim through
    /// or get the inode unlinked.
    #[test]
    fn a_held_lock_with_stale_pid_text_is_never_unlinked_or_reclaimed() {
        let scratch = tempfile::tempdir().expect("scratch dir");
        let lock = scratch.path().join(".lock");
        let first = claim_lock(&lock).expect("first claim");
        let inode = fs::metadata(&lock).expect("lock exists").ino();

        fs::write(&lock, "4294967295\n").expect("simulate a stale pid record");
        match claim_lock(&lock).expect_err("the flock, not the pid text, decides") {
            ClaimFailure::Busy(Some(pid)) => assert_eq!(pid, 4294967295),
            other => panic!("expected Busy naming the stale pid, got {other:?}"),
        }
        assert_eq!(fs::metadata(&lock).expect("lock remains").ino(), inode);
        assert_eq!(
            fs::read_to_string(&lock).expect("pid text remains"),
            "4294967295\n"
        );

        drop(first);
        let reclaimed = claim_lock(&lock).expect("a dead holder's flock is released");
        assert_eq!(
            fs::metadata(&lock).expect("lock exists").ino(),
            inode,
            "stale locks are reclaimed in place"
        );
        assert_eq!(
            fs::read_to_string(&lock).expect("pid text").trim(),
            process::id().to_string(),
            "the new holder overwrote the stale pid"
        );
        drop(reclaimed);
    }

    #[test]
    fn a_symlinked_lock_path_is_refused_without_touching_the_target() {
        let scratch = tempfile::tempdir().expect("scratch dir");
        let lock = scratch.path().join(".lock");
        let target = scratch.path().join("victim");
        fs::write(&target, "leave me alone").expect("seed target");
        std::os::unix::fs::symlink(&target, &lock).expect("seed a planted lock symlink");

        let err = claim_lock(&lock).expect_err("O_NOFOLLOW refuses the symlink");
        assert!(matches!(err, ClaimFailure::Broken(_)));
        assert_eq!(
            fs::read_to_string(&target).expect("target unchanged"),
            "leave me alone"
        );
        assert!(
            fs::symlink_metadata(&lock)
                .expect("link remains")
                .is_symlink()
        );
    }

    // -- sweep ------------------------------------------------------------

    /// A dead pid that cannot exist on any Linux box: the kernel's pid
    /// space is at most 2^22, so 4294967295 always means "nobody".
    const DEAD_PID: &str = "4294967295\n";

    #[test]
    fn sweep_removes_dead_pid_sessions_but_never_the_lock() {
        let scratch = tempfile::tempdir().expect("scratch dir");
        let root = scratch.path();

        // A crashed run: session directory with a dead pid.
        let dead = root.join("e5ca1d5be857dd60f21a5bf3e3a2bf10");
        fs::create_dir_all(&dead).expect("seed dead session");
        fs::write(dead.join("pid"), DEAD_PID).expect("seed dead pid");

        // A live run: same shape, our own (very much alive) pid.
        let live = root.join("0123456789abcdef0123456789abcdef");
        fs::create_dir_all(&live).expect("seed live session");
        fs::write(live.join("pid"), format!("{}\n", process::id())).expect("seed live pid");

        // A stale lock (dead pid) and junk that must survive: only the
        // flock owner may reclaim the lock in place, so `sweep` never
        // unlinks it. A nested dead-pid dir behind a symlink is also
        // skipped (symlinks are never followed; nothing nested is
        // "directly under root").
        fs::write(root.join(".lock"), DEAD_PID).expect("seed stale lock");
        fs::write(root.join("stranger.txt"), DEAD_PID).expect("seed junk file");
        let nested = root.join("nested");
        fs::create_dir_all(nested.join("deadchild")).expect("seed nested");
        fs::write(nested.join("deadchild").join("pid"), DEAD_PID).expect("seed nested pid");
        std::os::unix::fs::symlink(&nested, root.join("linked")).expect("seed symlinked dir");

        sweep(root);

        assert!(!dead.exists(), "a dead-pid session directory goes away");
        assert!(live.exists(), "a live-pid session directory stays");
        assert_eq!(
            fs::read_to_string(root.join(".lock")).expect("lock survives"),
            DEAD_PID,
            "a stale lock is reclaimed in place by its next claimant"
        );
        assert!(
            root.join("stranger.txt").exists(),
            "non-directory entries are never removed"
        );
        assert!(
            root.join("linked").exists() && nested.join("deadchild").exists(),
            "symlinks are never followed or removed"
        );
        assert!(
            !fs::symlink_metadata(root.join("linked"))
                .expect("the link remains")
                .file_type()
                .is_dir(),
            "the link itself stays a link (lstat, not stat)"
        );
    }

    /// A pid-less directory proves nothing (fail closed), so `sweep`
    /// leaves it: only provably dead state is ever removed.
    #[test]
    fn sweep_leaves_directories_that_prove_nothing() {
        let scratch = tempfile::tempdir().expect("scratch dir");
        let root = scratch.path();
        let orphan = root.join("fedcba9876543210fedcba9876543210");
        fs::create_dir_all(&orphan).expect("seed pid-less session");

        sweep(root);
        assert!(
            orphan.exists(),
            "no pid file means no proof of death: never removed"
        );
    }
}
