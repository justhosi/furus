//! Near-real-time device watching for the GUI hotplug list (S04; the GUI
//! wiring itself arrives in S24a).
//!
//! A `NETLINK_KOBJECT_UEVENT` datagram socket is the fast path: the kernel
//! multicasts one netlink message per udev event (`add`/`remove`/`change`
//! on `SUBSYSTEM=block`), so a hotplug wakes the watcher directly instead
//! of guessing from filesystem churn. A 2 s snapshot poll is the fallback
//! for hosts that deny the netlink socket (containers, unprivileged GUI
//! sessions) — behaviour degrades to slow, not to absent (S40 slice 8).
//!
//! Why netlink replaced inotify on `<sysfs-root>/class/block`: sysfs is a
//! generated pseudo-filesystem, so inotify saw attribute *rewrites* as
//! CREATE/ATTRIB/MODIFY noise and could not be made recursive; partition
//! events needed a second watch per device directory that had to be
//! re-attached on every scan. Udev's uevent multicast is the kernel's own
//! "a block device changed" signal — one socket, no watch set to maintain,
//! no sysfs-inotify semantics to second-guess.
//!
//! Both paths feed the same change filter: a cheap stable key per device
//! (name, size, partition names/sizes, removable/read-only flags) is
//! compared before anything is reported, so callers never see spurious
//! wakeups for attribute noise.
//!
//! No threads and no subprocesses are involved — the caller polls
//! [`DeviceWatcher::wait`] from *its* thread (the S24a GUI calls it on
//! its dedicated worker and forwards results to the event loop). The wait
//! is bounded by the caller's timeout, slices its blocking syscalls so
//! cancellation is prompt, and fails closed: any unexpected poll/recv/
//! discovery error is returned rather than reported as "no change".
//!
//! Netlink opens and binds entirely through rustix (`socket_with`, `bind`,
//! `SocketAddrNetlink`): no new unsafe site is introduced. Every datagram
//! is parsed by the pure [`parse_uevent`] seam, which is tested with
//! injected bytes without a socket or privileges.

use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;
use std::time::Instant;

use rustix::event::PollFd;
use rustix::event::PollFlags;
use rustix::event::Timespec;
use rustix::event::poll;
use rustix::io::Errno;
use rustix::net::AddressFamily;
use rustix::net::RecvFlags;
use rustix::net::SocketFlags;
use rustix::net::SocketType;
use rustix::net::bind;
use rustix::net::netlink::KOBJECT_UEVENT;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::recv;
use rustix::net::socket_with;

use furus_core::error::CoreError;
use furus_core::error::Result;

use crate::model::Device;
use crate::signal::sigint_cancelled;
use crate::sysfs::{self, Filter, SysfsRoot};

/// Fallback rescan cadence when the host offers no netlink socket.
const FALLBACK_CADENCE: Duration = Duration::from_secs(2);
/// Longest single blocking poll. Keeps cancellation responsive (checked
/// between slices) and makes the wait loop's bound exact.
const POLL_SLICE: Duration = Duration::from_millis(100);
/// Uevent datagram buffer. Kernel uevents are a few hundred bytes; this is
/// generous, and a datagram that fills it is treated as possibly truncated.
const UEVENT_BUFFER: usize = 16 * 1024;
/// The kernel's `KOBJ_UEVENT` multicast group (udev binds group 1).
const UEVENT_GROUP: u32 = 1;
/// Log context for socket errors (no sysfs access — just a label).
const UEVENT_PATH: &str = "/sys/class/block";
/// Stop draining after this many datagrams in one readable burst; the rest
/// stay queued for the next `wait`, so a flood cannot starve cancellation.
const MAX_DATAGRAMS: usize = 256;

/// The action a kernel uevent reports, reduced to what a device list cares
/// about. Every other action/subsystem is deliberately uninteresting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Uevent {
    Add,
    Remove,
    Change,
}

/// Parse one `NETLINK_KOBJECT_UEVENT` datagram into an actionable event.
///
/// A datagram is a run of NUL-terminated strings: the first is
/// `"<action>@<devpath>"`, the rest are `"KEY=value"` environment pairs
/// (notably `SUBSYSTEM=block`). The parse is pure and total: anything
/// malformed, non-UTF-8, truncated or from another subsystem yields `None`,
/// so a hostile or partial datagram can never drive a rescan.
#[must_use]
fn parse_uevent(datagram: &[u8]) -> Option<Uevent> {
    // An empty or buffer-filling datagram is malformed/truncated; acting on
    // a half message would be a fail-open, so refuse it.
    if datagram.is_empty() || datagram.len() >= UEVENT_BUFFER {
        return None;
    }
    let text = std::str::from_utf8(datagram).ok()?;
    // Every kernel uevent ends in a NUL; missing terminators are malformed.
    if !text.ends_with('\0') {
        return None;
    }
    let mut fields = text.split('\0');
    let header = fields.next()?;
    let (action, devpath) = header.split_once('@')?;
    if devpath.is_empty() {
        return None;
    }
    // Only the kernel's three state-changing actions matter; `bind`,
    // `unbind`, `move`, `online` and friends do not change the candidate
    // facts and are ignored just like attribute noise.
    let event = match action {
        "add" => Uevent::Add,
        "remove" => Uevent::Remove,
        "change" => Uevent::Change,
        _ => return None,
    };
    let is_block = fields.filter(|field| !field.is_empty()).any(|field| {
        field
            .strip_prefix("SUBSYSTEM=")
            .is_some_and(|value| value == "block")
    });
    if !is_block {
        return None;
    }
    Some(event)
}

/// Keeps a candidate device list current, reporting only real change.
pub struct DeviceWatcher {
    /// Where the snapshots come from (kept for rescans).
    sysfs: SysfsRoot,
    /// Candidate filter applied to every rescan.
    filter: Filter,
    /// Netlink uevent socket; `None` when the host denied it (see header).
    socket: Option<OwnedFd>,
    /// Most recent list *published* to the caller.
    snapshot: Vec<Device>,
    /// Stable key of `snapshot`; change detection needs no allocation on
    /// the noisy path.
    key: String,
    /// Last fallback rescan, pacing the poll path.
    last_poll: Instant,
}

impl DeviceWatcher {
    /// Build a watcher over `sysfs`, applying `filter` to every report.
    ///
    /// The first snapshot is taken synchronously and serves as the
    /// baseline. A missing or denied netlink socket is **not** an error
    /// (the module header explains the poll fallback); only a broken
    /// discovery (e.g. no `class/block`) fails here — the same error the
    /// CLI maps to exit 2.
    pub fn new(sysfs: SysfsRoot, filter: Filter) -> Result<Self> {
        let initial = sysfs::filter(sysfs::enumerate(&sysfs)?, filter);
        let key = snapshot_key(&initial);
        let socket = Self::open_uevent_socket().ok();
        Ok(DeviceWatcher {
            sysfs,
            filter,
            socket,
            snapshot: initial,
            key,
            last_poll: Instant::now(),
        })
    }

    /// Test-only watcher that skips netlink and always polls (the
    /// `socket: None` production state when the host denies a socket).
    #[cfg(test)]
    fn new_with_poll_fallback(sysfs: SysfsRoot, filter: Filter) -> Result<Self> {
        let initial = sysfs::filter(sysfs::enumerate(&sysfs)?, filter);
        let key = snapshot_key(&initial);
        Ok(DeviceWatcher {
            sysfs,
            filter,
            socket: None,
            snapshot: initial,
            key,
            last_poll: Instant::now(),
        })
    }

    /// The last published device list (initial snapshot, or whatever
    /// [`DeviceWatcher::wait`] reported last).
    pub fn snapshot(&self) -> &[Device] {
        &self.snapshot
    }

    /// `true` when this host forced the 2 s poll fallback (no usable
    /// netlink socket); a GUI may log the headline and it pins the
    /// watcher's timing expectations in tests.
    pub fn uses_poll_fallback(&self) -> bool {
        self.socket.is_none()
    }

    /// Block at most `timeout` for a device-list change.
    ///
    /// Returns the *new* list wrapped in `Some` when the stable key
    /// changed; `None` on a quiet timeout or a SIGINT cancellation.
    /// Calling again in a loop is the intended pattern. Shutdown/unplugging
    /// races also fall out of the ordinary path: a rescan that now fails
    /// reports its error ([`CoreError::Io`]) instead of inventing empty
    /// data.
    pub fn wait(&mut self, timeout: Duration) -> Result<Option<Vec<Device>>> {
        self.wait_with(timeout, &sigint_cancelled)
    }

    /// The cancellable, bounded wait loop behind [`DeviceWatcher::wait`].
    ///
    /// `cancelled` is probed between slices so a shutdown signal is honoured
    /// promptly; production passes the pure SIGINT bit, tests inject a
    /// deterministic closure. Every syscall error other than `EINTR` and a
    /// drained queue is returned to the caller (fail closed).
    fn wait_with(
        &mut self,
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<Device>>> {
        let deadline = match Instant::now().checked_add(timeout) {
            Some(deadline) => deadline,
            // An unrepresentable timeout is treated as "now": an immediate
            // rescan keeps the API total and never over-waits.
            None => return self.rescan(),
        };
        loop {
            if cancelled() {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let woke = if self.socket.is_some() {
                self.poll_netlink(remaining)?
            } else {
                // Fallback cadence: sleep in at most one cadence slice,
                // never past the deadline, then rescan once.
                let slice = FALLBACK_CADENCE
                    .saturating_sub(self.last_poll.elapsed())
                    .min(remaining);
                // Not a thread — the caller's thread blocks here.
                std::thread::sleep(slice);
                self.last_poll = Instant::now();
                true
            };
            // The socket borrow inside `poll_netlink` is gone; facts may
            // have changed while the caller's thread slept.
            if cancelled() {
                return Ok(None);
            }
            if woke && let Some(fresh) = self.rescan()? {
                return Ok(Some(fresh));
            }
        }
    }

    /// Poll the netlink socket for one slice and drain any interesting
    /// datagrams. `true` means at least one block uevent arrived.
    fn poll_netlink(&self, remaining: Duration) -> Result<bool> {
        let Some(fd) = self.socket.as_ref() else {
            return Ok(false);
        };
        if !self.wakeup(fd, remaining.min(POLL_SLICE))? {
            return Ok(false);
        }
        self.drain(fd)
    }

    /// Open and bind a `NETLINK_KOBJECT_UEVENT` datagram socket.
    ///
    /// `CLOEXEC` keeps it out of the privileged helper; `NONBLOCK` makes the
    /// drain loop total. Binding with pid 0 asks the kernel to assign a port
    /// id; group 1 subscribes to the uevent multicast stream. rustix wraps
    /// both calls, so no `libc` shim or unsafe block is needed.
    fn open_uevent_socket() -> Result<OwnedFd> {
        let path = Path::new(UEVENT_PATH);
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            Some(KOBJECT_UEVENT),
        )
        .map_err(|errno| errno_to_core(path, errno))?;
        bind(&fd, &SocketAddrNetlink::new(0, UEVENT_GROUP))
            .map_err(|errno| errno_to_core(path, errno))?;
        Ok(fd)
    }

    /// Block up to `at_most` waiting for the socket to become readable.
    /// `true` when the kernel reported readiness (datagrams pending).
    ///
    /// The `poll` timeout is recomputed inside the retry loop, so an
    /// `EINTR` can only ever consume the caller's budget, never add to it.
    fn wakeup(&self, fd: &OwnedFd, at_most: Duration) -> Result<bool> {
        let deadline = match Instant::now().checked_add(at_most) {
            Some(deadline) => deadline,
            None => return Ok(false),
        };
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            match poll(&mut fds, Some(&timespec(remaining))) {
                Ok(ready) => return Ok(ready > 0),
                Err(Errno::INTR) => continue,
                Err(errno) => return Err(errno_to_core(&self.sysfs.class_block(), errno)),
            }
        }
    }

    /// Consume one readable burst, returning `true` if any datagram was an
    /// interesting block uevent. `parse_uevent` keeps untrusted kernel bytes
    /// out of the decision; malformed datagrams are ignored, and a burst is
    /// capped so a flood cannot starve the caller's cancellation.
    fn drain(&self, fd: &OwnedFd) -> Result<bool> {
        let mut buffer = [0u8; UEVENT_BUFFER];
        let mut interesting = false;
        for _ in 0..MAX_DATAGRAMS {
            match recv(fd, &mut buffer[..], RecvFlags::TRUNC) {
                Ok((received, wire_len)) => {
                    // With `TRUNC`, rustix returns `(bytes copied into
                    // the buffer, real datagram length)`. Only a
                    // datagram longer than the buffer sets
                    // `received < wire_len`; such a message was clipped
                    // and must not drive a rescan. Without `TRUNC` both
                    // values are always equal, so this check used to
                    // skip every well-formed uevent.
                    if received < wire_len || received >= buffer.len() {
                        continue;
                    }
                    if parse_uevent(&buffer[..received]).is_some() {
                        interesting = true;
                    }
                }
                // The queue is empty again; on Linux AGAIN and WOULDBLOCK
                // are the same number, and rustix raises it for a drained
                // NONBLOCK read.
                Err(Errno::WOULDBLOCK) => break,
                Err(Errno::INTR) => continue,
                Err(errno) => return Err(errno_to_core(&self.sysfs.class_block(), errno)),
            }
        }
        Ok(interesting)
    }

    /// Re-enumerate through the filter and report only real change.
    fn rescan(&mut self) -> Result<Option<Vec<Device>>> {
        let fresh = sysfs::filter(sysfs::enumerate(&self.sysfs)?, self.filter);
        let key = snapshot_key(&fresh);
        if key == self.key {
            // Keep the published snapshot untouched: attribute churn
            // must not visibly rewrite identity facts either.
            Ok(None)
        } else {
            self.snapshot = fresh.clone();
            self.key = key;
            Ok(Some(fresh))
        }
    }
}

/// Parse at most `i64` seconds of a duration into a poll timeout.
///
/// A caller passing `u64::MAX` seconds simply waits until the kernel's
/// limit — the deadline math in [`DeviceWatcher::wait_with`] still bounds
/// the total wait.
fn timespec(duration: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(duration.subsec_nanos()),
    }
}

/// Error conversion for the watcher's fd operations; the class
/// directory is the most useful `path` context a log line can carry.
fn errno_to_core(path: &Path, errno: Errno) -> CoreError {
    CoreError::io(path, io::Error::from_raw_os_error(errno.raw_os_error()))
}

/// Cheap change key over one device: the facts that matter to a device
/// picker (see the module header). Ordered and terminated, not hashed —
/// debug prints of the key stay readable in a log.
fn device_key(device: &Device) -> String {
    let mut key = format!(
        "{}|{}|{}|{}",
        device.name, device.size_bytes, device.removable, device.read_only,
    );
    for part in &device.partitions {
        key.push('|');
        key.push_str(&part.name);
        key.push(':');
        key.push_str(&part.size_bytes.to_string());
    }
    key
}

/// Stable key of one full snapshot.
fn snapshot_key(devices: &[Device]) -> String {
    // Devices arrive name-sorted from enumeration; keep that order.
    devices
        .iter()
        .map(device_key)
        .collect::<Vec<_>>()
        .join("::")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::net::UnixDatagram;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use std::time::Instant;

    use super::DeviceWatcher;
    use super::Filter;
    use super::SysfsRoot;
    use super::UEVENT_BUFFER;
    use super::Uevent;
    use super::parse_uevent;

    /// A scratch sysfs tree with plain class directories (no device
    /// links): watchers key on facts, not transport classification.
    struct Fixture {
        _scratch: tempfile::TempDir,
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let scratch = tempfile::tempdir().expect("scratch dir");
            let root = scratch.path().to_path_buf();
            Fixture {
                _scratch: scratch,
                root,
            }
        }

        /// Seed a minimal device `name`.
        fn stick(&self, name: &str, units: &str, removable: &str) {
            let dir = format!("class/block/{name}");
            fs::create_dir_all(self.root.join(&dir)).expect("class/block/<name>");
            fs::write(self.root.join(&dir).join("size"), units).expect("seed size");
            fs::write(self.root.join(&dir).join("removable"), removable).expect("seed ro");
            fs::write(self.root.join(&dir).join("dev"), "9:1").expect("seed dev");
        }

        /// Add a partition directory `part` under the existing disk
        /// `name` (a hotplug-style appearance in the tree).
        fn stick_partition(&self, name: &str, part: &str, units: &str, dev: &str) {
            let dir = format!("class/block/{name}/{part}");
            fs::create_dir_all(self.root.join(&dir)).expect("class/block partition");
            fs::write(self.root.join(&dir).join("size"), units).expect("seed partition size");
            fs::write(self.root.join(&dir).join("dev"), dev).expect("seed partition dev");
        }

        /// A watcher forced onto the poll fallback: no real socket, no
        /// privileges, deterministic timing.
        fn poll_watcher(&self, show_all: bool) -> DeviceWatcher {
            DeviceWatcher::new_with_poll_fallback(SysfsRoot::new(&self.root), Filter { show_all })
                .expect("watcher over a fixture root")
        }

        /// Names of the watcher's current snapshot.
        fn names(watcher: &DeviceWatcher) -> Vec<String> {
            watcher.snapshot().iter().map(|d| d.name.clone()).collect()
        }
    }

    /// A minimal, well-formed uevent datagram for `action`/`subsystem`.
    fn datagram(action: &str, subsystem: &str) -> Vec<u8> {
        format!(
            "{action}@/devices/pci0000:00/0000:00:14.0/block/sdb\0ACTION={action}\0SUBSYSTEM={subsystem}\0DEVNAME=/dev/sdb\0DEVTYPE=disk\0\0"
        )
        .into_bytes()
    }

    // -- pure uevent parse (no socket, no root) --------------------------

    #[test]
    fn uevent_datagrams_yield_add_remove_and_change() {
        assert_eq!(parse_uevent(&datagram("add", "block")), Some(Uevent::Add));
        assert_eq!(
            parse_uevent(&datagram("remove", "block")),
            Some(Uevent::Remove)
        );
        assert_eq!(
            parse_uevent(&datagram("change", "block")),
            Some(Uevent::Change)
        );
    }

    #[test]
    fn uevents_from_other_subsystems_are_ignored() {
        for subsystem in ["usb", "pci", "scsi", "blockd", ""] {
            assert_eq!(
                parse_uevent(&datagram("add", subsystem)),
                None,
                "subsystem {subsystem:?} must not wake the watcher"
            );
        }
        // Known state-changing actions outside the three are ignored too.
        for action in ["bind", "unbind", "move", "online", "offline"] {
            assert_eq!(parse_uevent(&datagram(action, "block")), None);
        }
    }

    #[test]
    fn malformed_uevent_datagrams_fail_closed() {
        assert_eq!(parse_uevent(b""), None, "empty datagram");
        assert_eq!(
            parse_uevent(b"add@/devices/sdb"),
            None,
            "missing NUL terminator"
        );
        assert_eq!(
            parse_uevent(b"no-at-sign\0SUBSYSTEM=block\0"),
            None,
            "header without @"
        );
        assert_eq!(
            parse_uevent(b"add@\0SUBSYSTEM=block\0"),
            None,
            "empty devpath"
        );
        assert_eq!(
            parse_uevent(b"add@/devices/sdb\0SUBSYSTEM=block"),
            None,
            "unterminated environment"
        );
        assert_eq!(
            parse_uevent(b"add@/devices/sdb\0SUBSYSTEM=block\0\xff\0"),
            None,
            "non-UTF-8 bytes"
        );
        // A datagram that fills the receive buffer may have been clipped.
        let mut huge = vec![b'a'; UEVENT_BUFFER];
        huge.extend_from_slice(b"\0SUBSYSTEM=block\0");
        assert_eq!(parse_uevent(&huge), None, "buffer-filling datagram");
    }

    // -- datagram drain through recv ------------------------------------

    /// Regression for the `received >= wire_len` bug: it is true for
    /// *every* datagram unless `RecvFlags::TRUNC` makes `wire_len` the
    /// real length, so the uevent fast path never fired. A pure
    /// `parse_uevent` test cannot see that; this one sends real bytes
    /// through a datagram socket and calls `drain`.
    #[test]
    fn drain_reports_uevents_received_from_a_datagram_socket() {
        let fixture = Fixture::new();
        fixture.stick("sdb", "1234", "1");
        let mut watcher = fixture.poll_watcher(false);
        let (sender, receiver) = UnixDatagram::pair().expect("datagram socket pair");
        // Production opens the netlink socket NONBLOCK and `drain` ends a
        // burst on WOULDBLOCK; a default blocking pair would hang here.
        receiver
            .set_nonblocking(true)
            .expect("nonblocking receiver");
        watcher.socket = Some(receiver.into());

        // A full-sized uevent datagram (34 bytes in a 16 KiB buffer)
        // must be observed, not discarded as "possibly truncated".
        sender
            .send(&datagram("add", "block"))
            .expect("send block uevent datagram");
        let fd = watcher.socket.as_ref().expect("injected socket");
        assert!(
            watcher.drain(fd).expect("drain block uevent"),
            "an interesting uevent through recv must wake the watcher"
        );

        // An uninteresting datagram still drains, but reports no change.
        sender
            .send(&datagram("add", "usb"))
            .expect("send usb uevent datagram");
        let fd = watcher.socket.as_ref().expect("injected socket");
        assert!(
            !watcher.drain(fd).expect("drain usb uevent"),
            "another subsystem must not wake the watcher"
        );
    }

    // -- cancellable bounded wait (no real socket) ----------------------

    #[test]
    fn wait_cancels_before_and_during_a_block() {
        let fixture = Fixture::new();
        fixture.stick("sdb", "1234", "1");
        let mut watcher = fixture.poll_watcher(false);

        // A probe already true returns without waiting at all.
        let already = || true;
        let started = Instant::now();
        assert_eq!(
            watcher
                .wait_with(Duration::from_secs(2), &already)
                .expect("cancelled wait is not an error"),
            None
        );
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "pre-cancelled wait blocked for {:?}",
            started.elapsed()
        );

        // Cancellation mid-block: a silent socket stand-in makes the
        // netlink path poll; POLL_SLICE bounds how late the probe lands.
        let (alibi, _peer) = UnixStream::pair().expect("socket pair");
        watcher.socket = Some(alibi.into());
        let flag = Arc::new(AtomicBool::new(false));
        let probe_flag = Arc::clone(&flag);
        let probe = move || probe_flag.load(Ordering::SeqCst);
        let setter = Arc::clone(&flag);
        let flipper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            setter.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        assert_eq!(
            watcher
                .wait_with(Duration::from_secs(3), &probe)
                .expect("cancelled wait is not an error"),
            None
        );
        flipper.join().expect("flipper thread");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "cancellation was not prompt: {:?}",
            started.elapsed()
        );
    }

    // -- snapshot change filter ------------------------------------------

    #[test]
    fn poll_fallback_reports_hotplug_add_and_remove() {
        let fixture = Fixture::new();
        fixture.stick("sdb", "1234", "1");
        let mut watcher = fixture.poll_watcher(false);
        assert!(watcher.uses_poll_fallback(), "the seam forces socket: None");
        assert_eq!(Fixture::names(&watcher), vec!["sdb".to_string()]);

        // Plug in a stick: the 2 s poll reports it (generously bounded —
        // CI load must not flake the suite).
        fixture.stick("sdz", "4096", "1");
        let change = watcher
            .wait(Duration::from_secs(6))
            .expect("wait succeeds")
            .expect("the add is reported by the fallback");
        assert_eq!(
            change.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["sdb", "sdz"],
        );

        // Unplug it again: the next poll reports the removal too.
        fs::remove_dir_all(fixture.root.join("class/block/sdz")).expect("remove sdz");
        let change = watcher
            .wait(Duration::from_secs(6))
            .expect("wait succeeds")
            .expect("the removal is reported by the fallback");
        assert_eq!(
            change.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["sdb"],
        );
        assert!(
            watcher.uses_poll_fallback(),
            "still on the fallback after hotplug"
        );
    }

    #[test]
    fn attribute_noise_and_show_all_do_not_emit_twice() {
        let fixture = Fixture::new();
        fixture.stick("sdb", "1234", "1");
        // An internal disk that the default filter must hide.
        fixture.stick("sdt", "8192", "0");

        let mut watcher = fixture.poll_watcher(false);
        assert_eq!(Fixture::names(&watcher), vec!["sdb".to_string()]);

        // Rewriting an attribute with the same bytes changes no stable
        // key: the next fallback rescan reports nothing.
        fs::write(fixture.root.join("class/block/sdb/removable"), "1").expect("rewrite same value");
        assert_eq!(
            watcher.wait(Duration::from_secs(6)).expect("wait"),
            None,
            "attribute churn must not be reported"
        );

        // The show-all watcher is a *separate* wrapper over the same tree:
        // its snapshot alone already carries the fixed disk.
        let all_view = fixture.poll_watcher(true);
        assert_eq!(
            Fixture::names(&all_view),
            vec!["sdb".to_string(), "sdt".to_string()],
            "show-all reveals internal disks in the baseline snapshot"
        );

        // A partition appearing in the tree *and* in the stable key is one
        // report, with the fresh numbers.
        fixture.stick_partition("sdb", "sdb2", "50", "9:2");
        let change = watcher
            .wait(Duration::from_secs(6))
            .expect("wait succeeds")
            .expect("the partition add is a change");
        assert_eq!(
            change.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["sdb"],
        );
        let partitions: Vec<&str> = change[0]
            .partitions
            .iter()
            .map(|part| part.name.as_str())
            .collect();
        assert_eq!(partitions, vec!["sdb2"], "the new partition was picked up");
        let added = change[0].partitions.iter().find(|p| p.name == "sdb2");
        assert_eq!(
            added.map(|p| (p.number, p.size_bytes)),
            Some((Some(2), 50 * 512)),
            "the new partition carried its number and size"
        );
    }
}
