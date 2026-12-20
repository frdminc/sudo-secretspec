//! In-flight markers: proof that a broker that wrote an `attempt` is dead.
//!
//! A broker writes an `attempt` event, does its work, then writes the terminal
//! event. A process killed in between (SIGKILL cannot be handled, and neither
//! can a power loss) leaves an attempt with no outcome. The ledger stores no pid
//! and age proves nothing (an operation may legitimately take a while), so
//! nothing in the ledger can say whether such an attempt is still running.
//! This module supplies the missing proof without touching the ledger's bytes.
//!
//! ## The marker
//!
//! Before it appends its `attempt`, a broker creates `<vault>/.inflight/<transaction>`
//! and takes `flock(LOCK_EX)` on it, then holds that descriptor until its terminal
//! event is appended and the file is removed. The kernel drops the lock when the
//! process dies for any reason, SIGKILL and a reboot included, and a descriptor
//! that has the lock cannot be inherited past an `exec` (`O_CLOEXEC`).
//! Taking the lock *first* is the ordering that makes the proof total: every
//! attempt written by a broker of this version has a marker that was locked
//! before it existed.
//!
//! ## The reaper
//!
//! [`reap`] runs at the start of every source operation. For a marker older than
//! [`MIN_AGE`] whose lock it can take (so its holder is gone) it asks the ledger
//! whether the transaction has an attempt and no terminal event. If so it
//! appends a terminal `unknown` event (result code [`UNKNOWN_RESULT`], the same
//! operation, actor, client, reason digest and names) through the normal chained
//! [`audit::append_event`], then removes the marker. Nothing is rewritten, so the
//! chain stays valid and no anchor is needed. `unknown` is not a guess at what
//! happened; it is the honest label for "the process that knew is gone".
//!
//! Attempts without a marker (every one written before this version) are never
//! touched: there is no proof about them.
//!
//! A marker whose broker died before it wrote an attempt (or whose attempt
//! append failed) has nothing to settle and is only removed.
//!
//! ## Polite kills
//!
//! [`install_signal_watcher`] catches SIGTERM, SIGHUP and SIGINT. The handler
//! only writes a byte to a pipe (all it may safely do); a thread reads the pipe
//! and, if an attempt is open, appends the `unknown` event itself and exits with
//! `128 + signal`. It shares one mutex with [`Tracked::finish`], so exactly one
//! terminal event is written per transaction. A signal that arrives after the
//! terminal event is recorded still ends the process with `128 + signal`, so a
//! caller may see a failure for an operation the ledger records as done.

use std::ffi::c_int;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, Once, PoisonError};
use std::time::{Duration, SystemTime};

use crate::audit::{self, AppendEventRequest, AuditError, AuditEvent, Outcome};

/// Directory under the vault that holds the markers.
pub const DIR_NAME: &str = ".inflight";

/// A marker younger than this is never examined. It keeps the reaper away from
/// a broker that is still starting, and it is far longer than the gap between a
/// marker's creation and its lock.
pub const MIN_AGE: Duration = Duration::from_secs(60);

/// Most markers settled by one call. Bounds what a broker start can spend.
pub const SCAN_CAP: usize = 50;

/// Most directory entries read by one scan, so a directory stuffed with files
/// cannot stall a broker start.
const MAX_DIR_ENTRIES: usize = 1000;

/// Result code of an `unknown` event written for an abandoned attempt. The same
/// value `broker::classify_terminal` uses when a mutation could not be undone.
pub const UNKNOWN_RESULT: u8 = 125;

// ---------------------------------------------------------------------------
// Marker
// ---------------------------------------------------------------------------

/// A held in-flight marker. Dropping it releases the lock and leaves the file,
/// which is what the reaper then settles; [`Marker::release`] removes it.
#[derive(Debug)]
pub struct Marker {
    file: File,
    path: PathBuf,
}

fn flock(file: &File, operation: c_int) -> io::Result<()> {
    loop {
        // SAFETY: `file` owns a valid descriptor for the duration of the call.
        if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn unlock_file(file: &File) {
    // Explicit LOCK_UN clears the kernel flock on the shared open file
    // description immediately even if a sibling thread is between fork() and
    // exec() (before O_CLOEXEC closes inherited fds; issue #68).
    let _ = flock(file, libc::LOCK_UN);
}

/// Releases a probed marker's `flock` with `LOCK_UN` before closing its fd.
struct ProbeLock(Option<File>);

impl ProbeLock {
    fn new(file: File) -> Self {
        Self(Some(file))
    }

    fn file_mut(&mut self) -> &mut File {
        self.0.as_mut().expect("probe lock file still held")
    }
}

impl Drop for ProbeLock {
    fn drop(&mut self) {
        if let Some(file) = self.0.take() {
            unlock_file(&file);
        }
    }
}

/// Create (if needed) and validate `<vault>/.inflight`: a real directory, owned
/// by this process's effective user, with no group or world access.
/// Run `f` with the umask forced to `0o077`, then put the old one back. sudo
/// combines its own `umask=0077` with the caller's (no `umask_override`), so a
/// caller with umask `0777` would otherwise create these as mode `0000`.
fn with_private_umask<T>(f: impl FnOnce() -> T) -> T {
    // SAFETY: umask has no preconditions; the old value is restored below.
    let old = unsafe { libc::umask(0o077) };
    let result = f();
    // SAFETY: as above.
    unsafe { libc::umask(old) };
    result
}

fn ensure_dir(vault: &Path) -> io::Result<PathBuf> {
    let dir = vault.join(DIR_NAME);
    match with_private_umask(|| DirBuilder::new().mode(0o700).create(&dir)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let mut meta = fs::symlink_metadata(&dir)?;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    // Ours but not exactly 0700 (an earlier call under a hostile umask, or a
    // careless chmod): repair it rather than fail every operation.
    if meta.is_dir() && meta.uid() == euid && meta.mode() & 0o7777 != 0o700 {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        meta = fs::symlink_metadata(&dir)?;
    }
    if !meta.is_dir() || meta.uid() != euid || meta.mode() & 0o7777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a directory owned by the service user with mode 0700",
                dir.display()
            ),
        ));
    }
    Ok(dir)
}

impl Marker {
    /// Create `<vault>/.inflight/<transaction>` and lock it.
    ///
    /// `detail` is written into the file for `doctor` (operation, client, pid);
    /// it must not carry secret values or names.
    pub fn acquire(vault: &Path, transaction: uuid::Uuid, detail: &str) -> io::Result<Marker> {
        let dir = ensure_dir(vault)?;
        let path = dir.join(transaction.to_string());
        let mut file = with_private_umask(|| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
        })?;
        // Blocking, on purpose: a scanner (`reap`, `doctor`) may hold the lock
        // for an instant while it probes a file it found mid-creation, and
        // failing the broker for that would be a self-inflicted outage.
        flock(&file, libc::LOCK_EX)?;
        // Diagnostic only; the lock, not the content, is the proof.
        let _ = file.write_all(detail.as_bytes());
        Ok(Marker { file, path })
    }

    /// Remove the marker while still holding its lock, then release it.
    pub fn release(self) {
        let _ = fs::remove_file(&self.path);
        drop(self);
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Marker {
    fn drop(&mut self) {
        // Explicit LOCK_UN clears the kernel flock on the shared open file
        // description immediately even if a sibling thread is between fork() and
        // exec() (before O_CLOEXEC closes inherited fds; issue #68).
        // `Marker::release` unlinks the file before dropping `self`, preserving
        // the unlink-before-unlock invariant.
        unlock_file(&self.file);
    }
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

struct Candidate {
    path: PathBuf,
    transaction: uuid::Uuid,
    age: Duration,
}

/// Markers at least `min_age` old, oldest first. Entries that are not a regular
/// file named by a canonical transaction UUID (and, with `owner`, owned by that
/// user) are ignored: nothing here follows a symlink or touches a stranger.
fn candidates(dir: &Path, owner: Option<u32>, min_age: Duration) -> io::Result<Vec<Candidate>> {
    // A symlinked directory is followed by `read_dir`; refuse it.
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Ok(Vec::new()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let now = SystemTime::now();
    let mut found = Vec::new();
    for entry in entries.take(MAX_DIR_ENTRIES).flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Ok(transaction) = uuid::Uuid::parse_str(name) else {
            continue;
        };
        if transaction.to_string() != name {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        // One name only: a hardlink to some other file is not a marker.
        if !meta.is_file() || meta.nlink() != 1 || owner.is_some_and(|uid| meta.uid() != uid) {
            continue;
        }
        let age = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .unwrap_or(Duration::ZERO);
        if age >= min_age {
            found.push(Candidate {
                path,
                transaction,
                age,
            });
        }
    }
    found.sort_by_key(|c| std::cmp::Reverse(c.age));
    Ok(found)
}

/// Open `path` and try to take its lock without waiting.
///
/// `Ok(Some(lock))` when the lock was taken (the holder is gone; the lock is
/// released with `LOCK_UN` when `lock` drops), `Ok(None)` when a live process
/// holds it.
fn probe(path: &Path, owner: Option<u32>) -> io::Result<Option<ProbeLock>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || owner.is_some_and(|uid| meta.uid() != uid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "in-flight marker is not a single-name regular file owned by the service user",
        ));
    }
    match flock(&file, libc::LOCK_EX | libc::LOCK_NB) {
        Ok(()) => Ok(Some(ProbeLock::new(file))),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e),
    }
}

/// What one [`reap`] call did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reaped {
    /// Abandoned attempts that received a terminal `unknown` event.
    pub marked_unknown: usize,
    /// Markers removed because their transaction needed no event.
    pub removed: usize,
    /// Markers skipped because a live process still holds them.
    pub live: usize,
    /// Markers that could not be settled (left in place for the next call).
    pub failed: usize,
    /// The first such failure.
    pub first_error: Option<String>,
}

/// Failures after which one call stops, so a broken ledger costs bounded time.
const MAX_FAILURES: usize = 3;

/// Settle the markers of dead brokers: append `unknown` for their open attempts
/// and remove them. At most [`SCAN_CAP`] markers are examined per call.
///
/// Never touches an attempt without a marker, and never a marker whose lock is
/// held. A marker that cannot be settled stays (the next call retries) and does
/// not stop the others; after [`MAX_FAILURES`] failures the call gives up, so a
/// broken ledger costs bounded time. Only a directory that cannot be read at
/// all is an `Err`.
pub fn reap(vault: &Path, service_uid: u32, min_age: Duration) -> io::Result<Reaped> {
    let dir = vault.join(DIR_NAME);
    let mut summary = Reaped::default();
    for candidate in candidates(&dir, Some(service_uid), min_age)?
        .into_iter()
        .take(SCAN_CAP)
    {
        match settle(vault, service_uid, &candidate) {
            Ok(Settled::Marked) => summary.marked_unknown += 1,
            Ok(Settled::Removed) => summary.removed += 1,
            Ok(Settled::Live) => summary.live += 1,
            Ok(Settled::Gone) => {}
            Err(e) => {
                summary.failed += 1;
                summary.first_error.get_or_insert_with(|| e.to_string());
                if summary.failed >= MAX_FAILURES {
                    break;
                }
            }
        }
    }
    Ok(summary)
}

enum Settled {
    Marked,
    Removed,
    Live,
    Gone,
}

fn settle(vault: &Path, service_uid: u32, candidate: &Candidate) -> io::Result<Settled> {
    let locked = match probe(&candidate.path, Some(service_uid)) {
        Ok(Some(lock)) => lock,
        Ok(None) => return Ok(Settled::Live),
        // Vanished between listing and opening: another reaper or the
        // broker's own release got there first.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Settled::Gone),
        Err(e) => return Err(e),
    };
    // The lock is ours, so the holder is dead or finished. Ask the ledger only
    // now: a settled transaction needs nothing, and an open one is provably
    // abandoned.
    let open = audit::unterminated_attempt(vault, Some(service_uid), candidate.transaction)
        .map_err(io::Error::other)?;
    let outcome = if let Some(mut request) = open {
        request.phase = Outcome::Unknown;
        request.result_code = Some(UNKNOWN_RESULT);
        audit::append_event(vault, request).map_err(io::Error::other)?;
        Settled::Marked
    } else {
        Settled::Removed
    };
    // Unlink while `locked` still holds LOCK_EX; `ProbeLock::drop` then calls
    // LOCK_UN before closing the descriptor.
    let _ = fs::remove_file(&candidate.path);
    drop(locked);
    Ok(outcome)
}

/// A marker whose holder is gone, as `doctor` reports it.
#[derive(Debug, PartialEq, Eq)]
pub struct Stale {
    pub path: PathBuf,
    pub transaction: uuid::Uuid,
    pub age: Duration,
    pub detail: String,
}

/// Markers at least `min_age` old whose lock is free, without changing
/// anything: each probe lock is released at once, and nothing is read from the
/// ledger or removed. A directory that cannot be read yields nothing.
pub fn stale_markers(vault: &Path, owner: Option<u32>, min_age: Duration) -> Vec<Stale> {
    let dir = vault.join(DIR_NAME);
    let Ok(found) = candidates(&dir, owner, min_age) else {
        return Vec::new();
    };
    let mut stale = Vec::new();
    for candidate in found {
        let Ok(Some(mut file)) = probe(&candidate.path, owner) else {
            continue;
        };
        // Read from the descriptor just validated, never by path again, and
        // keep only a short printable line: this text reaches a root terminal.
        let mut head = Vec::new();
        let _ = file.file_mut().take(256).read_to_end(&mut head);
        let detail = String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect();
        drop(file);
        stale.push(Stale {
            path: candidate.path,
            transaction: candidate.transaction,
            age: candidate.age,
            detail,
        });
    }
    stale
}

// ---------------------------------------------------------------------------
// One broker call: marker, attempt, terminal event
// ---------------------------------------------------------------------------

struct Armed {
    vault: PathBuf,
    attempt: AppendEventRequest,
    marker_path: PathBuf,
}

enum Slot {
    /// No attempt is open in this process.
    Idle,
    /// An attempt is open; a signal must settle it.
    Armed(Armed),
    /// The transaction has its terminal event (or the watcher is writing it).
    Done,
}

/// One slot per process: a broker call is one transaction. The mutex is what
/// stops the signal thread and the main thread both writing a terminal event.
static SLOT: Mutex<Slot> = Mutex::new(Slot::Idle);

/// An open attempt with its marker. Consume it with [`Tracked::finish`].
#[derive(Debug)]
pub struct Tracked {
    marker: Marker,
    vault: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum BeginError {
    #[error("cannot create the in-flight marker: {0}")]
    Marker(io::Error),
    #[error("{0}")]
    Audit(AuditError),
}

/// Take the marker, then append `attempt`.
///
/// The order is the point (see the module docs). The attempt is appended while
/// holding the same mutex the signal thread needs, so a signal that arrives
/// during the append waits for it and then settles it, never the reverse.
pub fn begin(
    vault: &Path,
    attempt: AppendEventRequest,
    detail: &str,
) -> Result<Tracked, BeginError> {
    let marker = Marker::acquire(vault, attempt.transaction, detail).map_err(BeginError::Marker)?;
    let mut slot = SLOT.lock().unwrap_or_else(PoisonError::into_inner);
    audit::append_event(vault, attempt.clone()).map_err(BeginError::Audit)?;
    *slot = Slot::Armed(Armed {
        vault: vault.to_path_buf(),
        attempt,
        marker_path: marker.path().to_path_buf(),
    });
    Ok(Tracked {
        marker,
        vault: vault.to_path_buf(),
    })
}

impl Tracked {
    /// Append the terminal event and, if it was recorded, remove the marker.
    ///
    /// When the append fails the marker stays (its lock is released as `self`
    /// drops), so the next broker call settles the transaction as `unknown`.
    pub fn finish(self, terminal: AppendEventRequest) -> Result<AuditEvent, AuditError> {
        let mut slot = SLOT.lock().unwrap_or_else(PoisonError::into_inner);
        let result = audit::append_event(&self.vault, terminal);
        *slot = Slot::Done;
        drop(slot);
        if result.is_ok() {
            self.marker.release();
        }
        result
    }
}

// ---------------------------------------------------------------------------
// Signals
// ---------------------------------------------------------------------------

static PIPE_WRITE: AtomicI32 = AtomicI32::new(-1);
static WATCHER: Once = Once::new();

/// The signals that end a broker politely. SIGKILL is covered by the marker.
const HANDLED: [c_int; 3] = [libc::SIGTERM, libc::SIGHUP, libc::SIGINT];

#[cfg(any(target_os = "linux", target_os = "android"))]
unsafe fn errno_location() -> *mut c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
unsafe fn errno_location() -> *mut c_int {
    unsafe { libc::__error() }
}

/// Async-signal-safe: one `write` of one byte, with `errno` put back.
extern "C" fn on_signal(signal: c_int) {
    // SAFETY: only async-signal-safe calls (`write`) and errno access.
    unsafe {
        let saved = *errno_location();
        let fd = PIPE_WRITE.load(Ordering::Relaxed);
        if fd >= 0 {
            let byte = signal as u8;
            libc::write(fd, (&raw const byte).cast(), 1);
        }
        *errno_location() = saved;
    }
}

/// Settle the open attempt (if any) as `unknown`, then exit `128 + signal`.
fn terminate(signal: c_int) -> ! {
    let mut slot = SLOT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Slot::Armed(armed) = std::mem::replace(&mut *slot, Slot::Done) {
        let mut request = armed.attempt;
        request.phase = Outcome::Unknown;
        request.result_code = Some(UNKNOWN_RESULT);
        if audit::append_event(&armed.vault, request).is_ok() {
            let _ = fs::remove_file(&armed.marker_path);
        }
    }
    // Keep the lock until `_exit`: the main thread must not write a second
    // terminal event, and must not run on past a recorded `unknown`.
    // SAFETY: `_exit` is always safe to call.
    unsafe { libc::_exit(128 + signal) }
}

/// Route SIGTERM, SIGHUP and SIGINT to a thread that settles the open attempt
/// before the process exits. Idempotent. Call once, before [`begin`].
pub fn install_signal_watcher() -> io::Result<()> {
    let mut outcome = Ok(());
    WATCHER.call_once(|| outcome = install());
    outcome
}

fn install() -> io::Result<()> {
    let mut fds = [0 as c_int; 2];
    // SAFETY: `fds` is a valid two-element array.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in fds {
        // SAFETY: both descriptors were just created by `pipe`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);
    // Non-blocking: a flood of signals must fill the pipe and be dropped, never
    // block the handler inside a thread that holds the terminal-event mutex.
    // SAFETY: `write_fd` was just created by `pipe`.
    let status_flags = unsafe { libc::fcntl(write_fd, libc::F_GETFL) };
    if status_flags < 0
        || unsafe { libc::fcntl(write_fd, libc::F_SETFL, status_flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    PIPE_WRITE.store(write_fd, Ordering::Relaxed);

    std::thread::Builder::new()
        .name("inflight-signals".into())
        .spawn(move || {
            loop {
                let mut byte = 0u8;
                // SAFETY: reads one byte into a valid buffer.
                let n = unsafe { libc::read(read_fd, (&raw mut byte).cast(), 1) };
                if n == 1 {
                    terminate(c_int::from(byte));
                }
                if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return;
            }
        })?;

    for signal in HANDLED {
        // A signal the launcher ignored on purpose (`nohup` and SIGHUP) stays
        // ignored, as it was before this handler existed.
        // SAFETY: an all-zero `sigaction` is valid; a null new action only reads.
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigaction(signal, std::ptr::null(), &mut previous) } == 0
            && previous.sa_sigaction == libc::SIG_IGN
        {
            continue;
        }
        // SAFETY: an all-zero `sigaction` is valid; the fields are set below.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = on_signal as extern "C" fn(c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        // SAFETY: `action.sa_mask` is a valid sigset_t to initialise.
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        // SAFETY: `action` is fully initialised and the handler is async-signal-safe.
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{ClientFamily, sha256_hex};
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    const CHILD_DIR: &str = "INFLIGHT_TEST_CHILD_VAULT";
    const CHILD_TX: &str = "INFLIGHT_TEST_CHILD_TX";

    fn uid() -> u32 {
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() }
    }

    fn vault(tmp: &Path) -> PathBuf {
        let dir = tmp.join("vault");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn request(tx: uuid::Uuid, phase: Outcome, code: Option<u8>) -> AppendEventRequest {
        AppendEventRequest {
            operation: "source-get".into(),
            phase,
            transaction: tx,
            actor: "djbclark".into(),
            client: ClientFamily::Claude,
            reason_sha256: Some(sha256_hex(b"read a credential")),
            command_basename: None,
            names: vec!["EXAMPLE_KEY".into()],
            result_code: code,
            expected_uid: Some(uid()),
        }
    }

    fn pending(vault: &Path, tx: uuid::Uuid) -> Option<AppendEventRequest> {
        audit::unterminated_attempt(vault, Some(uid()), tx).unwrap()
    }

    /// The last event of `tx` as `(phase, result_code)`.
    fn last_phase(vault: &Path, tx: uuid::Uuid) -> (String, Option<i64>) {
        let conn = rusqlite::Connection::open(vault.join(audit::DB_NAME)).expect("open ledger");
        conn.query_row(
            "SELECT phase, result_code FROM events WHERE transaction_id = ?1 \
             ORDER BY sequence DESC LIMIT 1",
            [tx.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    }

    /// Entry point of the child process the signal tests start. It behaves like
    /// a broker between its attempt and its terminal event, then waits to be
    /// killed. In an ordinary run the environment names no vault and it is a
    /// no-op.
    #[test]
    fn child_entry() {
        let Ok(dir) = std::env::var(CHILD_DIR) else {
            return;
        };
        let tx: uuid::Uuid = std::env::var(CHILD_TX).unwrap().parse().unwrap();
        install_signal_watcher().unwrap();
        let _tracked = begin(
            Path::new(&dir),
            request(tx, Outcome::Attempt, None),
            "source-get test",
        )
        .expect("begin");
        println!("INFLIGHT-CHILD-READY");
        io::stdout().flush().unwrap();
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Start the child and return it once it has written its attempt.
    fn start_child(vault: &Path, tx: uuid::Uuid) -> std::process::Child {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inflight::tests::child_entry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_DIR, vault)
            .env(CHILD_TX, tx.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            assert!(
                lines.read_line(&mut line).unwrap() > 0,
                "child exited before its attempt was written"
            );
            if line.contains("INFLIGHT-CHILD-READY") {
                break;
            }
        }
        child
    }

    fn kill(child: &std::process::Child, signal: c_int) {
        // SAFETY: signals a child this test started.
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
    }

    fn status_signal(status: std::process::ExitStatus) -> Option<i32> {
        use std::os::unix::process::ExitStatusExt;
        status.signal()
    }

    #[test]
    fn a_sigkilled_broker_is_settled_as_unknown_by_the_next_reaper() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let tx = uuid::Uuid::new_v4();
        let mut child = start_child(&vault, tx);

        // Alive: its marker is locked, so the reaper must leave everything be.
        assert!(pending(&vault, tx).is_some());
        let live = reap(&vault, uid(), Duration::ZERO).unwrap();
        assert_eq!(
            live,
            Reaped {
                marked_unknown: 0,
                removed: 0,
                live: 1,
                ..Default::default()
            }
        );
        assert!(pending(&vault, tx).is_some(), "a live attempt was settled");

        kill(&child, libc::SIGKILL);
        let status = child.wait().unwrap();
        assert_eq!(status_signal(status), Some(libc::SIGKILL));
        assert!(pending(&vault, tx).is_some(), "SIGKILL runs no handler");

        // Dead: the lock is free, the attempt is open, so it is provably abandoned.
        let reaped = reap(&vault, uid(), Duration::ZERO).unwrap();
        assert_eq!(
            reaped,
            Reaped {
                marked_unknown: 1,
                removed: 0,
                live: 0,
                ..Default::default()
            }
        );
        assert!(pending(&vault, tx).is_none());
        assert_eq!(last_phase(&vault, tx), ("unknown".into(), Some(125)));
        assert!(!vault.join(DIR_NAME).join(tx.to_string()).exists());
        // The chain is intact: attempt + unknown, appended, nothing rewritten.
        assert_eq!(audit::verify(&vault, Some(uid())).unwrap().count, 2);
        // And it is idempotent.
        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap(),
            Reaped::default()
        );
    }

    #[test]
    fn a_sigtermed_broker_records_unknown_itself_and_exits_143() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let tx = uuid::Uuid::new_v4();
        let mut child = start_child(&vault, tx);
        assert!(pending(&vault, tx).is_some());

        kill(&child, libc::SIGTERM);
        let status = child.wait().unwrap();

        assert_eq!(status.code(), Some(128 + libc::SIGTERM));
        assert!(
            pending(&vault, tx).is_none(),
            "the handler left the attempt open"
        );
        assert_eq!(last_phase(&vault, tx), ("unknown".into(), Some(125)));
        assert!(
            !vault.join(DIR_NAME).join(tx.to_string()).exists(),
            "a recorded outcome leaves no marker"
        );
        assert_eq!(audit::verify(&vault, Some(uid())).unwrap().count, 2);
    }

    #[test]
    fn sighup_and_sigint_are_handled_like_sigterm() {
        for signal in [libc::SIGHUP, libc::SIGINT] {
            let tmp = tempfile::tempdir().unwrap();
            let vault = vault(tmp.path());
            let tx = uuid::Uuid::new_v4();
            let mut child = start_child(&vault, tx);
            kill(&child, signal);
            assert_eq!(child.wait().unwrap().code(), Some(128 + signal));
            assert_eq!(last_phase(&vault, tx), ("unknown".into(), Some(125)));
        }
    }

    #[test]
    fn an_attempt_with_no_marker_is_never_reaped() {
        // An attempt written without a marker (every historical one) stays open.
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let tx = uuid::Uuid::new_v4();
        audit::append_event(&vault, request(tx, Outcome::Attempt, None)).unwrap();

        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap(),
            Reaped::default()
        );
        assert!(pending(&vault, tx).is_some());
    }

    #[test]
    fn a_young_marker_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let tx = uuid::Uuid::new_v4();
        audit::append_event(&vault, request(tx, Outcome::Attempt, None)).unwrap();
        Marker::acquire(&vault, tx, "x").unwrap(); // dropped: lock free, file stays

        assert_eq!(reap(&vault, uid(), MIN_AGE).unwrap(), Reaped::default());
        assert!(pending(&vault, tx).is_some());
        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap().marked_unknown,
            1
        );
    }

    #[test]
    fn a_marker_with_no_attempt_is_only_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let tx = uuid::Uuid::new_v4();
        // The ledger must exist for the lookup; give it an unrelated settled event.
        let other = uuid::Uuid::new_v4();
        audit::append_event(&vault, request(other, Outcome::Attempt, None)).unwrap();
        audit::append_event(&vault, request(other, Outcome::Success, Some(0))).unwrap();
        Marker::acquire(&vault, tx, "x").unwrap();

        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap(),
            Reaped {
                marked_unknown: 0,
                removed: 1,
                live: 0,
                ..Default::default()
            }
        );
        assert_eq!(audit::verify(&vault, Some(uid())).unwrap().count, 2);
        assert!(!vault.join(DIR_NAME).join(tx.to_string()).exists());
    }

    #[test]
    fn a_settled_transaction_gets_no_second_terminal_event() {
        // The holder finished its terminal append but died before unlinking.
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let tx = uuid::Uuid::new_v4();
        audit::append_event(&vault, request(tx, Outcome::Attempt, None)).unwrap();
        Marker::acquire(&vault, tx, "x").unwrap();
        audit::append_event(&vault, request(tx, Outcome::Success, Some(0))).unwrap();

        assert_eq!(reap(&vault, uid(), Duration::ZERO).unwrap().removed, 1);
        assert_eq!(audit::verify(&vault, Some(uid())).unwrap().count, 2);
        assert_eq!(last_phase(&vault, tx).0, "success");
    }

    #[test]
    fn the_scan_is_capped() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let txs: Vec<_> = (0..SCAN_CAP + 5).map(|_| uuid::Uuid::new_v4()).collect();
        for tx in &txs {
            audit::append_event(&vault, request(*tx, Outcome::Attempt, None)).unwrap();
            Marker::acquire(&vault, *tx, "x").unwrap();
        }

        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap().marked_unknown,
            SCAN_CAP
        );
        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap().marked_unknown,
            5,
            "the rest wait for the next call"
        );
        assert!(txs.iter().all(|tx| pending(&vault, *tx).is_none()));
    }

    #[test]
    fn strangers_in_the_directory_are_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let tx = uuid::Uuid::new_v4();
        audit::append_event(&vault, request(tx, Outcome::Attempt, None)).unwrap();
        let dir = ensure_dir(&vault).unwrap();
        fs::write(dir.join("notes.txt"), "x").unwrap();
        // A symlink named like a transaction must not be followed.
        let target = tmp.path().join("target");
        fs::write(&target, "x").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(tx.to_string())).unwrap();

        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap(),
            Reaped::default()
        );
        assert!(pending(&vault, tx).is_some());
        assert!(dir.join("notes.txt").exists());
    }

    #[test]
    fn marker_directory_must_be_private() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let dir = ensure_dir(&vault).unwrap();
        // Ours but too open: repaired to exactly 0700.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        Marker::acquire(&vault, uuid::Uuid::new_v4(), "x").unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
        // Not a directory at all: refused.
        let other = tmp.path().join("other");
        fs::create_dir(&other).unwrap();
        fs::write(other.join(DIR_NAME), "x").unwrap();
        let error = Marker::acquire(&other, uuid::Uuid::new_v4(), "x").unwrap_err();
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::PermissionDenied
                    | io::ErrorKind::AlreadyExists
                    | io::ErrorKind::NotADirectory
            ),
            "{error:?}"
        );
    }

    #[test]
    fn doctor_sees_a_dead_marker_but_not_a_live_one() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let live = uuid::Uuid::new_v4();
        let dead = uuid::Uuid::new_v4();
        let _held = Marker::acquire(&vault, live, "source-get claude pid=1").unwrap();
        drop(Marker::acquire(&vault, dead, "source-get claude pid=2").unwrap());

        let stale = stale_markers(&vault, None, Duration::ZERO);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].transaction, dead);
        assert_eq!(stale[0].detail, "source-get claude pid=2");
        // Read-only: both files are still there, and nothing was settled.
        assert!(vault.join(DIR_NAME).join(dead.to_string()).exists());
        assert!(
            stale_markers(&vault, None, MIN_AGE).is_empty(),
            "young ones are not stale"
        );
    }

    #[test]
    fn an_absent_directory_is_an_empty_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap(),
            Reaped::default()
        );
        assert!(stale_markers(&vault, None, Duration::ZERO).is_empty());
    }

    /// Child of the umask test: the umask is process-wide, so it is changed in
    /// a process of its own rather than under the other tests.
    #[test]
    fn umask_child() {
        let Ok(dir) = std::env::var("INFLIGHT_TEST_UMASK_VAULT") else {
            return;
        };
        // SAFETY: umask has no preconditions; this process exits soon after.
        unsafe { libc::umask(0o777) };
        let marker = Marker::acquire(Path::new(&dir), uuid::Uuid::new_v4(), "x")
            .expect("a umask of 0777 must not break marker creation");
        drop(marker);
    }

    #[test]
    fn a_hostile_umask_does_not_disable_the_markers() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inflight::tests::umask_child",
                "--test-threads=1",
            ])
            .env("INFLIGHT_TEST_UMASK_VAULT", &vault)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "the child could not create a marker");
        let dir = vault.join(DIR_NAME);
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
        let file = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
        assert_eq!(fs::metadata(file).unwrap().mode() & 0o7777, 0o600);
        // An earlier bad mode is repaired, not fatal.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        Marker::acquire(&vault, uuid::Uuid::new_v4(), "x").unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
    }

    #[test]
    fn a_symlinked_directory_and_a_hardlinked_marker_are_not_trusted() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let tx = uuid::Uuid::new_v4();
        fs::write(elsewhere.join(tx.to_string()), "root-only file contents").unwrap();
        std::os::unix::fs::symlink(&elsewhere, vault.join(DIR_NAME)).unwrap();
        assert!(stale_markers(&vault, None, Duration::ZERO).is_empty());
        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap(),
            Reaped::default()
        );
        assert!(Marker::acquire(&vault, uuid::Uuid::new_v4(), "x").is_err());
        fs::remove_file(vault.join(DIR_NAME)).unwrap();

        // A marker name that is a second name for another file is ignored.
        let dir = ensure_dir(&vault).unwrap();
        let secret = tmp.path().join("secret");
        fs::write(&secret, "private").unwrap();
        fs::hard_link(&secret, dir.join(tx.to_string())).unwrap();
        assert!(stale_markers(&vault, None, Duration::ZERO).is_empty());
    }

    #[test]
    fn doctor_detail_is_one_short_printable_line() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let tx = uuid::Uuid::new_v4();
        let long = format!("\x1b[31mred\x07 {}\nsecond line", "a".repeat(500));
        drop(Marker::acquire(&vault, tx, &long).unwrap());
        let stale = stale_markers(&vault, None, Duration::ZERO);
        assert_eq!(stale.len(), 1);
        assert!(stale[0].detail.chars().all(|c| !c.is_control()));
        assert!(stale[0].detail.len() <= 120 * 4 && !stale[0].detail.contains("second"));
    }

    #[test]
    fn one_unsettleable_marker_does_not_stop_the_others() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let bad = uuid::Uuid::new_v4();
        let good = uuid::Uuid::new_v4();
        audit::append_event(&vault, request(good, Outcome::Attempt, None)).unwrap();
        let dir = ensure_dir(&vault).unwrap();
        // A directory named like a transaction cannot be probed as a marker.
        let marker = Marker::acquire(&vault, good, "x").unwrap();
        drop(marker);
        fs::create_dir(dir.join(bad.to_string())).unwrap();
        let summary = reap(&vault, uid(), Duration::ZERO).unwrap();
        assert_eq!(summary.marked_unknown, 1, "{summary:?}");
        assert!(pending(&vault, good).is_none());
    }

    #[test]
    fn a_signal_flood_cannot_block_the_handler() {
        let mut fds = [0 as c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let flags = unsafe { libc::fcntl(fds[1], libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(fds[1], libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        // Far more bytes than any pipe buffer holds: a blocking write would hang.
        let byte = 15u8;
        let mut would_block = false;
        for _ in 0..200_000 {
            let n = unsafe { libc::write(fds[1], (&raw const byte).cast(), 1) };
            if n < 0 {
                would_block = io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock;
                break;
            }
        }
        assert!(would_block, "the pipe must refuse, not block");
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    struct InheritedFdChild {
        pid: libc::pid_t,
        release_write_fd: c_int,
    }

    impl InheritedFdChild {
        /// Fork a child that inherits open fds (simulating the window between
        /// `fork()` and `execve()` before `O_CLOEXEC` closes them) and blocks
        /// on a pipe until dropped.
        fn spawn() -> Self {
            let mut fds = [0 as c_int; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(fds[0]);
                    libc::close(fds[1]);
                }
                panic!("fork failed: {err}");
            }
            if pid == 0 {
                unsafe {
                    libc::close(fds[1]);
                    let mut byte = 0u8;
                    let _ = libc::read(fds[0], (&raw mut byte).cast(), 1);
                    libc::close(fds[0]);
                    libc::_exit(0);
                }
            }
            unsafe { libc::close(fds[0]) };
            Self {
                pid,
                release_write_fd: fds[1],
            }
        }
    }

    impl Drop for InheritedFdChild {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.release_write_fd);
                let mut status: c_int = 0;
                libc::waitpid(self.pid, &mut status, 0);
            }
        }
    }

    #[test]
    fn marker_and_probe_unlock_clear_inherited_fd_lock_before_child_exec() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());

        // 1. Marker::drop leaves the file and clears LOCK_UN even while a
        //    forked child still holds the inherited open file description.
        let dead = uuid::Uuid::new_v4();
        let dead_marker = Marker::acquire(&vault, dead, "dead").unwrap();
        let dead_path = dead_marker.path().to_path_buf();
        let child = InheritedFdChild::spawn();
        drop(dead_marker);
        let stale = stale_markers(&vault, None, Duration::ZERO);
        assert_eq!(stale.len(), 1, "expected dead marker after Marker::drop");
        assert_eq!(stale[0].transaction, dead);
        assert!(dead_path.exists());
        drop(child);

        // 2. ProbeLock::drop clears LOCK_UN while a child inherits the probe fd.
        let probed = probe(&dead_path, None)
            .unwrap()
            .expect("dead marker must be probeable");
        let child = InheritedFdChild::spawn();
        drop(probed);
        let stale = stale_markers(&vault, None, Duration::ZERO);
        assert_eq!(stale.len(), 1, "expected dead marker after ProbeLock::drop");
        assert_eq!(stale[0].transaction, dead);
        drop(child);

        // 3. Marker::release unlinks the path before issuing LOCK_UN and clears
        //    the lock on the inode even with an inherited descriptor alive.
        let released = uuid::Uuid::new_v4();
        let released_marker = Marker::acquire(&vault, released, "released").unwrap();
        let released_path = released_marker.path().to_path_buf();
        let other_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&released_path)
            .unwrap();
        assert_eq!(
            flock(&other_fd, libc::LOCK_EX | libc::LOCK_NB)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        let child = InheritedFdChild::spawn();
        released_marker.release();
        assert!(!released_path.exists(), "Marker::release must unlink file");
        flock(&other_fd, libc::LOCK_EX | libc::LOCK_NB)
            .expect("Marker::release must issue LOCK_UN before closing fd");
        unlock_file(&other_fd);
        drop(other_fd);
        drop(child);
    }

    #[test]
    fn stale_marker_detection_and_reap_under_concurrent_subprocess_spawning() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        // Seed ledger with one settled unrelated event so reap exercises settle().
        let other = uuid::Uuid::new_v4();
        audit::append_event(&vault, request(other, Outcome::Attempt, None)).unwrap();
        audit::append_event(&vault, request(other, Outcome::Success, Some(0))).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let spawns = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(3));
        let mut spawners = Vec::new();
        for _ in 0..2 {
            let stop = Arc::clone(&stop);
            let spawns = Arc::clone(&spawns);
            let start = Arc::clone(&start);
            spawners.push(std::thread::spawn(move || {
                start.wait();
                while !stop.load(Ordering::Relaxed) {
                    let status = Command::new("/bin/sh")
                        .args(["-c", ":"])
                        .env("SUDO_SECRETSPEC_INFLIGHT_STRESS", "1")
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .expect("spawn /bin/sh");
                    assert!(status.success());
                    spawns.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }

        start.wait();
        for iter in 0..100 {
            let live = uuid::Uuid::new_v4();
            let dead = uuid::Uuid::new_v4();
            let live_marker = Marker::acquire(&vault, live, "live").unwrap();
            let live_path = live_marker.path().to_path_buf();
            let dead_marker = Marker::acquire(&vault, dead, "dead").unwrap();
            let dead_path = dead_marker.path().to_path_buf();
            drop(dead_marker);

            for pass in 0..2 {
                let stale = stale_markers(&vault, None, Duration::ZERO);
                assert_eq!(
                    stale.len(),
                    1,
                    "iter {iter} pass {pass}: expected only dead marker, got {stale:?}"
                );
                assert_eq!(stale[0].transaction, dead);
            }

            if iter % 4 == 0 {
                let reaped = reap(&vault, uid(), Duration::ZERO).unwrap();
                assert_eq!(
                    reaped,
                    Reaped {
                        marked_unknown: 0,
                        removed: 1,
                        live: 1,
                        failed: 0,
                        first_error: None,
                    }
                );
                assert!(!dead_path.exists());
            } else {
                fs::remove_file(&dead_path).unwrap();
            }

            live_marker.release();
            assert!(!live_path.exists());
        }

        stop.store(true, Ordering::Relaxed);
        for handle in spawners {
            handle.join().unwrap();
        }
        assert!(spawns.load(Ordering::Relaxed) > 0);
    }
}
