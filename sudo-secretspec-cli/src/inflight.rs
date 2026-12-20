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
//! [`install_signal_watcher`] catches SIGTERM, SIGHUP, SIGINT, SIGQUIT, SIGALRM,
//! SIGUSR1 and SIGUSR2 (when not already ignored by the launcher). The handler
//! only writes a byte to a pipe (all it may safely do); a thread reads the pipe
//! and, if an attempt is open, appends the `unknown` event itself and exits with
//! `128 + signal`. It shares one mutex with [`Tracked::finish`], so exactly one
//! terminal event is written per transaction. A signal that arrives after the
//! terminal event is recorded still ends the process with `128 + signal`, so a
//! caller may see a failure for an operation the ledger records as done.
//! Uncatchable and fault signals (such as SIGKILL, SIGABRT, SIGSEGV and
//! SIGXCPU) rely on the kernel releasing the marker lock so [`reap`] settles
//! the attempt instead.

use std::ffi::{CStr, CString, c_int};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, Once, PoisonError};
use std::time::{Duration, SystemTime};

use crate::audit::{self, AppendEventRequest, AuditError, AuditEvent, Outcome, UnterminatedError};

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

/// Most retries when a reaper unlinks a brand-new marker between create and lock.
const MAX_ACQUIRE_RETRIES: usize = 16;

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

/// Releases a locked marker's `flock` with `LOCK_UN` before closing its fd.
struct ProbeLock(Option<File>);

impl ProbeLock {
    fn new(file: File) -> Self {
        Self(Some(file))
    }

    fn file(&self) -> &File {
        self.0.as_ref().expect("probe lock file still held")
    }

    fn file_mut(&mut self) -> &mut File {
        self.0.as_mut().expect("probe lock file still held")
    }

    fn into_inner(mut self) -> File {
        self.0.take().expect("probe lock file still held")
    }
}

impl Drop for ProbeLock {
    fn drop(&mut self) {
        if let Some(file) = self.0.take() {
            unlock_file(&file);
        }
    }
}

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

fn open_dir_nofollow(dir: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(dir)
}

fn c_file_name(name: &str) -> io::Result<CString> {
    if name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "marker name must be a single path component",
        ));
    }
    CString::new(name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "marker name must not contain NUL bytes",
        )
    })
}

fn open_marker_at(
    dir: &File,
    name: &CString,
    flags: c_int,
    mode: libc::mode_t,
) -> io::Result<File> {
    loop {
        // SAFETY: `dir` owns a valid directory descriptor, `name` is a valid
        // NUL-terminated single path component, and `mode` is promoted to
        // `c_uint` for the variadic `openat` signature.
        let fd =
            unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, mode as libc::c_uint) };
        if fd >= 0 {
            // SAFETY: `openat` returned a fresh owned descriptor.
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

struct EntryMeta {
    dev: u64,
    ino: u64,
    uid: u32,
    nlink: u64,
    is_file: bool,
    modified: SystemTime,
}

fn fstatat_nofollow(dir: &File, name: &CString) -> io::Result<EntryMeta> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dir` owns a valid directory descriptor, `name` is a valid
    // NUL-terminated single component, and `st` is writable for `sizeof(stat)`.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    let modified = if st.st_mtime >= 0 && (0..1_000_000_000).contains(&st.st_mtime_nsec) {
        SystemTime::UNIX_EPOCH + Duration::new(st.st_mtime as u64, st.st_mtime_nsec as u32)
    } else {
        SystemTime::UNIX_EPOCH
    };
    // Field widths differ between Linux and macOS (`dev_t`, `mode_t`, `nlink_t`).
    #[allow(clippy::unnecessary_cast)]
    Ok(EntryMeta {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        uid: st.st_uid,
        nlink: st.st_nlink as u64,
        is_file: (st.st_mode as u32 & libc::S_IFMT as u32) == libc::S_IFREG as u32,
        modified,
    })
}

fn unlink_at(dir: &File, name: &CString) -> io::Result<()> {
    // SAFETY: `dir` owns a valid directory descriptor and `name` is NUL-terminated.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn fchmod_private(dir: &File) -> io::Result<()> {
    // SAFETY: `dir` owns a valid directory descriptor.
    if unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `fdopendir` and is closed once here.
        unsafe {
            libc::closedir(self.0);
        }
    }
}

fn read_dir_names(dir: &File) -> io::Result<Vec<String>> {
    // SAFETY: `dir` owns a valid descriptor; `F_DUPFD_CLOEXEC` creates a
    // separate fd that `closedir` takes ownership of without closing `dir`.
    let dup_fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dup_fd` is a valid open directory descriptor.
    let raw = unsafe { libc::fdopendir(dup_fd) };
    if raw.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so ownership of `dup_fd` stayed with us.
        unsafe { libc::close(dup_fd) };
        return Err(err);
    }
    let stream = DirStream(raw);
    // Rewind in case any caller read this open file description previously.
    // SAFETY: `stream.0` is a valid `DIR*`.
    unsafe { libc::rewinddir(stream.0) };
    let mut names = Vec::new();
    let mut seen = 0usize;
    while seen < MAX_DIR_ENTRIES {
        // SAFETY: `errno_location` is valid on this thread; clearing distinguishes EOF from error.
        unsafe { *errno_location() = 0 };
        // SAFETY: `stream.0` is valid and we copy `d_name` before the next call.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                return Err(err);
            }
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated C string inside `dirent`.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        seen += 1;
        if let Ok(s) = name.to_str() {
            names.push(s.to_owned());
        }
    }
    Ok(names)
}

/// Create (if needed), open without following symlinks, and validate
/// `<vault>/.inflight`: a real directory, owned by this process's effective
/// user, with mode `0700`.
fn ensure_dir(vault: &Path) -> io::Result<(PathBuf, File)> {
    let dir = vault.join(DIR_NAME);
    match with_private_umask(|| DirBuilder::new().mode(0o700).create(&dir)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let dir_file = match open_dir_nofollow(&dir) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            // Recover an owned directory left unreadable (e.g. mode 0000 from
            // an earlier hostile umask), confirming via symlink_metadata and
            // dev/ino that we did not follow a symlink or chmod a replacement.
            let before = fs::symlink_metadata(&dir)?;
            if !before.is_dir() || before.uid() != euid || before.mode() & 0o7777 == 0o700 {
                return Err(e);
            }
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            let file = open_dir_nofollow(&dir)?;
            let after = file.metadata()?;
            if (after.dev(), after.ino()) != (before.dev(), before.ino()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} changed while repairing permissions", dir.display()),
                ));
            }
            file
        }
        Err(e) => return Err(e),
    };
    let mut meta = dir_file.metadata()?;
    // Ours but not exactly 0700 (an earlier call under a hostile umask, or a
    // careless chmod): repair it via fchmod rather than fail every operation.
    if meta.is_dir() && meta.uid() == euid && meta.mode() & 0o7777 != 0o700 {
        fchmod_private(&dir_file)?;
        meta = dir_file.metadata()?;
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
    Ok((dir, dir_file))
}

impl Marker {
    /// Create `<vault>/.inflight/<transaction>` and lock it.
    ///
    /// If a reaper unlinks the newly created file in the gap between `openat`
    /// and `flock`, the inode check detects it and retries on a fresh file, so
    /// a returned `Marker` is always both linked at its path and exclusively
    /// locked.
    ///
    /// `detail` is written into the file for `doctor` (operation, client, pid);
    /// it must not carry secret values or names.
    pub fn acquire(vault: &Path, transaction: uuid::Uuid, detail: &str) -> io::Result<Marker> {
        Self::acquire_with_hook(vault, transaction, detail, || {})
    }

    fn acquire_with_hook(
        vault: &Path,
        transaction: uuid::Uuid,
        detail: &str,
        mut before_lock: impl FnMut(),
    ) -> io::Result<Marker> {
        let name_str = transaction.to_string();
        let name = c_file_name(&name_str)?;
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };

        for _ in 0..MAX_ACQUIRE_RETRIES {
            let (dir_path, dir_file) = ensure_dir(vault)?;
            let file = with_private_umask(|| {
                open_marker_at(
                    &dir_file,
                    &name,
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            })?;
            before_lock();
            // Blocking, on purpose: a scanner (`reap`, `doctor`) may hold the lock
            // for an instant while it probes a file it found mid-creation, and
            // failing the broker for that would be a self-inflicted outage.
            flock(&file, libc::LOCK_EX)?;
            let mut locked = ProbeLock::new(file);
            let fd_meta = locked.file().metadata()?;
            if !fd_meta.is_file() || fd_meta.uid() != euid || fd_meta.nlink() != 1 {
                // If a reaper unlinked our file during the create-to-lock gap,
                // `nlink()` is 0; recreate it under a fresh inode.
                if fd_meta.is_file() && fd_meta.uid() == euid && fd_meta.nlink() == 0 {
                    drop(locked);
                    continue;
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "in-flight marker changed unexpectedly before locking",
                ));
            }
            match fstatat_nofollow(&dir_file, &name) {
                Ok(entry)
                    if entry.is_file
                        && entry.uid == euid
                        && entry.nlink == 1
                        && entry.dev == fd_meta.dev()
                        && entry.ino == fd_meta.ino() =>
                {
                    // Diagnostic only; the lock, not the content, is the proof.
                    let _ = locked.file_mut().write_all(detail.as_bytes());
                    return Ok(Marker {
                        file: locked.into_inner(),
                        path: dir_path.join(&name_str),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // Unlinked between create and lock; retry on a fresh inode.
                    drop(locked);
                    continue;
                }
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "in-flight marker was replaced before locking",
                    ));
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "in-flight marker could not be locked without being removed",
        ))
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
    name: CString,
    path: PathBuf,
    transaction: uuid::Uuid,
    age: Duration,
}

/// Open `<vault>/.inflight` without following symlinks and verify that it is a
/// real directory owned by `owner`. Returns `Ok(None)` when absent, symlinked,
/// not a directory, or owned by another user.
fn open_dir_for_scan(dir: &Path, owner: u32) -> io::Result<Option<File>> {
    let dir_file = match open_dir_nofollow(dir) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let meta = dir_file.metadata()?;
    if !meta.is_dir() || meta.uid() != owner {
        return Ok(None);
    }
    Ok(Some(dir_file))
}

/// Markers at least `min_age` old, oldest first, scanned relative to the pinned
/// `dir_file` descriptor. Entries that are not a regular file named by a
/// canonical transaction UUID owned by `owner` are ignored: nothing here
/// follows a symlink or touches a stranger.
fn candidates_in_dir(
    dir_path: &Path,
    dir_file: &File,
    owner: u32,
    min_age: Duration,
) -> io::Result<Vec<Candidate>> {
    let names = read_dir_names(dir_file)?;
    let now = SystemTime::now();
    let mut found = Vec::new();
    for name in names {
        let Ok(transaction) = uuid::Uuid::parse_str(&name) else {
            continue;
        };
        if transaction.to_string() != name {
            continue;
        }
        let Ok(c_name) = c_file_name(&name) else {
            continue;
        };
        let Ok(meta) = fstatat_nofollow(dir_file, &c_name) else {
            continue;
        };
        // One name only: a hardlink to some other file is not a marker.
        if !meta.is_file || meta.nlink != 1 || meta.uid != owner {
            continue;
        }
        let age = now.duration_since(meta.modified).unwrap_or(Duration::ZERO);
        if age >= min_age {
            found.push(Candidate {
                name: c_name,
                path: dir_path.join(&name),
                transaction,
                age,
            });
        }
    }
    found.sort_by_key(|c| std::cmp::Reverse(c.age));
    Ok(found)
}

/// Choose up to `cap` candidates from an oldest-first slice. When more than
/// `cap` markers are eligible, split the budget between oldest and newest so
/// permanently failing markers at one end cannot hide healthy markers at the
/// other.
fn select_candidates(found: Vec<Candidate>, cap: usize) -> Vec<Candidate> {
    if found.len() <= cap {
        return found;
    }
    let oldest_count = cap / 2;
    let newest_count = cap - oldest_count;
    let mut iter = found.into_iter();
    let mut selected: Vec<Candidate> = iter.by_ref().take(oldest_count).collect();
    let rest: Vec<Candidate> = iter.collect();
    selected.extend(rest.into_iter().rev().take(newest_count));
    selected
}

enum Probe {
    Locked(ProbeLock, fs::Metadata),
    Live,
    Gone,
}

/// Open `name` relative to `dir_file` and try to take its lock without waiting.
fn probe_in_dir(dir_file: &File, name: &CString, owner: u32) -> io::Result<Probe> {
    let file = match open_marker_at(
        dir_file,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Probe::Gone),
        Err(e) => return Err(e),
    };
    probe_opened(dir_file, name, file, owner)
}

fn probe_opened(dir_file: &File, name: &CString, file: File, owner: u32) -> io::Result<Probe> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != owner {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "in-flight marker is not a regular file owned by the service user",
        ));
    }
    if meta.nlink() == 0 {
        // Concurrently unlinked between `openat` and `fstat` (e.g. a normal
        // `Marker::release`); treat the race as gone, not as a failure.
        return Ok(Probe::Gone);
    }
    if meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "in-flight marker is not a single-name regular file owned by the service user",
        ));
    }
    match flock(&file, libc::LOCK_EX | libc::LOCK_NB) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(Probe::Live),
        Err(e) => return Err(e),
    }
    let locked = ProbeLock::new(file);
    // Confirm the directory entry still names the exact inode we locked.
    match fstatat_nofollow(dir_file, name) {
        Ok(entry) if entry.dev == meta.dev() && entry.ino == meta.ino() => {
            if !entry.is_file || entry.uid != owner || entry.nlink != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "in-flight marker is not a single-name regular file owned by the service user",
                ));
            }
            Ok(Probe::Locked(locked, meta))
        }
        Ok(_) => Ok(Probe::Gone),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Probe::Gone),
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

/// Ledger-wide failures after which one call stops, so a broken ledger costs
/// bounded time. Per-marker failures do not trip this limit.
const MAX_FAILURES: usize = 3;

enum SettleError {
    /// Failure isolated to this marker or its transaction rows; does not stop
    /// the scan from settling other markers.
    Marker(io::Error),
    /// Failure affecting the ledger itself; bounded by [`MAX_FAILURES`].
    Ledger(io::Error),
}

/// Settle the markers of dead brokers: append `unknown` for their open attempts
/// and remove them. At most [`SCAN_CAP`] markers are examined per call.
///
/// Never touches an attempt without a marker, and never a marker whose lock is
/// held. A marker that fails on its own (unreadable file or corrupt row) is
/// skipped without blocking other markers; after [`MAX_FAILURES`] ledger-wide
/// failures the call gives up, so a broken ledger costs bounded time. Only a
/// directory that cannot be read at all is an `Err`.
pub fn reap(vault: &Path, service_uid: u32, min_age: Duration) -> io::Result<Reaped> {
    let dir = vault.join(DIR_NAME);
    let mut summary = Reaped::default();
    let Some(dir_file) = open_dir_for_scan(&dir, service_uid)? else {
        return Ok(summary);
    };
    let mut ledger_failures = 0usize;
    for candidate in select_candidates(
        candidates_in_dir(&dir, &dir_file, service_uid, min_age)?,
        SCAN_CAP,
    ) {
        match settle(vault, &dir_file, service_uid, &candidate) {
            Ok(Settled::Marked) => summary.marked_unknown += 1,
            Ok(Settled::Removed) => summary.removed += 1,
            Ok(Settled::Live) => summary.live += 1,
            Ok(Settled::Gone) => {}
            Err(SettleError::Marker(e)) => {
                summary.failed += 1;
                summary.first_error.get_or_insert_with(|| e.to_string());
            }
            Err(SettleError::Ledger(e)) => {
                summary.failed += 1;
                ledger_failures += 1;
                summary.first_error.get_or_insert_with(|| e.to_string());
                if ledger_failures >= MAX_FAILURES {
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

fn settle(
    vault: &Path,
    dir_file: &File,
    service_uid: u32,
    candidate: &Candidate,
) -> Result<Settled, SettleError> {
    let (locked, locked_meta) = match probe_in_dir(dir_file, &candidate.name, service_uid) {
        Ok(Probe::Locked(lock, meta)) => (lock, meta),
        Ok(Probe::Live) => return Ok(Settled::Live),
        Ok(Probe::Gone) => return Ok(Settled::Gone),
        Err(e) => return Err(SettleError::Marker(e)),
    };
    // The lock is ours, so the holder is dead or finished. Ask the ledger only
    // now: a settled transaction needs nothing, and an open one is provably
    // abandoned.
    let open =
        audit::unterminated_attempt_classified(vault, Some(service_uid), candidate.transaction)
            .map_err(|e| match e {
                UnterminatedError::Row(err) => SettleError::Marker(io::Error::other(err)),
                UnterminatedError::Ledger(err) => SettleError::Ledger(io::Error::other(err)),
            })?;
    let outcome = if let Some(mut request) = open {
        request.phase = Outcome::Unknown;
        request.result_code = Some(UNKNOWN_RESULT);
        audit::validate_append_request(&request)
            .map_err(|e| SettleError::Marker(io::Error::other(e)))?;
        audit::append_event(vault, request)
            .map_err(|e| SettleError::Ledger(io::Error::other(e)))?;
        Settled::Marked
    } else {
        Settled::Removed
    };
    if let Ok(entry) = fstatat_nofollow(dir_file, &candidate.name)
        && entry.is_file
        && entry.nlink == 1
        && entry.uid == service_uid
        && entry.dev == locked_meta.dev()
        && entry.ino == locked_meta.ino()
    {
        // Unlink while `locked` still holds LOCK_EX; `ProbeLock::drop` then
        // issues LOCK_UN before closing the descriptor.
        let _ = unlink_at(dir_file, &candidate.name);
    }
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
/// ledger or removed. Fails closed (returns nothing) when `owner` is `None` or
/// when `.inflight` is absent, unreadable, not a real directory, or owned by
/// another user.
pub fn stale_markers(vault: &Path, owner: Option<u32>, min_age: Duration) -> Vec<Stale> {
    let Some(owner) = owner else {
        return Vec::new();
    };
    let dir = vault.join(DIR_NAME);
    let Ok(Some(dir_file)) = open_dir_for_scan(&dir, owner) else {
        return Vec::new();
    };
    let Ok(found) = candidates_in_dir(&dir, &dir_file, owner, min_age) else {
        return Vec::new();
    };
    let mut stale = Vec::new();
    for candidate in found {
        let Ok(Probe::Locked(mut file, _)) = probe_in_dir(&dir_file, &candidate.name, owner) else {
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

/// Default-kill signals that `sudo` relays and this broker can safely catch.
/// Uncatchable and fault signals (such as `SIGKILL`, `SIGABRT`, `SIGSEGV`, and
/// `SIGXCPU`) are covered by the marker instead. Signals already set to
/// `SIG_IGN` by the runtime or launcher (such as `SIGPIPE` or `nohup`'s
/// `SIGHUP`) stay ignored.
const HANDLED: [c_int; 7] = [
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGALRM,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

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

/// Route SIGTERM, SIGHUP, SIGINT, SIGQUIT, SIGALRM, SIGUSR1 and SIGUSR2 to a
/// thread that settles the open attempt before the process exits. Signals
/// already set to `SIG_IGN` stay ignored. Idempotent. Call once, before
/// [`begin`].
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
    fn other_handled_signals_are_handled_like_sigterm() {
        for signal in [
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGALRM,
            libc::SIGUSR1,
            libc::SIGUSR2,
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let vault = vault(tmp.path());
            let tx = uuid::Uuid::new_v4();
            let mut child = start_child(&vault, tx);
            kill(&child, signal);
            assert_eq!(
                child.wait().unwrap().code(),
                Some(128 + signal),
                "signal {signal}"
            );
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
        let (dir, _) = ensure_dir(&vault).unwrap();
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
        let (dir, _) = ensure_dir(&vault).unwrap();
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

        let stale = stale_markers(&vault, Some(uid()), Duration::ZERO);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].transaction, dead);
        assert_eq!(stale[0].detail, "source-get claude pid=2");
        // Read-only: both files are still there, and nothing was settled.
        assert!(vault.join(DIR_NAME).join(dead.to_string()).exists());
        assert!(
            stale_markers(&vault, Some(uid()), MIN_AGE).is_empty(),
            "young ones are not stale"
        );
    }

    #[test]
    fn stale_markers_fails_closed_without_an_owner() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let dead = uuid::Uuid::new_v4();
        drop(Marker::acquire(&vault, dead, "must-not-be-read").unwrap());
        assert!(stale_markers(&vault, None, Duration::ZERO).is_empty());
    }

    #[test]
    fn an_absent_directory_is_an_empty_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap(),
            Reaped::default()
        );
        assert!(stale_markers(&vault, Some(uid()), Duration::ZERO).is_empty());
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
        assert!(stale_markers(&vault, Some(uid()), Duration::ZERO).is_empty());
        assert_eq!(
            reap(&vault, uid(), Duration::ZERO).unwrap(),
            Reaped::default()
        );
        assert!(Marker::acquire(&vault, uuid::Uuid::new_v4(), "x").is_err());
        fs::remove_file(vault.join(DIR_NAME)).unwrap();

        // A marker name that is a second name for another file is ignored.
        let (dir, _) = ensure_dir(&vault).unwrap();
        let secret = tmp.path().join("secret");
        fs::write(&secret, "private").unwrap();
        fs::hard_link(&secret, dir.join(tx.to_string())).unwrap();
        assert!(stale_markers(&vault, Some(uid()), Duration::ZERO).is_empty());
    }

    #[test]
    fn swapped_inflight_dir_is_not_followed_after_open() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let (dir, dir_file) = ensure_dir(&vault).unwrap();
        let real_tx = uuid::Uuid::new_v4();
        drop(Marker::acquire(&vault, real_tx, "real-marker").unwrap());

        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let evil_tx = uuid::Uuid::new_v4();
        fs::write(elsewhere.join(evil_tx.to_string()), "from-elsewhere").unwrap();

        // Swap `.inflight` for a symlink after the dirfd is pinned.
        fs::rename(&dir, tmp.path().join("inflight-old")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();

        let found = candidates_in_dir(&dir, &dir_file, uid(), Duration::ZERO).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].transaction, real_tx);
        assert!(matches!(
            probe_in_dir(
                &dir_file,
                &c_file_name(&evil_tx.to_string()).unwrap(),
                uid()
            ),
            Ok(Probe::Gone)
        ));
        assert!(stale_markers(&vault, Some(uid()), Duration::ZERO).is_empty());
    }

    #[test]
    fn acquire_retries_when_reaper_unlinks_marker_between_create_and_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        // Ensure a ledger exists so the reaper removes the unlocked marker cleanly.
        let other = uuid::Uuid::new_v4();
        audit::append_event(&vault, request(other, Outcome::Attempt, None)).unwrap();
        audit::append_event(&vault, request(other, Outcome::Success, Some(0))).unwrap();

        let tx = uuid::Uuid::new_v4();
        let ran = std::sync::atomic::AtomicBool::new(false);
        let marker = Marker::acquire_with_hook(&vault, tx, "source-get retry", || {
            if !ran.swap(true, Ordering::SeqCst) {
                let r = reap(&vault, uid(), Duration::ZERO).unwrap();
                assert_eq!(r.removed, 1, "{r:?}");
            }
        })
        .unwrap();

        assert!(ran.load(Ordering::SeqCst));
        assert!(marker.path().exists(), "live marker must remain on disk");
        let fd_meta = marker.file.metadata().unwrap();
        let path_meta = fs::symlink_metadata(marker.path()).unwrap();
        assert_eq!(
            (fd_meta.dev(), fd_meta.ino()),
            (path_meta.dev(), path_meta.ino()),
            "returned marker must be locked on the linked path inode"
        );
        // The marker is held, so a subsequent reap leaves it alone.
        let second = reap(&vault, uid(), Duration::ZERO).unwrap();
        assert_eq!(second.live, 1, "{second:?}");
        assert_eq!(second.removed, 0, "{second:?}");
        marker.release();
    }

    #[test]
    fn probe_treats_concurrent_unlink_as_gone_and_still_rejects_hardlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let (dir, dir_file) = ensure_dir(&vault).unwrap();

        // Simulate unlink between `openat` and `fstat` (`nlink == 0`).
        let unlinked_tx = uuid::Uuid::new_v4();
        let unlinked_name = c_file_name(&unlinked_tx.to_string()).unwrap();
        let path = dir.join(unlinked_tx.to_string());
        fs::write(&path, "x").unwrap();
        let file = File::open(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(matches!(
            probe_opened(&dir_file, &unlinked_name, file, uid()),
            Ok(Probe::Gone)
        ));

        // Simulate path replaced by a different inode before `fstatat`.
        let replaced_tx = uuid::Uuid::new_v4();
        let replaced_name = c_file_name(&replaced_tx.to_string()).unwrap();
        let rpath = dir.join(replaced_tx.to_string());
        fs::write(&rpath, "old").unwrap();
        let old_file = File::open(&rpath).unwrap();
        fs::remove_file(&rpath).unwrap();
        fs::write(&rpath, "new").unwrap();
        assert!(matches!(
            probe_opened(&dir_file, &replaced_name, old_file, uid()),
            Ok(Probe::Gone)
        ));
        assert_eq!(fs::read_to_string(&rpath).unwrap(), "new");

        // Hardlinks (`nlink >= 2`) must still fail with InvalidData.
        let linked_tx = uuid::Uuid::new_v4();
        let linked_name = c_file_name(&linked_tx.to_string()).unwrap();
        let lpath = dir.join(linked_tx.to_string());
        let other = tmp.path().join("other");
        fs::write(&other, "shared").unwrap();
        fs::hard_link(&other, &lpath).unwrap();
        let lfile = File::open(&lpath).unwrap();
        let err = match probe_opened(&dir_file, &linked_name, lfile, uid()) {
            Ok(_) => panic!("hardlink must not pass probe"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn doctor_detail_is_one_short_printable_line() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let tx = uuid::Uuid::new_v4();
        let long = format!("\x1b[31mred\x07 {}\nsecond line", "a".repeat(500));
        drop(Marker::acquire(&vault, tx, &long).unwrap());
        let stale = stale_markers(&vault, Some(uid()), Duration::ZERO);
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
        let (dir, _) = ensure_dir(&vault).unwrap();
        // A directory named like a transaction cannot be probed as a marker.
        let marker = Marker::acquire(&vault, good, "x").unwrap();
        drop(marker);
        fs::create_dir(dir.join(bad.to_string())).unwrap();
        let summary = reap(&vault, uid(), Duration::ZERO).unwrap();
        assert_eq!(summary.marked_unknown, 1, "{summary:?}");
        assert!(pending(&vault, good).is_none());
    }

    fn set_marker_age(path: &Path, secs: u64) {
        let when = SystemTime::now() - Duration::from_secs(secs);
        OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(when)
            .unwrap();
    }

    fn corrupt_attempt_row(vault: &Path, tx: uuid::Uuid) {
        let conn = rusqlite::Connection::open(vault.join(audit::DB_NAME)).unwrap();
        conn.execute(
            "UPDATE events SET names_json = 'corrupt' WHERE transaction_id = ?1",
            [tx.to_string()],
        )
        .unwrap();
    }

    #[test]
    fn four_per_marker_failures_do_not_block_a_newer_healthy_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());

        let mut bad_txs = Vec::new();
        for i in 0..4 {
            let bad = uuid::Uuid::new_v4();
            audit::append_event(&vault, request(bad, Outcome::Attempt, None)).unwrap();
            let m = Marker::acquire(&vault, bad, "bad").unwrap();
            let path = m.path().to_path_buf();
            drop(m);
            set_marker_age(&path, 500 - i * 10);
            bad_txs.push(bad);
        }

        let good = uuid::Uuid::new_v4();
        audit::append_event(&vault, request(good, Outcome::Attempt, None)).unwrap();
        let m = Marker::acquire(&vault, good, "good").unwrap();
        let good_path = m.path().to_path_buf();
        drop(m);
        set_marker_age(&good_path, 120);

        // Corrupt older non-tip rows so `good` remains the valid chain tip.
        for bad in bad_txs {
            corrupt_attempt_row(&vault, bad);
        }

        let summary = reap(&vault, uid(), MIN_AGE).unwrap();
        assert_eq!(summary.failed, 4, "{summary:?}");
        assert_eq!(summary.marked_unknown, 1, "{summary:?}");
        assert!(summary.first_error.is_some());
        assert!(pending(&vault, good).is_none());
    }

    #[test]
    fn three_ledger_failures_still_stop_the_reaper() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        // No ledger file exists, so every marker hits a ledger-level error.
        for i in 0..4 {
            let tx = uuid::Uuid::new_v4();
            let m = Marker::acquire(&vault, tx, "x").unwrap();
            let path = m.path().to_path_buf();
            drop(m);
            set_marker_age(&path, 300 - i * 10);
        }

        let summary = reap(&vault, uid(), MIN_AGE).unwrap();
        assert_eq!(summary.failed, MAX_FAILURES, "{summary:?}");
        assert_eq!(summary.marked_unknown, 0, "{summary:?}");
        assert!(summary.first_error.is_some());
    }

    #[test]
    fn more_than_scan_cap_failing_old_markers_do_not_starve_a_newer_healthy_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());

        let mut bad_txs = Vec::new();
        for i in 0..(SCAN_CAP + 5) {
            let bad = uuid::Uuid::new_v4();
            audit::append_event(&vault, request(bad, Outcome::Attempt, None)).unwrap();
            let m = Marker::acquire(&vault, bad, "bad").unwrap();
            let path = m.path().to_path_buf();
            drop(m);
            set_marker_age(&path, 1000 - i as u64);
            bad_txs.push(bad);
        }

        let good = uuid::Uuid::new_v4();
        audit::append_event(&vault, request(good, Outcome::Attempt, None)).unwrap();
        let m = Marker::acquire(&vault, good, "good").unwrap();
        let good_path = m.path().to_path_buf();
        drop(m);
        set_marker_age(&good_path, 120);

        for bad in bad_txs {
            corrupt_attempt_row(&vault, bad);
        }

        let summary = reap(&vault, uid(), MIN_AGE).unwrap();
        assert_eq!(summary.marked_unknown, 1, "{summary:?}");
        assert_eq!(summary.failed, SCAN_CAP - 1, "{summary:?}");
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
    fn marker_and_probe_unlock_clear_inherited_fd_lock_on_normal_and_early_exits() {
        use std::os::unix::fs::OpenOptionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let vault = vault(tmp.path());
        let me = uid();

        // 1. Marker::drop issues LOCK_UN even while a forked child inherits the fd.
        let dead = uuid::Uuid::new_v4();
        let dead_marker = Marker::acquire(&vault, dead, "dead").unwrap();
        let dead_path = dead_marker.path().to_path_buf();
        let child = InheritedFdChild::spawn();
        drop(dead_marker);
        let stale = stale_markers(&vault, Some(me), Duration::ZERO);
        assert_eq!(stale.len(), 1, "expected dead marker after Marker::drop");
        assert_eq!(stale[0].transaction, dead);
        assert!(dead_path.exists());
        drop(child);

        // 2. ProbeLock::drop issues LOCK_UN while a child inherits the probe fd.
        let dir_file = open_dir_nofollow(&vault.join(DIR_NAME)).unwrap();
        let dead_name = c_file_name(&dead.to_string()).unwrap();
        let probed = match probe_in_dir(&dir_file, &dead_name, me).unwrap() {
            Probe::Locked(lock, _) => lock,
            _ => panic!("dead marker must be probeable"),
        };
        let child = InheritedFdChild::spawn();
        drop(probed);
        let stale = stale_markers(&vault, Some(me), Duration::ZERO);
        assert_eq!(stale.len(), 1, "expected dead marker after ProbeLock::drop");
        assert_eq!(stale[0].transaction, dead);
        drop(child);
        fs::remove_file(&dead_path).unwrap();

        // 3. Marker::release unlinks before issuing LOCK_UN.
        let released = uuid::Uuid::new_v4();
        let released_marker = Marker::acquire(&vault, released, "released").unwrap();
        let released_path = released_marker.path().to_path_buf();
        let observer = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&released_path)
            .unwrap();
        let child = InheritedFdChild::spawn();
        released_marker.release();
        assert!(!released_path.exists(), "Marker::release must unlink file");
        flock(&observer, libc::LOCK_EX | libc::LOCK_NB)
            .expect("Marker::release must issue LOCK_UN before closing fd");
        unlock_file(&observer);
        drop(observer);
        drop(child);

        // 4. Marker::acquire_with_hook post-flock retry path (`nlink == 0`) must
        //    issue LOCK_UN on the unlinked first-attempt inode before retrying.
        let retried = uuid::Uuid::new_v4();
        let retried_path = vault.join(DIR_NAME).join(retried.to_string());
        let mut first_observer: Option<File> = None;
        let mut first_child: Option<InheritedFdChild> = None;
        let mut attempt = 0usize;
        let marker = Marker::acquire_with_hook(&vault, retried, "retried", || {
            if attempt == 0 {
                attempt += 1;
                let obs = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                    .open(&retried_path)
                    .unwrap();
                fs::remove_file(&retried_path).unwrap();
                first_child = Some(InheritedFdChild::spawn());
                first_observer = Some(obs);
            }
        })
        .unwrap();
        let obs = first_observer.take().unwrap();
        flock(&obs, libc::LOCK_EX | libc::LOCK_NB)
            .expect("acquire_with_hook nlink==0 retry must issue LOCK_UN on unlinked inode");
        unlock_file(&obs);
        drop(obs);
        drop(first_child);
        marker.release();

        // 5. Marker::acquire_with_hook post-flock `AlreadyExists` error path must
        //    issue LOCK_UN on the displaced inode before returning Err.
        let replaced = uuid::Uuid::new_v4();
        let replaced_path = vault.join(DIR_NAME).join(replaced.to_string());
        let moved_path = vault.join("moved-acquire");
        let mut err_observer: Option<File> = None;
        let mut err_child: Option<InheritedFdChild> = None;
        let err = Marker::acquire_with_hook(&vault, replaced, "replaced", || {
            let obs = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&replaced_path)
                .unwrap();
            fs::rename(&replaced_path, &moved_path).unwrap();
            fs::write(&replaced_path, b"replacement").unwrap();
            fs::set_permissions(&replaced_path, fs::Permissions::from_mode(0o600)).unwrap();
            err_child = Some(InheritedFdChild::spawn());
            err_observer = Some(obs);
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        let obs = err_observer.take().unwrap();
        flock(&obs, libc::LOCK_EX | libc::LOCK_NB)
            .expect("acquire_with_hook AlreadyExists exit must issue LOCK_UN");
        unlock_file(&obs);
        drop(obs);
        drop(err_child);
        let _ = fs::remove_file(&replaced_path);
        let _ = fs::remove_file(&moved_path);

        // 6. probe_opened post-flock `Probe::Gone` early exits (`NotFound` and
        //    displaced inode) must issue LOCK_UN when an inherited fd is alive.
        for displace_with_replacement in [false, true] {
            let tx = uuid::Uuid::new_v4();
            let m = Marker::acquire(&vault, tx, "probe-gone").unwrap();
            let p = m.path().to_path_buf();
            drop(m);
            let cname = c_file_name(&tx.to_string()).unwrap();
            let opened = open_marker_at(
                &dir_file,
                &cname,
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0,
            )
            .unwrap();
            let obs = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&p)
                .unwrap();
            let moved = vault.join("moved-probe");
            fs::rename(&p, &moved).unwrap();
            if displace_with_replacement {
                fs::write(&p, b"other").unwrap();
                fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let child = InheritedFdChild::spawn();
            assert!(matches!(
                probe_opened(&dir_file, &cname, opened, me).unwrap(),
                Probe::Gone
            ));
            flock(&obs, libc::LOCK_EX | libc::LOCK_NB)
                .expect("probe_opened Probe::Gone early exit must issue LOCK_UN");
            unlock_file(&obs);
            drop(obs);
            drop(child);
            let _ = fs::remove_file(&p);
            let _ = fs::remove_file(&moved);
        }
    }
}
