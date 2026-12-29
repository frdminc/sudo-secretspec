//! Root-only operator rotation for the broker audit ledger (`0.21.1-sudo.18+`).
//!
//! Rotates `broker-audit.sqlite3` (plus its SQLite sidecars and any unlocked
//! `.inflight` markers) out of the live vault into a root-only archive
//! directory — or discards them with `--discard` — and atomically swaps in a
//! freshly initialized empty ledger owned by the vault service identity.
//!
//! Concurrency safety: acquires the lifecycle installation lock (on imperative
//! hosts), refuses while any declaration-amendment recovery journal is pending,
//! takes an exclusive non-blocking `flock` on the vault directory itself (the
//! same lock inode used by `declarations::boundary_guard` for the broker,
//! `amend-declarations`, `install`, `uninstall`, and `rollback`), and holds
//! SQLite's `BEGIN EXCLUSIVE` lock on the existing `broker-audit.sqlite3` inode
//! across `.inflight` inspection, staging of the fresh ledger, archival copying
//! (keeping the copy's source fd open until after lock release so POSIX
//! `close()` cannot drop the `fcntl` lock), a final pre-swap `.inflight`
//! re-check, atomic `rename()` of the fresh ledger over the live path, and
//! `fsync()` of the vault directory.
//!
//! On imperative hosts (macOS and Debian/Ubuntu), the exclusive vault directory
//! lock excludes every broker call and lifecycle command across the entire
//! rotation. On NixOS, where the broker skips `boundary_guard`, the exclusive
//! vault lock serializes concurrent rotations while SQLite `BEGIN EXCLUSIVE`
//! and `.inflight` checks guard idle vaults; run `audit-rotate` on NixOS when
//! no broker calls are being launched.
//!
//! Never reads or modifies `secrets.db`, `secretspec.toml`, or
//! `broker-history.sqlite3`, and verifies their `(dev, ino, size)` identity
//! before and after rotation. Never exposed through `__broker` or NOPASSWD
//! sudoers policy.

use std::collections::BTreeSet;
use std::ffi::{CString, c_int};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use thiserror::Error;
use time::OffsetDateTime;

use crate::audit::{self, AuditError};
use crate::backup;
use crate::config::{self, Config};
use crate::declarations;
use crate::drift;
use crate::inflight;
use crate::platform;

const SIDECAR_FILES: &[&str] = &[
    "broker-audit.sqlite3-wal",
    "broker-audit.sqlite3-shm",
    "broker-audit.sqlite3-journal",
];

const PROTECTED_FILES: &[&str] = &["secrets.db", "secretspec.toml", "broker-history.sqlite3"];

#[derive(Debug, Clone, Default)]
pub struct RotateOptions {
    /// Discard the rotated audit ledger instead of archiving it.
    pub discard: bool,
    /// Custom archive directory (must be absolute, contain no `..`, sit under a
    /// protected parent outside the vault, and not exist yet).
    pub archive_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotateReport {
    pub vault: PathBuf,
    pub archive_dir: Option<PathBuf>,
    pub rotated_files: Vec<String>,
    pub rotated_inflight_markers: usize,
    pub new_tip: String,
    pub protected_files_verified: Vec<String>,
}

#[derive(Debug, Error)]
pub enum RotateError {
    #[error("audit-rotate must run as root (through authenticated sudo)")]
    NotRoot,
    #[error("configuration error: {0}")]
    Config(String),
    #[error("{0}")]
    BackupAnchor(String),
    #[error("vault is busy: {0}")]
    Busy(String),
    #[error("vault safety check failed: {0}")]
    VaultInvalid(String),
    #[error("invalid archive destination: {0}")]
    ArchiveInvalid(String),
    #[error("audit ledger does not exist in vault: {}", .0.display())]
    LedgerMissing(PathBuf),
    #[error("live ledger was replaced, but a post-rotation step failed: {0}")]
    PostSwapFailure(String),
    #[error("audit ledger error: {0}")]
    Audit(#[from] AuditError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

fn with_private_umask<T>(f: impl FnOnce() -> T) -> T {
    // SAFETY: umask has no preconditions; the previous mask is restored below.
    let old = unsafe { libc::umask(0o077) };
    let result = f();
    // SAFETY: as above.
    unsafe { libc::umask(old) };
    result
}

fn flock_nonblocking(file: &File, op: c_int) -> io::Result<()> {
    loop {
        // SAFETY: `file` owns an open descriptor for the duration of the call.
        if unsafe { libc::flock(file.as_raw_fd(), op | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn stat_regular_identity(path: &Path) -> Result<(u64, u64, u64), RotateError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_symlink() || !meta.is_file() {
        return Err(RotateError::VaultInvalid(format!(
            "protected vault entry is not a regular file: {}",
            path.display()
        )));
    }
    Ok((meta.dev(), meta.ino(), meta.size()))
}

fn check_protected_ancestors(dir: &Path, allowed_uid: u32) -> Result<(), RotateError> {
    for ancestor in dir.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|e| {
            RotateError::ArchiveInvalid(format!(
                "cannot inspect ancestor {}: {e}",
                ancestor.display()
            ))
        })?;
        if meta.is_symlink() || !meta.is_dir() {
            return Err(RotateError::ArchiveInvalid(format!(
                "ancestor is not a real directory: {}",
                ancestor.display()
            )));
        }
        let uid = meta.uid();
        if uid != 0 && uid != allowed_uid {
            return Err(RotateError::ArchiveInvalid(format!(
                "ancestor {} is owned by uid {uid}, expected root or uid {allowed_uid}",
                ancestor.display()
            )));
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(RotateError::ArchiveInvalid(format!(
                "ancestor {} is group- or world-writable",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

/// Validate a custom `--archive-dir` flag syntactically before sudo elevation.
pub fn validate_archive_dir_syntax(path: &Path) -> Result<(), RotateError> {
    if !path.is_absolute() {
        return Err(RotateError::ArchiveInvalid(
            "--archive-dir must be an absolute path".into(),
        ));
    }
    if path
        .as_os_str()
        .as_encoded_bytes()
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(RotateError::ArchiveInvalid(
            "--archive-dir must not contain '.' or '..' components".into(),
        ));
    }
    if path.file_name().is_none() || path.parent().is_none() {
        return Err(RotateError::ArchiveInvalid(
            "--archive-dir must name a directory under an existing parent".into(),
        ));
    }
    Ok(())
}

fn utc_stamp() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
    )
}

/// Removes a staging directory on drop so early error returns leave nothing behind.
struct DirCleanup {
    path: Option<PathBuf>,
}

impl DirCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("staging dir active")
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for DirCleanup {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn create_staging_dir(vault_canonical: &Path) -> Result<DirCleanup, RotateError> {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let parent = vault_canonical.parent().ok_or_else(|| {
        RotateError::VaultInvalid("vault has no parent directory for staging".into())
    })?;
    check_protected_ancestors(parent, euid)?;

    let vault_meta = fs::symlink_metadata(vault_canonical)?;
    let nonce = uuid::Uuid::new_v4();
    let dest = parent.join(format!(".sudo-secretspec-audit-rotate-{nonce}"));
    with_private_umask(|| DirBuilder::new().mode(0o700).create(&dest))?;
    let guard = DirCleanup::new(dest.clone());
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))?;

    // Match the vault owner when running as root so `audit::init_fresh_ledger`
    // creates the fresh ledger with the exact service ownership and mode.
    if euid == 0 {
        let c_path = CString::new(dest.as_os_str().as_encoded_bytes())
            .map_err(|_| RotateError::VaultInvalid("invalid staging directory path".into()))?;
        // SAFETY: `c_path` is a valid NUL-terminated path pointing to our newly created dir.
        let rc = unsafe { libc::chown(c_path.as_ptr(), vault_meta.uid(), vault_meta.gid()) };
        if rc != 0 {
            return Err(RotateError::Io(io::Error::last_os_error()));
        }
    }
    Ok(guard)
}

fn prepare_archive_dir(
    vault_canonical: &Path,
    requested: Option<&Path>,
) -> Result<DirCleanup, RotateError> {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };

    if let Some(target) = requested {
        validate_archive_dir_syntax(target)?;
        let parent = target.parent().expect("validated above");
        let name = target.file_name().expect("validated above");
        let canonical_parent = fs::canonicalize(parent).map_err(|e| {
            RotateError::ArchiveInvalid(format!(
                "archive parent {} does not exist or cannot be resolved: {e}",
                parent.display()
            ))
        })?;
        if canonical_parent == vault_canonical || canonical_parent.starts_with(vault_canonical) {
            return Err(RotateError::ArchiveInvalid(
                "archive directory must be outside the live vault".into(),
            ));
        }
        check_protected_ancestors(&canonical_parent, euid)?;
        let dest = canonical_parent.join(name);
        if dest == vault_canonical || dest.starts_with(vault_canonical) {
            return Err(RotateError::ArchiveInvalid(
                "archive directory must be outside the live vault".into(),
            ));
        }
        with_private_umask(|| DirBuilder::new().mode(0o700).create(&dest)).map_err(|e| {
            RotateError::ArchiveInvalid(format!(
                "cannot create archive directory {} (must not already exist): {e}",
                dest.display()
            ))
        })?;
        let guard = DirCleanup::new(dest.clone());
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))?;
        return Ok(guard);
    }

    let parent = vault_canonical.parent().ok_or_else(|| {
        RotateError::ArchiveInvalid("vault has no parent directory for default archive".into())
    })?;
    check_protected_ancestors(parent, euid)?;
    let stamp = utc_stamp();
    for attempt in 0u32..100 {
        let name = if attempt == 0 {
            format!("sudo-secretspec-audit-archive-{stamp}")
        } else {
            format!("sudo-secretspec-audit-archive-{stamp}-{attempt}")
        };
        let dest = parent.join(name);
        match with_private_umask(|| DirBuilder::new().mode(0o700).create(&dest)) {
            Ok(()) => {
                let guard = DirCleanup::new(dest.clone());
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))?;
                return Ok(guard);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(RotateError::ArchiveInvalid(format!(
                    "cannot create default archive directory {}: {e}",
                    dest.display()
                )));
            }
        }
    }
    Err(RotateError::ArchiveInvalid(
        "could not allocate a unique default archive directory".into(),
    ))
}

struct HeldMarker {
    name: String,
    path: PathBuf,
    _file: File,
}

fn collect_and_lock_inflight(
    vault: &Path,
    expected_uid: Option<u32>,
) -> Result<Vec<HeldMarker>, RotateError> {
    let dir = vault.join(inflight::DIR_NAME);
    let meta = match fs::symlink_metadata(&dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(RotateError::Io(e)),
    };
    if meta.is_symlink() || !meta.is_dir() {
        return Err(RotateError::VaultInvalid(format!(
            "{} is not a real directory",
            dir.display()
        )));
    }

    let mut held = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            return Err(RotateError::VaultInvalid(format!(
                "non-UTF-8 entry inside {}",
                dir.display()
            )));
        };
        let Ok(tx) = uuid::Uuid::parse_str(name) else {
            return Err(RotateError::VaultInvalid(format!(
                "unexpected entry inside {}: {name}",
                dir.display()
            )));
        };
        if tx.to_string() != name {
            return Err(RotateError::VaultInvalid(format!(
                "non-canonical marker name inside {}: {name}",
                dir.display()
            )));
        }
        let emeta = fs::symlink_metadata(&path)?;
        if emeta.is_symlink() || !emeta.is_file() || emeta.nlink() != 1 {
            return Err(RotateError::VaultInvalid(format!(
                "marker {} must be a regular unlinked file",
                path.display()
            )));
        }
        if let Some(uid) = expected_uid
            && emeta.uid() != uid
            && emeta.uid() != 0
        {
            return Err(RotateError::VaultInvalid(format!(
                "marker {} has unexpected owner uid {}",
                path.display(),
                emeta.uid()
            )));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        match flock_nonblocking(&file, libc::LOCK_EX) {
            Ok(()) => held.push(HeldMarker {
                name: name.to_owned(),
                path,
                _file: file,
            }),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(RotateError::Busy(format!(
                    "an operation is currently in flight (marker {name}); retry when idle"
                )));
            }
            Err(e) => return Err(RotateError::Io(e)),
        }
    }
    held.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(held)
}

/// Confirm no new entries appeared in `<vault>/.inflight` since our initial scan.
fn verify_no_new_inflight_markers(
    vault: &Path,
    held_names: &BTreeSet<String>,
) -> Result<(), RotateError> {
    let dir = vault.join(inflight::DIR_NAME);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(RotateError::Io(e)),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(RotateError::Busy(
                "new in-flight entry appeared during rotation; retry when idle".into(),
            ));
        };
        if !held_names.contains(name_str) {
            return Err(RotateError::Busy(format!(
                "new operation started during rotation (marker {name_str}); retry when idle"
            )));
        }
    }
    Ok(())
}

fn validate_audit_regular_file(
    path: &Path,
    expected_uid: Option<u32>,
) -> Result<(u64, u64), RotateError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_symlink() || !meta.is_file() {
        return Err(RotateError::VaultInvalid(format!(
            "audit file {} must be a regular file",
            path.display()
        )));
    }
    if meta.nlink() != 1 {
        return Err(RotateError::VaultInvalid(format!(
            "audit file {} has link count {} (hardlinks are refused)",
            path.display(),
            meta.nlink()
        )));
    }
    if let Some(uid) = expected_uid
        && meta.uid() != uid
        && meta.uid() != 0
    {
        return Err(RotateError::VaultInvalid(format!(
            "audit file {} has unexpected owner uid {}",
            path.display(),
            meta.uid()
        )));
    }
    Ok((meta.dev(), meta.ino()))
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    handle.sync_all()
}

/// Copy `src` to a brand-new `0600` file `dst`, returning the still-open source
/// descriptor. Callers holding POSIX `fcntl` locks on `src`'s inode MUST keep
/// the returned `File` alive until the lock is no longer needed: POSIX `close()`
/// on any descriptor for the same inode releases all `fcntl` locks held by the
/// process on that inode.
fn copy_regular_file_exclusive_keep_src(src: &Path, dst: &Path) -> Result<File, RotateError> {
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(src)?;
    let meta = input.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(RotateError::VaultInvalid(format!(
            "refusing copy of non-regular or hardlinked file: {}",
            src.display()
        )));
    }
    let mut output = with_private_umask(|| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dst)
    })?;
    io::copy(&mut input, &mut output)?;
    output.sync_all()?;
    Ok(input)
}

fn copy_regular_file_exclusive(src: &Path, dst: &Path) -> Result<(), RotateError> {
    let _src = copy_regular_file_exclusive_keep_src(src, dst)?;
    Ok(())
}

fn move_regular_file(src: &Path, dst: &Path) -> Result<(), RotateError> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            copy_regular_file_exclusive(src, dst)?;
            fs::remove_file(src)?;
            Ok(())
        }
        Err(e) => Err(RotateError::Io(e)),
    }
}

/// Open the existing ledger without blocking and take SQLite's `BEGIN EXCLUSIVE`
/// lock on its inode so no concurrent broker can begin a transaction while we
/// check `.inflight`, archive, and atomically swap in the replacement ledger.
fn lock_existing_ledger_exclusive(
    db_path: &Path,
    expected_identity: (u64, u64),
) -> Result<Connection, RotateError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(AuditError::from)?;

    let after = fs::symlink_metadata(db_path)?;
    if (after.dev(), after.ino()) != expected_identity {
        return Err(RotateError::VaultInvalid(
            "audit ledger was replaced while acquiring lock".into(),
        ));
    }

    conn.busy_timeout(Duration::ZERO)
        .map_err(AuditError::from)?;
    conn.execute_batch("BEGIN EXCLUSIVE;").map_err(|err| {
        if audit::is_busy(&err) {
            RotateError::Busy(
                "audit ledger is locked by an active reader or writer; retry when idle".into(),
            )
        } else {
            RotateError::Audit(AuditError::from(err))
        }
    })?;
    Ok(conn)
}

fn map_boundary_lock_err(err: io::Error) -> RotateError {
    if err.kind() == io::ErrorKind::WouldBlock {
        RotateError::Busy(err.to_string())
    } else {
        RotateError::VaultInvalid(err.to_string())
    }
}

/// Rotate the audit ledger for the installed boundary (or named pool).
///
/// Must run as root. Acquires the lifecycle installation lock on imperative
/// hosts, refuses if a declaration-amendment journal is pending, validates the
/// installed configuration, service identity, protected vault ancestors, and
/// absence of a conflicting backup `audit_anchor`, then rotates the vault
/// ledger under an exclusive vault directory lock.
pub fn run_installed(
    selector: Option<&str>,
    options: &RotateOptions,
) -> Result<RotateReport, RotateError> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(RotateError::NotRoot);
    }
    if options.discard && options.archive_dir.is_some() {
        return Err(RotateError::ArchiveInvalid(
            "--discard and --archive-dir cannot be combined".into(),
        ));
    }
    if let Some(dir) = options.archive_dir.as_deref() {
        validate_archive_dir_syntax(dir)?;
    }

    let _installation_guard = if platform::lifecycle_refusal_for(
        platform::host(),
        platform::BROKER_PATH,
        "amend-declarations",
    )
    .is_none()
    {
        Some(declarations::installation_lock().map_err(map_boundary_lock_err)?)
    } else {
        None
    };

    let (cfg, _) =
        config::installed_pool(selector).map_err(|e| RotateError::Config(e.to_string()))?;
    let service_uid = drift::uid_for_user(&cfg.service_user).ok_or_else(|| {
        RotateError::Config(format!(
            "service user '{}' does not exist",
            cfg.service_user
        ))
    })?;

    let share = declarations::share_root();
    run_with_config(
        &cfg,
        Some(service_uid),
        Path::new(backup::CONFIG_PATH),
        0,
        None,
        &share,
        options,
    )
}

fn run_with_config(
    cfg: &Config,
    expected_uid: Option<u32>,
    backup_config_path: &Path,
    backup_config_uid: u32,
    installation_lock_path: Option<&Path>,
    share_root: &Path,
    options: &RotateOptions,
) -> Result<RotateReport, RotateError> {
    let _installation_guard = match installation_lock_path {
        Some(lock_path) => Some(
            declarations::lock_installation_file(lock_path, backup_config_uid)
                .map_err(map_boundary_lock_err)?,
        ),
        None => None,
    };

    declarations::refuse_pending_in(share_root).map_err(map_boundary_lock_err)?;

    let resolved = fs::canonicalize(&cfg.vault).map_err(|e| {
        RotateError::VaultInvalid(format!("cannot resolve vault {}: {e}", cfg.vault.display()))
    })?;
    if resolved != cfg.vault_realpath {
        return Err(RotateError::VaultInvalid(format!(
            "vault {} resolved to {}, expected {}",
            cfg.vault.display(),
            resolved.display(),
            cfg.vault_realpath.display()
        )));
    }
    if let Some(parent) = resolved.parent() {
        check_protected_ancestors(parent, backup_config_uid)?;
    }

    let store = (platform::host() == platform::Host::NixOs).then(|| Path::new("/nix/store"));
    backup::check_no_audit_anchor_at(
        backup_config_path,
        &cfg.vault_realpath,
        backup_config_uid,
        store,
    )
    .map_err(RotateError::BackupAnchor)?;

    rotate_checked(&cfg.vault, expected_uid, Some(share_root), options)
}

/// Core vault audit-ledger rotation.
///
/// Acquires an exclusive non-blocking `flock` on the vault directory (the same
/// inode `declarations::boundary_guard` locks) and SQLite's `BEGIN EXCLUSIVE`
/// lock on the existing `broker-audit.sqlite3` across `.inflight` checks,
/// staging of a freshly verified ledger, archival copy, and atomic `rename()`
/// replacement. Verifies protected vault files (`secrets.db`,
/// `secretspec.toml`, `broker-history.sqlite3`) remain inode- and
/// size-identical before and after rotation.
pub fn rotate(
    vault: &Path,
    expected_uid: Option<u32>,
    options: &RotateOptions,
) -> Result<RotateReport, RotateError> {
    rotate_checked(vault, expected_uid, None, options)
}

fn rotate_checked(
    vault: &Path,
    expected_uid: Option<u32>,
    share_root: Option<&Path>,
    options: &RotateOptions,
) -> Result<RotateReport, RotateError> {
    if options.discard && options.archive_dir.is_some() {
        return Err(RotateError::ArchiveInvalid(
            "--discard and --archive-dir cannot be combined".into(),
        ));
    }

    audit::check_protected_dir(vault, expected_uid)?;
    let vault_canonical = fs::canonicalize(vault)?;

    // 0. Take the exclusive vault directory lock (`declarations::lock_directory`)
    //    so no broker call or lifecycle command (`amend-declarations`,
    //    `install`, `uninstall`, `rollback`) can overlap rotation, and re-check
    //    for a pending declaration-amendment journal while holding the lock.
    let _vault_guard =
        declarations::lock_directory(&vault_canonical, true).map_err(map_boundary_lock_err)?;
    if let Some(share) = share_root {
        declarations::refuse_pending_in(share).map_err(map_boundary_lock_err)?;
    }

    // 1. Validate broker-audit.sqlite3 exists and is a regular, un-hardlinked file.
    let db_path = vault.join(audit::DB_NAME);
    let db_identity = match fs::symlink_metadata(&db_path) {
        Ok(_) => validate_audit_regular_file(&db_path, expected_uid)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(RotateError::LedgerMissing(db_path));
        }
        Err(e) => return Err(RotateError::Io(e)),
    };

    // 2. Check cross-process SQLite write-lock probe before opening SQLite.
    if let Some(pid) = audit::write_lock_holder(&db_path)? {
        return Err(RotateError::Busy(format!(
            "audit ledger is locked by active writer pid {pid}; retry when idle"
        )));
    }

    // 3. Acquire SQLite's exclusive lock on the existing ledger and hold it
    //    across the entire check, stage, archive, and atomic rename sequence.
    let old_conn = lock_existing_ledger_exclusive(&db_path, db_identity)?;

    // 4. While holding `BEGIN EXCLUSIVE`, refuse if any live broker holds an
    //    .inflight lock; hold locks on all unlocked markers.
    let held_markers = collect_and_lock_inflight(vault, expected_uid)?;
    let held_marker_names: BTreeSet<String> = held_markers.iter().map(|m| m.name.clone()).collect();

    // 4b. Refuse rotation while any vault-replication receipt in secrets.db is
    //     waiting for audit confirmation (`pending != 0`): replacing the audit
    //     ledger would erase the transaction evidence needed to confirm it.
    match crate::vault_replication::storage::pending_receipt_table(&vault.join("secrets.db")) {
        Ok(None) => {}
        Ok(Some(table)) => {
            return Err(RotateError::Busy(format!(
                "vault replication has a pending audit receipt in {table}; reconcile replication before rotating the audit ledger"
            )));
        }
        Err(e) => {
            return Err(RotateError::VaultInvalid(format!(
                "cannot inspect secrets.db for pending replication receipts: {e}"
            )));
        }
    }

    // 5. Record identity of every protected file before touching anything.
    let mut protected_before = Vec::new();
    for &name in PROTECTED_FILES {
        let path = vault.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => protected_before.push((name, stat_regular_identity(&path)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(RotateError::Io(e)),
        }
    }

    // 6. Validate any existing SQLite sidecars before modifying anything,
    //    recording their (dev, ino) so post-swap cleanup only removes sidecars
    //    that belonged to the rotated ledger.
    let mut present_sidecars = Vec::new();
    for &name in SIDECAR_FILES {
        let path = vault.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let id = validate_audit_regular_file(&path, expected_uid)?;
                present_sidecars.push((name, path, id));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(RotateError::Io(e)),
        }
    }

    // 7. Create a private same-filesystem staging directory and initialize +
    //    verify the fresh empty ledger BEFORE altering the live vault.
    let staging = create_staging_dir(&vault_canonical)?;
    let staged_verified = audit::init_fresh_ledger(staging.path(), expected_uid)?;

    // 8. If archiving, create the archive directory and copy the locked old
    //    ledger (plus any sidecars) before swapping the live path.
    let mut archive_guard = if options.discard {
        None
    } else {
        Some(prepare_archive_dir(
            &vault_canonical,
            options.archive_dir.as_deref(),
        )?)
    };

    // Keep any descriptor opened on `db_path` alive until after atomic rename
    // and lock release: closing a second fd on the same inode would drop
    // SQLite's POSIX `fcntl` EXCLUSIVE lock prematurely.
    let mut locked_db_keepalive: Option<File> = None;
    if let Some(archive) = &archive_guard {
        let current = validate_audit_regular_file(&db_path, expected_uid)?;
        if current != db_identity {
            return Err(RotateError::VaultInvalid(
                "audit ledger changed while preparing archive".into(),
            ));
        }
        locked_db_keepalive = Some(copy_regular_file_exclusive_keep_src(
            &db_path,
            &archive.path().join(audit::DB_NAME),
        )?);
        for (name, src, _) in &present_sidecars {
            copy_regular_file_exclusive(src, &archive.path().join(name))?;
        }
        sync_dir(archive.path())?;
    }

    // 9. Final pre-swap gate while still holding `BEGIN EXCLUSIVE`: refuse if
    //    any new .inflight marker appeared (meaning a broker started mid-staging).
    verify_no_new_inflight_markers(vault, &held_marker_names)?;

    // 10. Atomically replace `<vault>/broker-audit.sqlite3` with the staged,
    //     pre-verified fresh ledger while still holding `BEGIN EXCLUSIVE` on
    //     the old inode, then fsync the vault directory so the rename is
    //     durable. Sidecars are only removed after rename succeeds so a failed
    //     rename leaves the old ledger and any sidecars completely intact.
    fs::rename(staging.path().join(audit::DB_NAME), &db_path)?;

    // The live ledger is now replaced; keep any archive directory on disk.
    let archive_dir = archive_guard.as_mut().map(|g| {
        let p = g.path().to_path_buf();
        g.disarm();
        p
    });
    let outcome_note = match &archive_dir {
        Some(dir) => format!("old ledger archived at {}", dir.display()),
        None => "old ledger discarded (--discard)".to_owned(),
    };
    let post_swap_err = |step: &str, err: &dyn std::fmt::Display| {
        RotateError::PostSwapFailure(format!("{step} ({outcome_note}): {err}"))
    };

    sync_dir(vault).map_err(|e| post_swap_err("fsync vault directory failed", &e))?;

    let mut rotated_files = vec![audit::DB_NAME.to_owned()];
    for (name, path, expected_id) in &present_sidecars {
        match fs::symlink_metadata(path) {
            Ok(meta) if (meta.dev(), meta.ino()) == *expected_id => {
                fs::remove_file(path)
                    .map_err(|e| post_swap_err(&format!("removing old sidecar {name}"), &e))?;
                rotated_files.push((*name).to_owned());
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(post_swap_err(&format!("inspecting sidecar {name}"), &e)),
        }
    }

    // 11. Move or discard the held unlocked .inflight markers.
    let rotated_inflight_markers = held_markers.len();
    if let Some(dest_dir) = &archive_dir {
        if !held_markers.is_empty() {
            let inflight_dest = dest_dir.join("inflight");
            with_private_umask(|| DirBuilder::new().mode(0o700).create(&inflight_dest))
                .map_err(|e| post_swap_err("creating archive inflight directory", &e))?;
            fs::set_permissions(&inflight_dest, fs::Permissions::from_mode(0o700))
                .map_err(|e| post_swap_err("setting permissions on archive inflight dir", &e))?;
            for marker in &held_markers {
                move_regular_file(&marker.path, &inflight_dest.join(&marker.name)).map_err(
                    |e| post_swap_err(&format!("archiving inflight marker {}", marker.name), &e),
                )?;
            }
            let _ = sync_dir(&inflight_dest);
        }
        let _ = sync_dir(dest_dir);
    } else {
        for marker in &held_markers {
            fs::remove_file(&marker.path).map_err(|e| {
                post_swap_err(&format!("removing inflight marker {}", marker.name), &e)
            })?;
        }
    }
    drop(held_markers);

    // Release the exclusive lock on the old unlinked/archived inode cleanly
    // before closing our copy keepalive descriptor.
    let _ = old_conn.execute_batch("ROLLBACK;");
    drop(old_conn);
    drop(locked_db_keepalive);
    drop(staging);

    // 12. Verify the live ledger post-swap; report archive/discard state clearly
    //     if anything unexpected occurred.
    let _live_verified = audit::verify_read_only(vault, expected_uid)
        .map_err(|e| post_swap_err("post-rotation verification of new ledger failed", &e))?;

    // 13. Verify every protected file stayed inode- and size-identical.
    let mut protected_files_verified = Vec::with_capacity(protected_before.len());
    for (name, expected_id) in protected_before {
        let actual_id = stat_regular_identity(&vault.join(name))
            .map_err(|e| post_swap_err(&format!("re-statting protected file {name}"), &e))?;
        if actual_id != expected_id {
            return Err(RotateError::PostSwapFailure(format!(
                "protected file {name} changed unexpectedly during rotation ({outcome_note})"
            )));
        }
        protected_files_verified.push(name.to_owned());
    }

    Ok(RotateReport {
        vault: vault.to_path_buf(),
        archive_dir,
        rotated_files,
        rotated_inflight_markers,
        new_tip: staged_verified.hash,
        protected_files_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::test_support::{Hold, ProcessLock, ThreadLock};
    use crate::audit::{AppendEventRequest, ClientFamily, Outcome};

    fn protected_fixture_dir() -> tempfile::TempDir {
        let home = if cfg!(target_os = "linux") && unsafe { libc::geteuid() } == 0 {
            PathBuf::from("/root")
        } else {
            PathBuf::from(std::env::var_os("HOME").unwrap())
        };
        let dir = tempfile::tempdir_in(home.canonicalize().unwrap()).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn unlock_and_drop(file: File) {
        // Explicit LOCK_UN clears the kernel flock on the shared open file
        // description immediately even if a sibling test thread is between
        // fork() and exec() (before O_CLOEXEC closes inherited fds; issue #68).
        // SAFETY: `file` owns a valid open descriptor.
        let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        drop(file);
    }

    fn setup_vault(root: &Path) -> PathBuf {
        let vault = root.join("vault");
        fs::create_dir(&vault).unwrap();
        fs::set_permissions(&vault, fs::Permissions::from_mode(0o700)).unwrap();

        let secrets_db = vault.join("secrets.db");
        let conn = Connection::open(&secrets_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=DELETE;\
             CREATE TABLE secrets (item TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;",
        )
        .unwrap();
        drop(conn);
        fs::set_permissions(&secrets_db, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(vault.join("secretspec.toml"), b"[project]\nname = \"t\"\n").unwrap();
        fs::write(vault.join("broker-history.sqlite3"), b"history-bytes").unwrap();

        let tx = uuid::Uuid::new_v4();
        let req = AppendEventRequest {
            transaction: tx,
            phase: Outcome::Attempt,
            operation: "source-check".into(),
            actor: "tester".into(),
            client: ClientFamily::Unknown,
            reason_sha256: Some("a".repeat(64)),
            command_basename: None,
            names: vec![],
            result_code: None,
            expected_uid: None,
        };
        audit::append_event(&vault, req).unwrap();
        vault
    }

    fn fixture_config(vault: &Path, vault_realpath: PathBuf) -> Config {
        Config {
            engine: PathBuf::from("/usr/local/bin/secretspec"),
            audit_helper: PathBuf::from("/usr/local/libexec/sudo-secretspec"),
            vault: vault.to_path_buf(),
            vault_realpath,
            declarations: None,
            service_user: "_sudo_secretspec".into(),
            service_group: "_sudo_secretspec".into(),
            profile: "default".into(),
            version: None,
            adopted_vault: false,
            pools: Default::default(),
        }
    }

    #[test]
    fn archives_audit_ledger_and_inflight_while_preserving_protected_files() {
        let tmp = protected_fixture_dir();
        let vault = setup_vault(tmp.path());

        // Add a stale unlocked .inflight marker and sidecar files.
        let inflight_dir = vault.join(inflight::DIR_NAME);
        fs::create_dir(&inflight_dir).unwrap();
        fs::set_permissions(&inflight_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let stale_tx = uuid::Uuid::new_v4().to_string();
        fs::write(inflight_dir.join(&stale_tx), b"stale").unwrap();
        fs::write(vault.join("broker-audit.sqlite3-wal"), b"wal").unwrap();
        fs::write(vault.join("broker-audit.sqlite3-journal"), b"journal").unwrap();

        let before_secrets = stat_regular_identity(&vault.join("secrets.db")).unwrap();
        let before_secrets_bytes = fs::read(vault.join("secrets.db")).unwrap();
        let before_toml = stat_regular_identity(&vault.join("secretspec.toml")).unwrap();
        let before_hist = stat_regular_identity(&vault.join("broker-history.sqlite3")).unwrap();

        let report = rotate(&vault, None, &RotateOptions::default()).unwrap();
        let archive = report.archive_dir.as_ref().expect("default archives");

        assert_eq!(
            fs::symlink_metadata(archive).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(archive.join(audit::DB_NAME).is_file());
        assert!(archive.join("broker-audit.sqlite3-wal").is_file());
        assert!(archive.join("inflight").join(&stale_tx).is_file());
        assert!(!vault.join("broker-audit.sqlite3-wal").exists());
        assert!(!vault.join("broker-audit.sqlite3-journal").exists());
        assert!(!inflight_dir.join(&stale_tx).exists());
        assert_eq!(report.rotated_inflight_markers, 1);
        assert_eq!(report.new_tip, audit::ZERO_HASH);
        assert_eq!(
            report.protected_files_verified,
            vec!["secrets.db", "secretspec.toml", "broker-history.sqlite3"]
        );

        // No leftover staging directory next to the vault.
        let staging_leftovers: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".sudo-secretspec-audit-rotate-")
            })
            .collect();
        assert!(staging_leftovers.is_empty(), "{staging_leftovers:?}");

        // Protected files must be byte- and inode-identical.
        assert_eq!(
            stat_regular_identity(&vault.join("secrets.db")).unwrap(),
            before_secrets
        );
        assert_eq!(
            stat_regular_identity(&vault.join("secretspec.toml")).unwrap(),
            before_toml
        );
        assert_eq!(
            stat_regular_identity(&vault.join("broker-history.sqlite3")).unwrap(),
            before_hist
        );
        assert_eq!(
            fs::read(vault.join("secrets.db")).unwrap(),
            before_secrets_bytes
        );

        // Fresh ledger exists, is 0600, verifies empty, and accepts new events.
        let new_meta = fs::symlink_metadata(vault.join(audit::DB_NAME)).unwrap();
        assert_eq!(new_meta.permissions().mode() & 0o777, 0o600);
        let verified = audit::verify_read_only(&vault, None).unwrap();
        assert_eq!(verified.count, 0);
        assert_eq!(verified.hash, audit::ZERO_HASH);

        let tx = uuid::Uuid::new_v4();
        let req = AppendEventRequest {
            transaction: tx,
            phase: Outcome::Attempt,
            operation: "source-check".into(),
            actor: "tester".into(),
            client: ClientFamily::Unknown,
            reason_sha256: Some("b".repeat(64)),
            command_basename: None,
            names: vec![],
            result_code: None,
            expected_uid: None,
        };
        audit::append_event(&vault, req).unwrap();
        let after = audit::verify_read_only(&vault, None).unwrap();
        assert_eq!(after.count, 1);
    }

    #[test]
    fn discard_removes_old_ledger_without_creating_archive() {
        let tmp = protected_fixture_dir();
        let vault = setup_vault(tmp.path());
        let before_secrets_bytes = fs::read(vault.join("secrets.db")).unwrap();

        let report = rotate(
            &vault,
            None,
            &RotateOptions {
                discard: true,
                archive_dir: None,
            },
        )
        .unwrap();
        assert!(report.archive_dir.is_none());
        assert_eq!(report.rotated_files, vec![audit::DB_NAME]);
        let verified = audit::verify_read_only(&vault, None).unwrap();
        assert_eq!(verified.count, 0);
        assert_eq!(verified.hash, audit::ZERO_HASH);
        assert_eq!(
            fs::read(vault.join("secrets.db")).unwrap(),
            before_secrets_bytes
        );
    }

    #[test]
    fn custom_archive_dir_rejects_existing_or_in_vault_destinations() {
        let tmp = protected_fixture_dir();
        let vault = setup_vault(tmp.path());

        let inside = vault.join("archive");
        let err = rotate(
            &vault,
            None,
            &RotateOptions {
                discard: false,
                archive_dir: Some(inside),
            },
        )
        .unwrap_err();
        assert!(matches!(err, RotateError::ArchiveInvalid(_)), "{err}");

        let existing = tmp.path().join("already-there");
        fs::create_dir(&existing).unwrap();
        let err = rotate(
            &vault,
            None,
            &RotateOptions {
                discard: false,
                archive_dir: Some(existing),
            },
        )
        .unwrap_err();
        assert!(matches!(err, RotateError::ArchiveInvalid(_)), "{err}");

        // Original ledger stayed untouched after both refusals.
        assert_eq!(audit::verify_read_only(&vault, None).unwrap().count, 1);

        let custom = tmp.path().join("custom-archive");
        let report = rotate(
            &vault,
            None,
            &RotateOptions {
                discard: false,
                archive_dir: Some(custom.clone()),
            },
        )
        .unwrap();
        assert_eq!(
            report.archive_dir.as_deref(),
            Some(fs::canonicalize(&custom).unwrap().as_path())
        );
        assert!(custom.join(audit::DB_NAME).is_file());
    }

    #[test]
    fn refuses_while_inflight_marker_is_locked() {
        let tmp = protected_fixture_dir();
        let vault = setup_vault(tmp.path());

        let tx = uuid::Uuid::new_v4();
        let marker = inflight::Marker::acquire(&vault, tx, "source-check").unwrap();

        let err = rotate(&vault, None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::Busy(_)), "{err}");
        // Original ledger is completely untouched.
        assert_eq!(audit::verify_read_only(&vault, None).unwrap().count, 1);

        marker.release();
        let report = rotate(&vault, None, &RotateOptions::default()).unwrap();
        assert_eq!(report.new_tip, audit::ZERO_HASH);
    }

    #[test]
    fn refuses_while_sqlite_writer_or_reader_holds_lock() {
        let tmp = protected_fixture_dir();
        let vault = setup_vault(tmp.path());
        let db = vault.join(audit::DB_NAME);

        // In-process connection holding BEGIN IMMEDIATE (exercises BEGIN EXCLUSIVE).
        let thread_lock = ThreadLock::hold(&db);
        let err = rotate(&vault, None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::Busy(_)), "{err}");
        thread_lock.release();

        // Separate process holding SQLite write lock (exercises write_lock_holder + BEGIN EXCLUSIVE).
        let proc_write = ProcessLock::hold(&db, Hold::Write);
        let err = rotate(&vault, None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::Busy(_)), "{err}");
        drop(proc_write);

        // Separate process holding SQLite read lock (exercises BEGIN EXCLUSIVE).
        let proc_read = ProcessLock::hold(&db, Hold::Read);
        let err = rotate(&vault, None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::Busy(_)), "{err}");
        drop(proc_read);

        // Original ledger stays intact across all three refusals; rotation succeeds once idle.
        assert_eq!(audit::verify_read_only(&vault, None).unwrap().count, 1);
        let report = rotate(&vault, None, &RotateOptions::default()).unwrap();
        assert_eq!(report.new_tip, audit::ZERO_HASH);
    }

    #[test]
    fn refuses_hardlinked_or_symlinked_ledger() {
        let tmp = protected_fixture_dir();
        let vault = setup_vault(tmp.path());

        let hardlink = tmp.path().join("extra-link");
        fs::hard_link(vault.join(audit::DB_NAME), &hardlink).unwrap();
        let err = rotate(&vault, None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::VaultInvalid(_)), "{err}");
        fs::remove_file(&hardlink).unwrap();

        // Replace ledger with a symlink and verify refusal.
        let outside = tmp.path().join("outside.sqlite3");
        fs::rename(vault.join(audit::DB_NAME), &outside).unwrap();
        std::os::unix::fs::symlink(&outside, vault.join(audit::DB_NAME)).unwrap();
        let err = rotate(&vault, None, &RotateOptions::default()).unwrap_err();
        assert!(
            matches!(err, RotateError::VaultInvalid(_) | RotateError::Io(_)),
            "{err}"
        );
    }

    #[test]
    fn refuses_when_ledger_is_missing() {
        let tmp = protected_fixture_dir();
        let vault = tmp.path().join("empty-vault");
        fs::create_dir(&vault).unwrap();
        fs::set_permissions(&vault, fs::Permissions::from_mode(0o700)).unwrap();

        let err = rotate(&vault, None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::LedgerMissing(_)), "{err}");
    }

    #[test]
    fn archive_dir_syntax_rejects_relative_and_traversal() {
        assert!(validate_archive_dir_syntax(Path::new("relative/dir")).is_err());
        assert!(validate_archive_dir_syntax(Path::new("/var/db/../tmp/arch")).is_err());
        assert!(validate_archive_dir_syntax(Path::new("/var/db/./arch")).is_err());
        assert!(validate_archive_dir_syntax(Path::new("/")).is_err());
        assert!(validate_archive_dir_syntax(Path::new("/var/db/audit-archive")).is_ok());
    }

    #[test]
    fn run_installed_requires_root_when_unprivileged() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let err = run_installed(None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::NotRoot), "{err}");
    }

    #[test]
    fn run_with_config_enforces_realpath_ancestors_and_backup_anchor() {
        let tmp = protected_fixture_dir();
        let uid = unsafe { libc::geteuid() };
        let vault = setup_vault(tmp.path());
        let vault_real = fs::canonicalize(&vault).unwrap();
        let backup_cfg = tmp.path().join("backup.json");
        let share_dir = tmp.path().join("share");
        let inst_lock = tmp.path().join(".sudo-secretspec.lifecycle.lock");

        // 1. Mismatched vault_realpath is refused.
        let wrong_real = fixture_config(&vault, tmp.path().join("other-vault"));
        let err = run_with_config(
            &wrong_real,
            Some(uid),
            &backup_cfg,
            uid,
            Some(&inst_lock),
            &share_dir,
            &RotateOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, RotateError::VaultInvalid(_)), "{err}");

        // 2. Writable parent ancestor is refused.
        let bad_parent = tmp.path().join("writable-parent");
        fs::create_dir(&bad_parent).unwrap();
        let nested_vault = setup_vault(&bad_parent);
        let nested_real = fs::canonicalize(&nested_vault).unwrap();
        fs::set_permissions(&bad_parent, fs::Permissions::from_mode(0o775)).unwrap();
        let nested_cfg = fixture_config(&nested_vault, nested_real);
        let err = run_with_config(
            &nested_cfg,
            Some(uid),
            &backup_cfg,
            uid,
            Some(&inst_lock),
            &share_dir,
            &RotateOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, RotateError::ArchiveInvalid(_)), "{err}");
        fs::set_permissions(&bad_parent, fs::Permissions::from_mode(0o700)).unwrap();

        // 3. Pending declaration-amendment journal is refused.
        let journal_dir = share_dir.join("sudo-secretspec");
        fs::create_dir_all(&journal_dir).unwrap();
        let journal_path = journal_dir.join(".declaration-amendment.json");
        fs::write(&journal_path, b"{}").unwrap();
        let good_cfg = fixture_config(&vault, vault_real.clone());
        let err = run_with_config(
            &good_cfg,
            Some(uid),
            &backup_cfg,
            uid,
            Some(&inst_lock),
            &share_dir,
            &RotateOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, RotateError::VaultInvalid(_))
                && err.to_string().contains("declaration amendment pending"),
            "{err}"
        );
        fs::remove_file(&journal_path).unwrap();

        // 4. Held installation lifecycle lock is refused as busy.
        let held_inst = declarations::lock_installation_file(&inst_lock, uid).unwrap();
        let err = run_with_config(
            &good_cfg,
            Some(uid),
            &backup_cfg,
            uid,
            Some(&inst_lock),
            &share_dir,
            &RotateOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, RotateError::Busy(_)), "{err}");
        unlock_and_drop(held_inst);

        // 5. Configured backup audit_anchor for matching vault is refused.
        fs::write(
            &backup_cfg,
            serde_json::json!({"vault": vault_real, "audit_anchor": "/var/db/anchor.json"})
                .to_string(),
        )
        .unwrap();
        fs::set_permissions(&backup_cfg, fs::Permissions::from_mode(0o600)).unwrap();
        let err = run_with_config(
            &good_cfg,
            Some(uid),
            &backup_cfg,
            uid,
            Some(&inst_lock),
            &share_dir,
            &RotateOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, RotateError::BackupAnchor(_)), "{err}");

        // 6. Clearing audit_anchor allows run_with_config to succeed.
        fs::write(
            &backup_cfg,
            serde_json::json!({"vault": good_cfg.vault_realpath, "audit_anchor": null}).to_string(),
        )
        .unwrap();
        let report = run_with_config(
            &good_cfg,
            Some(uid),
            &backup_cfg,
            uid,
            Some(&inst_lock),
            &share_dir,
            &RotateOptions::default(),
        )
        .unwrap();
        assert_eq!(report.new_tip, audit::ZERO_HASH);
    }

    #[test]
    fn refuses_while_vault_boundary_lock_is_held() {
        let tmp = protected_fixture_dir();
        let shared_root = tmp.path().join("shared-case");
        let excl_root = tmp.path().join("excl-case");
        fs::create_dir(&shared_root).unwrap();
        fs::create_dir(&excl_root).unwrap();
        fs::set_permissions(&shared_root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&excl_root, fs::Permissions::from_mode(0o700)).unwrap();

        // Shared lock simulates a running broker holding declarations::boundary_guard.
        let shared_vault = setup_vault(&shared_root);
        let shared = declarations::lock_directory(&shared_vault, false).unwrap();
        let err = rotate(&shared_vault, None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::Busy(_)), "{err}");
        unlock_and_drop(shared);

        // Exclusive lock simulates amend-declarations / install / uninstall / rollback.
        let excl_vault = setup_vault(&excl_root);
        let exclusive = declarations::lock_directory(&excl_vault, true).unwrap();
        let err = rotate(&excl_vault, None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::Busy(_)), "{err}");
        unlock_and_drop(exclusive);

        // Original ledger stayed untouched; rotation succeeds once lock is released.
        assert_eq!(audit::verify_read_only(&excl_vault, None).unwrap().count, 1);
        let report = rotate(&excl_vault, None, &RotateOptions::default()).unwrap();
        assert_eq!(report.new_tip, audit::ZERO_HASH);
    }

    const PROBE_LOCK_DB: &str = "SUDO_SECRETSPEC_TEST_PROBE_ROTATE_LOCK_DB";

    #[test]
    fn probe_lock_child() {
        let Ok(db) = std::env::var(PROBE_LOCK_DB) else {
            return;
        };
        let holder = audit::write_lock_holder(Path::new(&db)).unwrap();
        assert!(
            holder.is_some(),
            "expected parent process to still hold POSIX SQLite write lock"
        );
    }

    #[test]
    fn archive_copy_keepalive_preserves_sqlite_exclusive_lock_until_drop() {
        let tmp = protected_fixture_dir();
        let vault = setup_vault(tmp.path());
        let db = vault.join(audit::DB_NAME);
        let id = validate_audit_regular_file(&db, None).unwrap();

        let conn = lock_existing_ledger_exclusive(&db, id).unwrap();
        let copy_dst = tmp.path().join("archive-copy.sqlite3");
        let keepalive = copy_regular_file_exclusive_keep_src(&db, &copy_dst).unwrap();

        // Cross-process fcntl(F_GETLK) proof: POSIX close() has NOT been called
        // on the copy's source descriptor, so the kernel still reports the
        // parent's SQLite EXCLUSIVE/RESERVED lock as held.
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "audit_rotate::tests::probe_lock_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(PROBE_LOCK_DB, &db)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "child process must observe held POSIX lock after archive copy"
        );

        let _ = conn.execute_batch("ROLLBACK;");
        drop(conn);
        drop(keepalive);

        // Once the lock and keepalive drop, another connection can write again.
        let competing = Connection::open_with_flags(
            &db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        competing.busy_timeout(Duration::ZERO).unwrap();
        competing.execute_batch("BEGIN IMMEDIATE;").unwrap();
        competing.execute_batch("ROLLBACK;").unwrap();
    }

    #[test]
    fn refuses_when_replica_position_has_pending_receipt() {
        let tmp = protected_fixture_dir();
        let vault = setup_vault(tmp.path());
        let conn = Connection::open(vault.join("secrets.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE replica_position (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                enrollment BLOB NOT NULL,
                layout BLOB NOT NULL,
                sequence BLOB NOT NULL,
                commitment BLOB NOT NULL,
                audit_id BLOB NOT NULL,
                pending INTEGER NOT NULL CHECK (pending IN (0, 1))
            ) STRICT;
            INSERT INTO replica_position VALUES (1, zeroblob(32), zeroblob(32), zeroblob(8), zeroblob(32), zeroblob(16), 1);",
        )
        .unwrap();
        drop(conn);

        let err = rotate(&vault, None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::Busy(_)), "{err}");
        assert!(err.to_string().contains("replica_position"), "{err}");
        assert_eq!(audit::verify_read_only(&vault, None).unwrap().count, 1);
    }

    #[test]
    fn refuses_when_replica_outbox_has_pending_receipt_and_allows_confirmed() {
        let tmp = protected_fixture_dir();
        let vault = setup_vault(tmp.path());
        let conn = Connection::open(vault.join("secrets.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE replica_outbox (
                sequence BLOB PRIMARY KEY,
                enrollment BLOB NOT NULL,
                layout BLOB NOT NULL,
                commitment BLOB NOT NULL,
                audit_id BLOB UNIQUE NOT NULL,
                sealed BLOB NOT NULL,
                pending INTEGER NOT NULL CHECK (pending IN (0, 1))
            ) STRICT;
            INSERT INTO replica_outbox VALUES (zeroblob(8), zeroblob(32), zeroblob(32), zeroblob(32), zeroblob(16), X'01', 1);",
        )
        .unwrap();

        let err = rotate(&vault, None, &RotateOptions::default()).unwrap_err();
        assert!(matches!(err, RotateError::Busy(_)), "{err}");
        assert!(err.to_string().contains("replica_outbox"), "{err}");

        // Once the receipt is confirmed (pending = 0), rotation proceeds cleanly.
        conn.execute("UPDATE replica_outbox SET pending = 0", [])
            .unwrap();
        drop(conn);

        let report = rotate(&vault, None, &RotateOptions::default()).unwrap();
        assert_eq!(report.new_tip, audit::ZERO_HASH);
    }
}
