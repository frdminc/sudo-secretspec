//! Root-only operator rotation for the broker audit ledger (`0.21.1-sudo.18+`).
//!
//! Rotates `broker-audit.sqlite3` (plus its SQLite sidecars and any unlocked
//! `.inflight` markers) out of the live vault into a root-only archive
//! directory — or discards them with `--discard` — and immediately initializes
//! a fresh empty ledger owned by the vault service identity.
//!
//! Never reads or modifies `secrets.db`, `secretspec.toml`, or
//! `broker-history.sqlite3`, and verifies their `(dev, ino, size)` identity
//! before and after rotation. Never exposed through `__broker` or NOPASSWD
//! sudoers policy.

use std::ffi::c_int;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use thiserror::Error;
use time::OffsetDateTime;

use crate::audit::{self, AuditError};
use crate::backup;
use crate::config;
use crate::drift;
use crate::inflight;

const AUDIT_FILES: &[&str] = &[
    audit::DB_NAME,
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

fn prepare_archive_dir(
    vault_canonical: &Path,
    requested: Option<&Path>,
) -> Result<PathBuf, RotateError> {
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
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))?;
        return Ok(dest);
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
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))?;
                return Ok(dest);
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

fn move_regular_file(src: &Path, dst: &Path) -> Result<(), RotateError> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            let mut input = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(src)?;
            let meta = input.metadata()?;
            if !meta.is_file() || meta.nlink() != 1 {
                return Err(RotateError::VaultInvalid(format!(
                    "refusing cross-device move of non-regular or hardlinked file: {}",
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
            drop(output);
            drop(input);
            fs::remove_file(src)?;
            Ok(())
        }
        Err(e) => Err(RotateError::Io(e)),
    }
}

/// Rotate the audit ledger for the installed boundary (or named pool).
///
/// Must run as root. Validates the installed configuration, service identity,
/// protected vault ancestors, and absence of a conflicting backup
/// `audit_anchor` before rotating.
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

    let (cfg, _) =
        config::installed_pool(selector).map_err(|e| RotateError::Config(e.to_string()))?;
    let service_uid = drift::uid_for_user(&cfg.service_user).ok_or_else(|| {
        RotateError::Config(format!(
            "service user '{}' does not exist",
            cfg.service_user
        ))
    })?;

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
        check_protected_ancestors(parent, 0)?;
    }

    backup::check_no_audit_anchor_for_vault(&cfg.vault_realpath)
        .map_err(RotateError::BackupAnchor)?;

    rotate(&cfg.vault, Some(service_uid), options)
}

/// Core vault audit-ledger rotation.
///
/// Validates vault safety and active-writer absence before modifying anything,
/// verifies protected vault files (`secrets.db`, `secretspec.toml`,
/// `broker-history.sqlite3`) remain inode- and size-identical before and after,
/// and initializes a verified empty `broker-audit.sqlite3`.
pub fn rotate(
    vault: &Path,
    expected_uid: Option<u32>,
    options: &RotateOptions,
) -> Result<RotateReport, RotateError> {
    if options.discard && options.archive_dir.is_some() {
        return Err(RotateError::ArchiveInvalid(
            "--discard and --archive-dir cannot be combined".into(),
        ));
    }

    audit::check_protected_dir(vault, expected_uid)?;
    let vault_canonical = fs::canonicalize(vault)?;

    // 1. Refuse if a live writer holds SQLite's RESERVED write lock.
    let db_path = vault.join(audit::DB_NAME);
    if let Some(pid) = audit::write_lock_holder(&db_path)? {
        return Err(RotateError::Busy(format!(
            "audit ledger is locked by active writer pid {pid}; retry when idle"
        )));
    }

    // 2. Refuse if any live broker holds an .inflight lock; hold locks on all
    //    unlocked markers so a racing process cannot adopt them mid-rotation.
    let held_markers = collect_and_lock_inflight(vault, expected_uid)?;

    // 3. Record identity of every protected file that exists before touching
    //    anything.
    let mut protected_before = Vec::new();
    for &name in PROTECTED_FILES {
        let path = vault.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => protected_before.push((name, stat_regular_identity(&path)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(RotateError::Io(e)),
        }
    }

    // 4. Validate audit ledger and any existing SQLite sidecars before touching
    //    anything (reject symlinks, non-regular files, and hardlinks).
    let mut present_audit_files = Vec::new();
    for &name in AUDIT_FILES {
        let path = vault.join(name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if name == audit::DB_NAME {
                    return Err(RotateError::LedgerMissing(path));
                }
                continue;
            }
            Err(e) => return Err(RotateError::Io(e)),
        };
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
        present_audit_files.push((name, path));
    }

    // 5. Prepare archive directory (only after every precondition passed).
    let archive_dir = if options.discard {
        None
    } else {
        Some(prepare_archive_dir(
            &vault_canonical,
            options.archive_dir.as_deref(),
        )?)
    };

    // 6. Move or discard ONLY the validated audit files and unlocked markers.
    let mut rotated_files = Vec::with_capacity(present_audit_files.len());
    for (name, src) in &present_audit_files {
        if let Some(dest_dir) = &archive_dir {
            move_regular_file(src, &dest_dir.join(name))?;
        } else {
            fs::remove_file(src)?;
        }
        rotated_files.push((*name).to_owned());
    }

    let rotated_inflight_markers = held_markers.len();
    if let Some(dest_dir) = &archive_dir {
        if !held_markers.is_empty() {
            let inflight_dest = dest_dir.join("inflight");
            with_private_umask(|| DirBuilder::new().mode(0o700).create(&inflight_dest))?;
            fs::set_permissions(&inflight_dest, fs::Permissions::from_mode(0o700))?;
            for marker in &held_markers {
                move_regular_file(&marker.path, &inflight_dest.join(&marker.name))?;
            }
        }
    } else {
        for marker in &held_markers {
            fs::remove_file(&marker.path)?;
        }
    }
    drop(held_markers);

    // 7. Initialize and verify a fresh empty broker-audit.sqlite3.
    let verified = audit::init_fresh_ledger(vault, expected_uid).map_err(|e| {
        if let Some(dest_dir) = &archive_dir {
            RotateError::VaultInvalid(format!(
                "rotated old ledger to {}, but failed to initialize fresh ledger: {e}",
                dest_dir.display()
            ))
        } else {
            RotateError::Audit(e)
        }
    })?;

    // 8. Verify every protected file stayed inode- and size-identical.
    let mut protected_files_verified = Vec::with_capacity(protected_before.len());
    for (name, expected_id) in protected_before {
        let actual_id = stat_regular_identity(&vault.join(name))?;
        if actual_id != expected_id {
            return Err(RotateError::VaultInvalid(format!(
                "protected file {name} changed unexpectedly during rotation"
            )));
        }
        protected_files_verified.push(name.to_owned());
    }

    Ok(RotateReport {
        vault: vault.to_path_buf(),
        archive_dir,
        rotated_files,
        rotated_inflight_markers,
        new_tip: verified.hash,
        protected_files_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn setup_vault(root: &Path) -> PathBuf {
        let vault = root.join("vault");
        fs::create_dir(&vault).unwrap();
        fs::set_permissions(&vault, fs::Permissions::from_mode(0o700)).unwrap();

        fs::write(vault.join("secrets.db"), b"secret-db-bytes").unwrap();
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

    #[test]
    fn archives_audit_ledger_and_inflight_while_preserving_protected_files() {
        let tmp = protected_fixture_dir();
        let vault = setup_vault(tmp.path());

        // Add a stale unlocked .inflight marker and a sidecar file.
        let inflight_dir = vault.join(inflight::DIR_NAME);
        fs::create_dir(&inflight_dir).unwrap();
        fs::set_permissions(&inflight_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let stale_tx = uuid::Uuid::new_v4().to_string();
        fs::write(inflight_dir.join(&stale_tx), b"stale").unwrap();
        fs::write(vault.join("broker-audit.sqlite3-wal"), b"wal").unwrap();

        let before_secrets = stat_regular_identity(&vault.join("secrets.db")).unwrap();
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
        assert!(!inflight_dir.join(&stale_tx).exists());
        assert_eq!(report.rotated_inflight_markers, 1);
        assert_eq!(report.new_tip, audit::ZERO_HASH);
        assert_eq!(
            report.protected_files_verified,
            vec!["secrets.db", "secretspec.toml", "broker-history.sqlite3"]
        );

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
            b"secret-db-bytes"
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
            b"secret-db-bytes"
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
}
