//! Read-only backup health and the fixed privileged helper contract.
//!
//! Backups are independent of credential operations: findings are advisory and
//! this module never starts a backup, connects to a mirror, or reads a key.
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::platform::{self, Host};

pub const HEALTH_PATH: &str = platform::BACKUP_HEALTH_PATH;
pub const HELPER_PATH: &str = platform::BACKUP_HELPER_PATH;
pub const CONFIG_PATH: &str = platform::BACKUP_CONFIG_PATH;
/// Names the first release whose backup commands work on this build's system.
#[cfg(target_os = "macos")]
const NOT_CONFIGURED: &str =
    "no verified backup health record; complete explicit backup setup (0.21.1-sudo.6+)";
#[cfg(not(target_os = "macos"))]
const NOT_CONFIGURED: &str =
    "no verified backup health record; complete explicit backup setup (0.21.1-sudo.10+)";
const MAX_HEALTH_BYTES: u64 = 16 * 1024;
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_AGE_SECONDS: i64 = 2 * 60 * 60;

#[derive(Debug, Deserialize, Serialize)]
pub struct Health {
    pub format: u32,
    pub updated_at: String,
    pub last_check_at: Option<String>,
    pub last_snapshot_at: Option<String>,
    pub last_mirror_at: Option<String>,
    pub commit: Option<String>,
    pub mirrored_commit: Option<String>,
    pub capture_error: Option<String>,
    pub mirror_error: Option<String>,
    pub scrub_error: Option<String>,
    /// Previously interrupted attempts preserved by an explicit recovery anchor.
    /// Omitted by older helper health records; never inferred from an event's age.
    #[serde(default)]
    pub historical_pending_count: u64,
}

#[derive(Debug)]
pub enum HealthError {
    Missing,
    Invalid,
}

/// The one directory allowed to be group-writable: a NixOS store, and then only
/// while it is sticky and not world-writable (as `config::protect_shared_path`).
fn sticky_store(host: Host) -> Option<&'static Path> {
    (host == Host::NixOs).then(|| Path::new("/nix/store"))
}

/// Open every component with O_NOFOLLOW, retaining directory descriptors while
/// walking. A final-component-only check could follow an attacker-owned parent.
///
/// `store`, when given, names a directory whose group may create new entries
/// but, because it is sticky, cannot replace the root-owned entry this walk
/// goes on to check.
fn open_protected(path: &Path, expected_uid: u32, store: Option<&Path>) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(io::Error::other("absolute protected path required"));
    }
    let parts: Vec<_> = path.components().collect();
    let mut walked = PathBuf::from("/");
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")?;
    for (index, component) in parts.iter().enumerate().skip(1) {
        let Component::Normal(name) = component else {
            return Err(io::Error::other("non-normal protected path"));
        };
        walked.push(name);
        let name = std::ffi::CString::new(name.as_encoded_bytes())
            .map_err(|_| io::Error::other("invalid protected path"))?;
        let last = index + 1 == parts.len();
        let flags = libc::O_RDONLY
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK
            | if last { 0 } else { libc::O_DIRECTORY };
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        let sticky = !last && store == Some(walked.as_path()) && metadata.mode() & 0o1002 == 0o1000;
        // Tests can name an unprivileged owner; deployed callers always use 0.
        if (metadata.uid() != 0 && metadata.uid() != expected_uid)
            || (metadata.mode() & 0o022 != 0 && !sticky)
            || (last && !metadata.is_file())
        {
            return Err(io::Error::other("unsafe protected metadata"));
        }
        if last {
            return Ok(file);
        }
        directory = file;
    }
    Err(io::Error::other("protected file required"))
}

pub fn validate_helper_installation() -> Result<(), &'static str> {
    let store = sticky_store(platform::host());
    open_protected(Path::new(HELPER_PATH), 0, store).map_err(
        |_| "backup helper is absent or not root-protected; complete explicit backup setup",
    )?;
    open_protected(Path::new(CONFIG_PATH), 0, store).map_err(
        |_| "backup configuration is absent or not root-protected; complete explicit backup setup",
    )?;
    Ok(())
}

/// The fixed privileged invocation of the installed helper: a compile-time
/// interpreter in isolated mode and an environment built from nothing, so the
/// caller cannot choose code, configuration, `PATH` or git/Python variables.
#[must_use]
pub fn helper_command(host: Host, args: &[std::ffi::OsString]) -> Command {
    let mut command = Command::new(platform::BACKUP_PYTHON);
    command
        .env_clear()
        .env("PATH", platform::backup_helper_path_env(host))
        .env("HOME", platform::ROOT_HOME)
        .arg("-I")
        .arg(HELPER_PATH)
        .arg("--config")
        .arg(CONFIG_PATH)
        .args(args);
    command
}

pub fn read_health() -> Result<Health, HealthError> {
    read_health_at(Path::new(HEALTH_PATH), 0)
}

/// Refuse audit-ledger rotation while the protected backup configuration still
/// carries an `audit_anchor` targeting `vault_realpath`.
///
/// Rotating to sequence 1 while an old anchor remains configured would cause
/// every backup capture to fail with `AUDIT_ANCHOR_PREFIX_MISMATCH`.
pub fn check_no_audit_anchor_for_vault(vault_realpath: &Path) -> Result<(), String> {
    let store = sticky_store(platform::host());
    check_no_audit_anchor_at(Path::new(CONFIG_PATH), vault_realpath, 0, store)
}

pub(crate) fn check_no_audit_anchor_at(
    config_path: &Path,
    vault_realpath: &Path,
    expected_uid: u32,
    store: Option<&Path>,
) -> Result<(), String> {
    let file = match open_protected(config_path, expected_uid, store) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {
            return Err(
                "backup configuration is unreadable or not root-protected; inspect it before rotating the audit ledger"
                    .into(),
            );
        }
    };
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "backup configuration could not be read".to_string())?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err("backup configuration exceeds size limit".into());
    }
    let parsed: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| "backup configuration is not valid JSON".to_string())?;
    let Some(obj) = parsed.as_object() else {
        return Err("backup configuration is not a JSON object".into());
    };
    let cfg_vault_raw = obj
        .get("vault")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(platform::DEFAULT_VAULT));
    let cfg_vault = std::fs::canonicalize(&cfg_vault_raw).unwrap_or(cfg_vault_raw);
    let target_vault =
        std::fs::canonicalize(vault_realpath).unwrap_or_else(|_| vault_realpath.to_path_buf());
    if cfg_vault == target_vault
        && let Some(anchor) = obj.get("audit_anchor")
        && !anchor.is_null()
    {
        return Err(format!(
            "backup configuration ({}) sets audit_anchor for this vault; remove audit_anchor before rotating the audit ledger",
            config_path.display()
        ));
    }
    Ok(())
}

fn read_health_at(path: &Path, expected_uid: u32) -> Result<Health, HealthError> {
    let file = open_protected(path, expected_uid, None).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            HealthError::Missing
        } else {
            HealthError::Invalid
        }
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_HEALTH_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| HealthError::Invalid)?;
    if bytes.len() as u64 > MAX_HEALTH_BYTES {
        return Err(HealthError::Invalid);
    }
    let health: Health = serde_json::from_slice(&bytes).map_err(|_| HealthError::Invalid)?;
    if health.format != 1
        || [
            &health.capture_error,
            &health.mirror_error,
            &health.scrub_error,
        ]
        .into_iter()
        .flatten()
        .any(|message| message.len() > 160 || message.chars().any(char::is_control))
    {
        return Err(HealthError::Invalid);
    }
    Ok(health)
}

pub fn valid_commit(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn fresh(timestamp: Option<&str>, now: OffsetDateTime) -> bool {
    timestamp
        .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
        .is_some_and(|stamp| {
            let age = (now - stamp).whole_seconds();
            (0..=MAX_AGE_SECONDS).contains(&age)
        })
}

/// Fixed diagnostic messages: never echo untrusted strings from a health file.
pub fn findings(health: Result<Health, HealthError>, now: OffsetDateTime) -> Vec<crate::Finding> {
    let mut result = Vec::new();
    let mut add = |code: &str, detail: &str| {
        result.push(crate::Finding {
            code: code.into(),
            detail: detail.into(),
            path: Some(HEALTH_PATH.into()),
            advisory: true,
        });
    };
    let health = match health {
        Ok(health) => health,
        Err(HealthError::Missing) => {
            add("BACKUP_NOT_CONFIGURED", NOT_CONFIGURED);
            return result;
        }
        Err(HealthError::Invalid) => {
            add(
                "BACKUP_UNHEALTHY",
                "backup health record has unsafe metadata, unsupported format, or invalid JSON",
            );
            return result;
        }
    };
    let commit_ok = health.commit.as_deref().is_some_and(valid_commit);
    if health.capture_error.is_some() || health.mirror_error.is_some() || !commit_ok {
        add(
            "BACKUP_UNHEALTHY",
            "backup reports a capture or replication failure, or has no validated snapshot",
        );
    }
    if !fresh(health.last_check_at.as_deref(), now) || !fresh(Some(&health.updated_at), now) {
        add(
            "BACKUP_STALE",
            "no successful current-vault check within two hours; inspect the backup service",
        );
    }
    if !commit_ok
        || health.commit != health.mirrored_commit
        || !fresh(health.last_mirror_at.as_deref(), now)
    {
        add(
            "BACKUP_REPLICATION_STALE",
            "the mirror has not recently verified the current local backup commit",
        );
    }
    if health.scrub_error.is_some() {
        add(
            "BACKUP_SCRUB_FAILED",
            "the compact archive failed its integrity check; verify recovery from an independent copy",
        );
    }
    if health.historical_pending_count > 0 {
        add(
            "BACKUP_HISTORICAL_UNRESOLVED",
            "backup preserves explicitly anchored historical audit attempts with unknown outcomes; these do not indicate active transactions or audit corruption",
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn healthy() -> Health {
        Health {
            format: 1,
            updated_at: "2026-11-12T12:00:00+00:00".into(),
            last_check_at: Some("2026-11-12T12:00:00+00:00".into()),
            last_snapshot_at: Some("2026-11-01T12:00:00+00:00".into()),
            last_mirror_at: Some("2026-11-12T12:00:00+00:00".into()),
            commit: Some("a".repeat(40)),
            mirrored_commit: Some("a".repeat(40)),
            capture_error: None,
            mirror_error: None,
            scrub_error: None,
            historical_pending_count: 0,
        }
    }
    fn now() -> OffsetDateTime {
        OffsetDateTime::parse("2026-11-12T12:30:00Z", &Rfc3339).unwrap()
    }
    #[test]
    fn missing_backups_are_advisory() {
        let result = findings(Err(HealthError::Missing), now());
        assert_eq!(result[0].code, "BACKUP_NOT_CONFIGURED");
        assert!(result.iter().all(|f| f.advisory));
    }
    #[test]
    fn unchanged_old_snapshot_with_recent_check_is_healthy() {
        assert!(findings(Ok(healthy()), now()).is_empty());
    }
    #[test]
    fn archive_integrity_failure_is_reported_even_when_tips_match() {
        let mut health = healthy();
        health.scrub_error = Some("COMPACT_SCRUB_FAILED".into());
        let result = findings(Ok(health), now());
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].code, "BACKUP_SCRUB_FAILED");
    }

    #[test]
    fn older_health_without_a_scrub_field_still_passes() {
        let mut value = serde_json::to_value(healthy()).unwrap();
        value.as_object_mut().unwrap().remove("scrub_error");
        let health = serde_json::from_value(value).unwrap();
        assert!(findings(Ok(health), now()).is_empty());
    }

    #[test]
    fn anchored_historical_attempts_are_informational_not_a_backup_failure() {
        let mut health = healthy();
        health.historical_pending_count = 8254;
        let result = findings(Ok(health), now());
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].code, "BACKUP_HISTORICAL_UNRESOLVED");
        assert!(result[0].advisory);
        assert!(result[0].detail.contains("unknown outcomes"));
        assert!(
            result[0]
                .detail
                .contains("do not indicate active transactions")
        );
    }
    #[test]
    fn old_health_records_default_to_no_anchored_historical_attempts() {
        let mut value = serde_json::to_value(healthy()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("historical_pending_count");
        let health: Health = serde_json::from_value(value).unwrap();
        assert_eq!(health.historical_pending_count, 0);
        assert!(findings(Ok(health), now()).is_empty());
    }
    #[test]
    fn stale_checks_and_mismatched_mirror_are_distinct() {
        let mut h = healthy();
        h.last_check_at = Some("2026-11-12T00:00:00Z".into());
        h.mirrored_commit = Some("b".repeat(40));
        let codes: Vec<_> = findings(Ok(h), now()).into_iter().map(|f| f.code).collect();
        assert_eq!(codes, ["BACKUP_STALE", "BACKUP_REPLICATION_STALE"]);
    }
    #[test]
    fn future_or_invalid_timestamps_are_not_fresh() {
        assert!(!fresh(Some("2027-01-01T00:00:00Z"), now()));
        assert!(!fresh(Some("not a time"), now()));
    }
    #[test]
    fn errors_are_not_reflected_in_diagnostics() {
        let mut h = healthy();
        h.capture_error = Some("DO NOT PRINT THIS".into());
        let f = findings(Ok(h), now());
        assert_eq!(f[0].code, "BACKUP_UNHEALTHY");
        assert!(!format!("{f:?}").contains("DO NOT PRINT THIS"));
    }
    #[test]
    fn restore_commit_rejects_git_revision_expressions() {
        assert!(valid_commit(&"f".repeat(40)));
        for bad in ["HEAD", "--help", "main~1", "", "a:b"] {
            assert!(!valid_commit(bad));
        }
    }
    fn protected_fixture_dir() -> tempfile::TempDir {
        // GitHub's Debian container sets HOME=/github/home, which has writable
        // ancestors. Use root's real home there; never weaken the reader's
        // ancestor checks to accommodate the CI environment.
        let home = if cfg!(target_os = "linux") && unsafe { libc::geteuid() } == 0 {
            std::path::PathBuf::from("/root")
        } else {
            std::path::PathBuf::from(std::env::var_os("HOME").unwrap())
        };
        tempfile::tempdir_in(home.canonicalize().unwrap()).unwrap()
    }

    #[test]
    fn protected_reader_rejects_symlinks_and_writable_files() {
        let dir = protected_fixture_dir();
        let uid = unsafe { libc::geteuid() };
        let path = dir.path().join("health.json");
        std::fs::write(&path, serde_json::to_vec(&healthy()).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_health_at(&path, uid).is_ok());
        let alias = dir.path().join("alias");
        symlink(&path, &alias).unwrap();
        assert!(matches!(
            read_health_at(&alias, uid),
            Err(HealthError::Invalid)
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            read_health_at(&path, uid),
            Err(HealthError::Invalid)
        ));
    }
    #[test]
    fn only_the_named_sticky_store_may_be_group_writable() {
        let dir = protected_fixture_dir();
        let uid = unsafe { libc::geteuid() };
        let store = dir.path().canonicalize().unwrap().join("store");
        let package = store.join("package");
        std::fs::create_dir_all(&package).unwrap();
        let helper = package.join("backup.py");
        std::fs::write(&helper, "").unwrap();
        let mode = |path: &Path, bits: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
        };
        mode(&package, 0o755);
        mode(&helper, 0o444);
        mode(&store, 0o1775);
        assert!(open_protected(&helper, uid, Some(&store)).is_ok());
        assert!(open_protected(&helper, uid, None).is_err());
        assert!(open_protected(&helper, uid, Some(&package)).is_err());
        for unsafe_mode in [0o775, 0o1777, 0o757] {
            mode(&store, unsafe_mode);
            assert!(open_protected(&helper, uid, Some(&store)).is_err());
        }
        mode(&store, 0o1775);
        // The exception never reaches anything below the store.
        mode(&package, 0o1775);
        assert!(open_protected(&helper, uid, Some(&store)).is_err());
        mode(&package, 0o755);
        symlink(&helper, package.join("alias.py")).unwrap();
        assert!(open_protected(&package.join("alias.py"), uid, Some(&store)).is_err());
    }

    #[test]
    fn only_nixos_has_a_sticky_store() {
        assert_eq!(sticky_store(Host::NixOs), Some(Path::new("/nix/store")));
        assert_eq!(sticky_store(Host::Linux), None);
        assert_eq!(sticky_store(Host::MacOs), None);
    }

    #[test]
    fn helper_runs_isolated_with_a_fixed_environment() {
        let command = helper_command(platform::host(), &["once".into()]);
        assert_eq!(command.get_program(), platform::BACKUP_PYTHON);
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args, ["-I", HELPER_PATH, "--config", CONFIG_PATH, "once"]);
        // `get_envs` lists the explicit settings; `env_clear` removes the rest.
        let keys: Vec<_> = command.get_envs().map(|(key, _)| key).collect();
        assert_eq!(keys, ["HOME", "PATH"]);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn linux_backup_paths_are_fixed() {
        assert_eq!(HEALTH_PATH, "/run/sudo-secretspec-backup/status.json");
        assert_eq!(CONFIG_PATH, "/etc/sudo-secretspec-backup.json");
        if option_env!("SUDO_SECRETSPEC_BACKUP_HELPER").is_none() {
            assert_eq!(HELPER_PATH, "/usr/libexec/sudo-secretspec-backup/backup.py");
        }
        let result = findings(Err(HealthError::Missing), now());
        assert!(result[0].detail.contains("0.21.1-sudo.10+"));
    }

    #[test]
    fn oversized_health_is_rejected() {
        let dir = protected_fixture_dir();
        let path = dir.path().join("health.json");
        std::fs::write(&path, serde_json::to_vec(&healthy()).unwrap()).unwrap();
        assert!(read_health_at(&path, unsafe { libc::geteuid() }).is_ok());
        std::fs::write(&path, vec![b' '; MAX_HEALTH_BYTES as usize + 1]).unwrap();
        assert!(matches!(
            read_health_at(&path, unsafe { libc::geteuid() }),
            Err(HealthError::Invalid)
        ));
    }

    #[test]
    fn health_error_strings_are_bounded_and_cannot_inject_log_lines() {
        let dir = protected_fixture_dir();
        let path = dir.path().join("health.json");
        let mut health = healthy();
        std::fs::write(&path, serde_json::to_vec(&health).unwrap()).unwrap();
        assert!(read_health_at(&path, unsafe { libc::geteuid() }).is_ok());
        for message in ["x".repeat(161), "error\nforged log line".into()] {
            health.capture_error = Some(message);
            std::fs::write(&path, serde_json::to_vec(&health).unwrap()).unwrap();
            assert!(matches!(
                read_health_at(&path, unsafe { libc::geteuid() }),
                Err(HealthError::Invalid)
            ));
        }
    }

    #[test]
    fn check_no_audit_anchor_refuses_matching_vault_with_anchor_and_allows_absent() {
        let dir = protected_fixture_dir();
        let uid = unsafe { libc::geteuid() };
        let vault = dir.path().join("vault");
        let other_vault = dir.path().join("other-vault");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::create_dir_all(&other_vault).unwrap();
        let cfg = dir.path().join("backup.json");

        // Absent backup config is allowed.
        assert!(check_no_audit_anchor_at(&cfg, &vault, uid, None).is_ok());

        // Matching vault with null/absent audit_anchor is allowed.
        std::fs::write(
            &cfg,
            serde_json::json!({"vault": vault, "audit_anchor": null}).to_string(),
        )
        .unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(check_no_audit_anchor_at(&cfg, &vault, uid, None).is_ok());

        // Matching vault with non-null audit_anchor is refused.
        std::fs::write(
            &cfg,
            serde_json::json!({"vault": vault, "audit_anchor": "/var/db/anchor.json"}).to_string(),
        )
        .unwrap();
        let err = check_no_audit_anchor_at(&cfg, &vault, uid, None).unwrap_err();
        assert!(err.contains("audit_anchor"), "{err}");

        // Different vault is unaffected by this config's anchor.
        assert!(check_no_audit_anchor_at(&cfg, &other_vault, uid, None).is_ok());
    }
}
