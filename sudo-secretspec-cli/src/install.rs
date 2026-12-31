//! Privileged installer for the sudo-secretspec boundary.
//!
//! Fresh installs can create the dedicated service identity and vault.
//! Existing protected stores must be adopted explicitly. Dry-run validates
//! without mutating.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::platform;
use crate::version_pair::{self, VERSION};

/// Vault belonging to the retired `stayturgid` `_secretspec` wrapper.
///
/// Adoptable, because a host that has only ever run the wrapper still keeps its
/// secrets here — but never in preference to [`DEFAULT_VAULT`]. Migration copies
/// the secrets out and deliberately leaves this directory in place as the second
/// copy and the pre-migration audit ledger, so its mere existence says nothing
/// about which vault the host actually serves from.
const LEGACY_VAULT: &str = "/var/db/stayturgid-secrets";
const LEGACY_USER: &str = "_secretspec";
const LEGACY_GROUP: &str = "staff";

pub(crate) const PREFIX: &str = platform::PREFIX;
const CONFIG_PATH: &str = platform::CONFIG_PATH;
const SUDOERS_PATH: &str = platform::SUDOERS_FILE;
/// Any file installed under here is a sudo policy and must be validated before
/// it is allowed to take effect.
pub(crate) const SUDOERS_DIR: &str = platform::SUDOERS_DIR;
const DEFAULT_VAULT: &str = platform::DEFAULT_VAULT;
const DEFAULT_USER: &str = platform::DEFAULT_USER;
const DEFAULT_GROUP: &str = platform::DEFAULT_GROUP;
/// Manifest profile assumed when the operator does not name one.
const DEFAULT_PROFILE: &str = "default";
/// Directory-name prefix for rollback snapshots under `<PREFIX>/libexec`.
/// `rollback::run` refuses any snapshot path outside this namespace.
pub(crate) const SNAPSHOT_PREFIX: &str = "sudo-secretspec-rollback-";
/// Restorable snapshots retained after a successful install. Every install
/// captures one, so without a bound they accumulate for the life of the host.
const SNAPSHOT_KEEP: usize = 3;
#[derive(Debug, Error)]
pub enum InstallError {
    #[error("{0}")]
    Denied(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub declarations: Option<PathBuf>,
    pub dry_run: bool,
    pub adopt_existing: bool,
    pub vault: PathBuf,
    pub service_user: String,
    pub service_group: String,
    pub operator: String,
    /// Manifest profile the broker will resolve from. Written into the
    /// installed config (owned by the service user, not root) so it is not
    /// left to the caller's environment.
    pub profile: String,
    pub source_root: Option<PathBuf>,
    /// Set only by the `upgrade` route: re-validate, inside the authenticated
    /// lifecycle lock and before any artifact write, that the boundary being
    /// replaced is present and verifiable, and refuse a downgrade. The
    /// unprivileged preflight in `upgrade.rs` can be raced between its read
    /// and elevation; this copy is the authoritative one.
    pub upgrade_guard: bool,
}

impl InstallRequest {
    pub fn from_cli(declarations: Option<PathBuf>, dry_run: bool, adopt_existing: bool) -> Self {
        let operator = std::env::var("SUDO_USER")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "root".into());
        Self {
            declarations,
            dry_run,
            adopt_existing,
            vault: PathBuf::from(DEFAULT_VAULT),
            service_user: DEFAULT_USER.into(),
            service_group: DEFAULT_GROUP.into(),
            operator,
            profile: DEFAULT_PROFILE.into(),
            source_root: None,
            upgrade_guard: false,
        }
    }
}

/// The upgrade route's in-lock boundary validation.
///
/// Absent, unverifiable and older boundaries are three distinct refusals:
/// `upgrade` only replaces a boundary whose recorded release it can compare
/// against, so a missing config, an unreadable one, or an older staged
/// package each names exactly what stopped the activation.
fn validate_upgrade_boundary(config_path: &Path) -> Result<crate::config::Config, InstallError> {
    let content = match fs::read_to_string(config_path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(InstallError::Denied(
                "no boundary is installed yet, so there is nothing to upgrade; run `install` \
                 from the package media to set one up"
                    .into(),
            ));
        }
        Err(error) => {
            return Err(InstallError::Denied(format!(
                "cannot read the installed boundary config {}: {error}",
                config_path.display()
            )));
        }
    };
    let unverifiable = || {
        InstallError::Denied(
            "cannot verify the release of the installed boundary; nothing was changed. Run \
             `sudo-secretspec doctor` to inspect it, then install from the package media after \
             reviewing its output"
                .into(),
        )
    };
    let config = crate::config::Config::parse(&content).map_err(|_| unverifiable())?;
    let previous = config.version.as_deref().ok_or_else(unverifiable)?;
    match version_pair::is_older_release(version_pair::VERSION, previous) {
        Some(false) => Ok(config),
        Some(true) => Err(InstallError::Denied(format!(
            "refusing to downgrade the installed boundary from {previous} to {}; the staged \
             package is older than the installed boundary",
            version_pair::VERSION
        ))),
        None => Err(InstallError::Denied(
            "cannot compare the staged and installed releases".into(),
        )),
    }
}

fn bind_upgrade_request(
    req: &mut InstallRequest,
    config: crate::config::Config,
) -> Result<(), InstallError> {
    let vault = &config.vault;
    if !vault.is_dir() || vault.is_symlink() || resolve_path(vault) != config.vault_realpath {
        return Err(InstallError::Denied(
            "the installed boundary's recorded vault is unavailable; refusing to upgrade".into(),
        ));
    }
    req.adopt_existing = true;
    req.vault = config.vault;
    req.service_user = config.service_user;
    req.service_group = config.service_group;
    req.profile = config.profile;
    req.declarations = config.declarations;
    Ok(())
}

/// A guarded upgrade replaces the whole managed policy. Refuse local rules
/// it cannot carry forward, including differences outside the broker grants.
fn recorded_upgrade_operator<'a>(
    host: platform::Host,
    policy: &'a str,
    service_user: &str,
    broker: &str,
    recorded_release: &str,
) -> Result<&'a str, InstallError> {
    let grant = format!(" ALL=({service_user}) NOPASSWD: {broker} __broker ");
    let refused = || {
        InstallError::Denied(
            "the installed sudoers file does not match a managed policy; refusing to upgrade"
                .into(),
        )
    };
    let operator = policy
        .lines()
        .find_map(|line| line.split_once(&grant).map(|(operator, _)| operator))
        .filter(|operator| linux_identity_valid(operator))
        .ok_or_else(refused)?;

    let version_option = version_pair::CLIENT_VERSION_OPTION;
    let current = format!(" __broker audit-verify {version_option} {VERSION}\n");
    let recorded = format!(" __broker audit-verify {version_option} {recorded_release}\n");
    let expected = sudoers_text_for_host(host, operator, service_user)
        .map_err(InstallError::Denied)?
        .replace(&current, &recorded);
    // Comments can carry sudoers include directives. Compare the entire
    // nonempty policy so those are never silently dropped along with grants.
    let policy_lines = policy
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let expected_lines = expected
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    if policy_lines.ne(expected_lines) {
        return Err(refused());
    }
    Ok(operator)
}

/// Every absolute path the installer owns, with the mode it must be installed
/// at.
///
/// This is the single source of truth shared by three callers: the installer
/// writes these modes, `capture_snapshot` preserves exactly these paths, and
/// `rollback` refuses to write anywhere outside this set. Rollback restoring a
/// mode from anywhere else would be a way to smuggle in a different one — the
/// sudoers policy at `0440` and the client binary at `0755` both matter.
pub fn installed_artifacts() -> Vec<(PathBuf, u32)> {
    installed_artifacts_for_host(platform::host())
}

fn installed_artifacts_for_host(host: platform::Host) -> Vec<(PathBuf, u32)> {
    let prefix = PathBuf::from(PREFIX);
    let share = prefix.join("share/sudo-secretspec");
    vec![
        (PathBuf::from(platform::client_path(host)), 0o755),
        (prefix.join("libexec/sudo-secretspec"), 0o755),
        (share.join("secretspec.toml"), 0o444),
        (share.join("sudo-secretspec-retired.toml"), 0o444),
        (share.join("AI-GUIDANCE.md"), 0o444),
        (share.join("MANIFEST.sha256"), 0o444),
        (PathBuf::from(CONFIG_PATH), 0o444),
        (PathBuf::from(SUDOERS_PATH), 0o440),
    ]
}

/// Shared executables, routing configuration and grants must belong to root:
/// the fixed broker path can be authorized for several independent UIDs.
pub(crate) fn artifact_owner(
    host: platform::Host,
    path: &Path,
    service_user: &str,
    service_group: &str,
) -> String {
    if path == Path::new(platform::client_path(host))
        || path == Path::new(platform::BROKER_PATH)
        || path == Path::new(CONFIG_PATH)
        || path == Path::new(SUDOERS_PATH)
    {
        format!("root:{}", platform::root_group(host))
    } else {
        format!("{service_user}:{service_group}")
    }
}

/// Installed mode for `path`, or `None` when it is not an owned artifact.
pub fn artifact_mode(path: &Path) -> Option<u32> {
    installed_artifacts()
        .into_iter()
        .find(|(p, _)| p == path)
        .map(|(_, mode)| mode)
}

fn require_mode(path: &Path) -> Result<u32, InstallError> {
    artifact_mode(path).ok_or_else(|| {
        InstallError::Denied(format!("not an owned install artifact: {}", path.display()))
    })
}

/// Copy the current bytes of every installed artifact into `snapshot` so a
/// later `rollback` can restore exactly this state.
///
/// Each prior file is recorded as `<index>.prior` alongside `<index>.path`
/// holding its absolute destination, plus a `MANIFEST.sha256` binding every
/// destination to the hash of its captured bytes. Rollback verifies that
/// manifest, so a snapshot cannot be edited into a delivery vehicle for other
/// content. On a first install there is nothing to capture and the manifest is
/// written empty.
fn capture_snapshot(host: platform::Host, snapshot: &Path) -> Result<usize, InstallError> {
    fs::create_dir_all(snapshot)?;
    let mut perms = fs::metadata(snapshot)?.permissions();
    perms.set_mode(0o700);
    fs::set_permissions(snapshot, perms)?;

    let mut manifest = String::new();
    let mut captured = 0usize;
    for (index, (dest, _mode)) in installed_artifacts_for_host(host).iter().enumerate() {
        let meta = match fs::symlink_metadata(dest) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_file() {
            return Err(InstallError::Denied(format!(
                "refusing to snapshot a non-regular installed path: {}",
                dest.display()
            )));
        }
        let prior = snapshot.join(format!("{index}.prior"));
        fs::copy(dest, &prior)?;
        let mut p = fs::metadata(&prior)?.permissions();
        p.set_mode(0o600);
        fs::set_permissions(&prior, p)?;
        write_bytes(
            host,
            &snapshot.join(format!("{index}.path")),
            dest.display().to_string().as_bytes(),
            0o600,
            &format!("root:{}", platform::root_group(host)),
        )?;
        manifest.push_str(&format!("{}  {}\n", sha256_file(&prior)?, dest.display()));
        captured += 1;
    }
    write_bytes(
        host,
        &snapshot.join("MANIFEST.sha256"),
        manifest.as_bytes(),
        0o600,
        &format!("root:{}", platform::root_group(host)),
    )?;
    Ok(captured)
}

/// One rollback snapshot directory as it appears on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub path: PathBuf,
    /// Unix seconds parsed from the directory name.
    pub stamp: u64,
    /// False when the directory holds no `.prior` file. `plan_restore` rejects
    /// such a snapshot outright ("no restorable prior artifacts"), so it can
    /// never be used for anything — a first install produces one every time.
    pub restorable: bool,
}

/// Enumerate rollback snapshots directly under `dir`.
///
/// Only directories whose name carries [`SNAPSHOT_PREFIX`] followed by a
/// numeric stamp are reported, so an unrelated neighbour in libexec can never
/// become a pruning candidate.
pub fn list_snapshots(dir: &Path) -> Vec<Snapshot> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(stamp) = name.strip_prefix(SNAPSHOT_PREFIX) else {
            continue;
        };
        let Ok(stamp) = stamp.parse::<u64>() else {
            continue;
        };
        let path = entry.path();
        if path.is_symlink() || !path.is_dir() {
            continue;
        }
        let restorable = fs::read_dir(&path)
            .map(|mut e| {
                e.any(|f| {
                    f.map(|f| f.file_name().to_string_lossy().ends_with(".prior"))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        found.push(Snapshot {
            path,
            stamp,
            restorable,
        });
    }
    found
}

/// Choose which snapshots to delete: every unrestorable one, plus restorable
/// ones older than the newest `keep`.
///
/// Separated from [`prune_snapshots`] so the retention decision can be tested
/// without root, the same way `rollback::plan_restore` separates its trust
/// decisions from the filesystem work they authorise.
pub fn plan_prune(snapshots: &[Snapshot], keep: usize) -> Vec<PathBuf> {
    let mut restorable: Vec<&Snapshot> = snapshots.iter().filter(|s| s.restorable).collect();
    // Newest first, so the tail past `keep` is what ages out.
    restorable.sort_by(|a, b| b.stamp.cmp(&a.stamp));

    let mut doomed: Vec<PathBuf> = snapshots
        .iter()
        .filter(|s| !s.restorable)
        .map(|s| s.path.clone())
        .collect();
    doomed.extend(restorable.iter().skip(keep).map(|s| s.path.clone()));
    doomed.sort();
    doomed
}

/// Delete the snapshots [`plan_prune`] selects.
///
/// Each candidate is re-checked against the same guards `rollback::run`
/// applies before it trusts a snapshot — root-owned, mode 0700, not a symlink.
/// A directory failing any of them is left alone rather than removed: it is
/// not ours, and deleting it as root on a guess is the worse error.
/// Returns the number removed. Never fails an install: pruning is hygiene.
///
/// `uninstall` calls this with `keep = 0`: once the artifacts are gone every
/// snapshot restores paths that no longer exist, and reusing this rather than
/// walking the directory itself means they are vetted by exactly the same
/// guards a normal install prunes them under.
pub(crate) fn prune_snapshots(dir: &Path, keep: usize) -> usize {
    let mut removed = 0;
    for path in plan_prune(&list_snapshots(dir), keep) {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.uid() != 0 || meta.permissions().mode() & 0o777 != 0o700 {
            continue;
        }
        if fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn require_root(host: platform::Host) -> Result<(), InstallError> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(InstallError::Denied(
            match host {
                platform::Host::MacOs => {
                    "must run as root (Touch ID/sudo is expected, including dry-run)"
                }
                _ => "must run as root (sudo is expected, including dry-run)",
            }
            .into(),
        ));
    }
    Ok(())
}

fn resolve_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn sha256_file(path: &Path) -> Result<String, InstallError> {
    let bytes = fs::read(path)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn install_file(
    host: platform::Host,
    src: &Path,
    dst: &Path,
    mode: u32,
    owner: &str,
) -> Result<(), InstallError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dst.with_extension(format!("new.{}", std::process::id()));
    fs::copy(src, &tmp)?;
    let mut perms = fs::metadata(&tmp)?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(&tmp, perms)?;
    set_owner(host, &tmp, owner)?;
    fs::rename(&tmp, dst)?;
    Ok(())
}

fn write_bytes(
    host: platform::Host,
    dst: &Path,
    bytes: &[u8],
    mode: u32,
    owner: &str,
) -> Result<(), InstallError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dst.with_extension(format!("new.{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
    }
    let mut perms = fs::metadata(&tmp)?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(&tmp, perms)?;
    set_owner(host, &tmp, owner)?;
    fs::rename(&tmp, dst)?;
    Ok(())
}

/// An install must not succeed with the wrong owner; staging remains usable
/// by unprivileged callers for syntax-only checks, as it was on macOS.
pub(crate) fn set_owner(
    host: platform::Host,
    path: &Path,
    owner: &str,
) -> Result<(), InstallError> {
    let status = Command::new(platform::chown_path(host))
        .arg(owner)
        .arg(path)
        .status();
    if unsafe { libc::geteuid() } == 0 && !status?.success() {
        return Err(InstallError::Denied(format!(
            "cannot set owner {owner} on {}",
            path.display()
        )));
    }
    Ok(())
}

/// Write a candidate sudoers policy beside `dst` and validate it, returning the
/// staged path only if `visudo` accepts it.
///
/// A syntactically invalid file under `sudoers.d` makes sudo refuse to run at
/// all, which would strand the operator with no way to elevate — including no
/// way to re-run this installer and repair it. So the policy is never written
/// to its live name until it has parsed cleanly.
///
/// The staging name deliberately contains dots. sudo ignores files in
/// `sudoers.d` whose names contain a `.` or end in `~`, so even if this process
/// dies between writing and renaming, the staged file is inert.
pub fn stage_sudoers(
    dst: &Path,
    text: &str,
    mode: u32,
) -> Result<std::path::PathBuf, InstallError> {
    stage_sudoers_for_host(platform::host(), dst, text, mode)
}

fn stage_sudoers_for_host(
    host: platform::Host,
    dst: &Path,
    text: &str,
    mode: u32,
) -> Result<PathBuf, InstallError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let staged = dst.with_extension(format!("staged.{}", std::process::id()));
    {
        let mut f = fs::File::create(&staged)?;
        f.write_all(text.as_bytes())?;
    }
    let mut perms = fs::metadata(&staged)?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(&staged, perms)?;
    set_owner(
        host,
        &staged,
        &format!("root:{}", platform::root_group(host)),
    )?;

    let accepted = Command::new(platform::visudo_path(host))
        .args(["-c", "-f"])
        .arg(&staged)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !accepted {
        let _ = fs::remove_file(&staged);
        return Err(InstallError::Denied(
            "generated sudoers policy failed visudo validation; the existing policy was left \
             untouched"
                .into(),
        ));
    }
    Ok(staged)
}

/// Install the sudoers policy so that a bad policy can never take effect.
///
/// Staged and validated in isolation first, then renamed into place, then the
/// combined configuration is re-checked with a bare `visudo -c`. If that final
/// check fails the previous policy is put back — or the file removed when there
/// was no previous policy — before returning an error.
fn install_sudoers(
    host: platform::Host,
    dst: &Path,
    text: &str,
    mode: u32,
) -> Result<(), InstallError> {
    let previous = fs::read(dst).ok();
    let staged = stage_sudoers_for_host(host, dst, text, mode)?;
    fs::rename(&staged, dst)?;

    // Valid in isolation is not the same as valid in combination; re-check the
    // whole configuration now that the file is live.
    //
    // macOS historically tolerates an unrelated policy error when our own file
    // still validates. Linux requires the combined check to pass before calling
    // the install successful, and restores the previous policy otherwise.
    let combined_ok = Command::new(platform::visudo_path(host))
        .arg("-c")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if combined_ok {
        return Ok(());
    }

    let ours_ok = Command::new(platform::visudo_path(host))
        .args(["-c", "-f"])
        .arg(dst)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ours_ok && host == platform::Host::MacOs {
        eprintln!(
            "warning: `visudo -c` reports a problem elsewhere in the sudoers configuration.\n\
             warning: {} itself is valid and has been installed. Review the output above;\n\
             warning: sudo ignores files in sudoers.d with the wrong mode or a dot in the name.",
            dst.display()
        );
        return Ok(());
    }

    match &previous {
        Some(bytes) => {
            let restore = dst.with_extension(format!("restore.{}", std::process::id()));
            fs::write(&restore, bytes)?;
            let mut perms = fs::metadata(&restore)?.permissions();
            perms.set_mode(mode);
            fs::set_permissions(&restore, perms)?;
            set_owner(
                host,
                &restore,
                &format!("root:{}", platform::root_group(host)),
            )?;
            fs::rename(&restore, dst)?;
        }
        None => {
            let _ = fs::remove_file(dst);
        }
    }
    Err(InstallError::Denied(
        "sudoers configuration failed validation with the new policy in place; the previous \
         policy has been restored"
            .into(),
    ))
}

pub(crate) fn ensure_service_group(
    host: platform::Host,
    name: &str,
    create: bool,
) -> Result<u32, InstallError> {
    if host == platform::Host::Linux {
        return ensure_linux_service_group(name, create);
    }
    let output = Command::new("/usr/bin/dscl")
        .args([".", "-read", &format!("/Groups/{name}"), "PrimaryGroupID"])
        .output()?;
    if output.status.success() {
        refuse_implicit_group_adoption(name, create)?;
        let text = String::from_utf8_lossy(&output.stdout);
        let gid = text
            .split_whitespace()
            .last()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| InstallError::Denied("cannot parse group id".into()))?;
        return Ok(gid);
    }
    if !create {
        return Err(InstallError::Denied(format!(
            "adopted group missing: {name}"
        )));
    }
    // Find free GID 400-499.
    let mut gid = 499u32;
    while gid >= 400 {
        let probe = Command::new("/usr/bin/dscl")
            .args([
                ".",
                "-search",
                "/Groups",
                "PrimaryGroupID",
                &gid.to_string(),
            ])
            .output()?;
        if !String::from_utf8_lossy(&probe.stdout).contains(char::is_alphanumeric) {
            break;
        }
        gid -= 1;
    }
    if gid < 400 {
        return Err(InstallError::Denied("no free hidden group id".into()));
    }
    for args in [
        vec![".", "-create", &format!("/Groups/{name}")],
        vec![
            ".",
            "-create",
            &format!("/Groups/{name}"),
            "PrimaryGroupID",
            &gid.to_string(),
        ],
        vec![".", "-create", &format!("/Groups/{name}"), "Password", "*"],
    ] {
        let status = Command::new("/usr/bin/dscl").args(&args).status()?;
        if !status.success() {
            return Err(InstallError::Denied(format!(
                "failed to create group {name}"
            )));
        }
    }
    Ok(gid)
}

fn ensure_service_user(
    host: platform::Host,
    name: &str,
    group: &str,
    gid: u32,
    vault: &Path,
    create: bool,
) -> Result<(), InstallError> {
    if host == platform::Host::Linux {
        return ensure_linux_service_user(name, group, gid, vault, create);
    }
    let output = Command::new("/usr/bin/id").arg(name).output()?;
    if output.status.success() {
        return Ok(());
    }
    if !create {
        return Err(InstallError::Denied(format!(
            "adopted user missing: {name}"
        )));
    }
    let mut uid = 499u32;
    while uid >= 400 {
        let probe = Command::new("/usr/bin/dscl")
            .args([".", "-search", "/Users", "UniqueID", &uid.to_string()])
            .output()?;
        if !String::from_utf8_lossy(&probe.stdout).contains(char::is_alphanumeric) {
            break;
        }
        uid -= 1;
    }
    if uid < 400 {
        return Err(InstallError::Denied("no free hidden user id".into()));
    }
    let home = "/var/empty";
    let shell = "/usr/bin/false";
    let path = format!("/Users/{name}");
    for args in [
        vec![".", "-create", &path],
        vec![".", "-create", &path, "UniqueID", &uid.to_string()],
        vec![".", "-create", &path, "PrimaryGroupID", &gid.to_string()],
        vec![".", "-create", &path, "UserShell", shell],
        vec![".", "-create", &path, "NFSHomeDirectory", home],
        vec![".", "-create", &path, "IsHidden", "1"],
        vec![".", "-create", &path, "Password", "*"],
    ] {
        let status = Command::new("/usr/bin/dscl").args(&args).status()?;
        if !status.success() {
            return Err(InstallError::Denied(format!(
                "failed to create user {name}"
            )));
        }
    }
    Ok(())
}

/// Construct account-management commands separately so their fixed executable
/// paths and argument boundaries can be checked without creating an account.
fn linux_groupadd_command(name: &str) -> Command {
    let mut command = Command::new("/usr/sbin/groupadd");
    command.args(["--system", name]);
    command
}

fn linux_useradd_command(name: &str, group: &str, vault: &Path) -> Command {
    let mut command = Command::new("/usr/sbin/useradd");
    command
        .args(["--system", "--gid", group, "--home-dir"])
        .arg(vault)
        .args(["--no-create-home", "--shell", "/usr/sbin/nologin", name]);
    command
}

/// NSS lookups also cover identities supplied by the host's configured account
/// databases. A lookup error must not be mistaken for a missing account.
fn linux_account(database: &str, name: &str) -> Result<Option<String>, InstallError> {
    let output = Command::new("/usr/bin/getent")
        .args([database, name])
        .output()?;
    if output.status.code() == Some(2) {
        return Ok(None);
    }
    if !output.status.success() {
        return Err(InstallError::Denied(format!(
            "cannot look up {database} identity {name}"
        )));
    }
    let entry = String::from_utf8(output.stdout)
        .map_err(|_| InstallError::Denied("invalid account database response".into()))?;
    if entry.lines().count() != 1 || entry.split(':').next() != Some(name) {
        return Err(InstallError::Denied(format!(
            "unexpected {database} identity for {name}"
        )));
    }
    Ok(Some(entry))
}

fn account_id(entry: &str, field: usize) -> Result<u32, InstallError> {
    entry
        .split(':')
        .nth(field)
        .and_then(|v| v.trim().parse().ok())
        .filter(|id| *id != 0)
        .ok_or_else(|| InstallError::Denied("invalid service identity id".into()))
}

fn ensure_linux_service_group(name: &str, create: bool) -> Result<u32, InstallError> {
    if let Some(entry) = linux_account("group", name)? {
        refuse_implicit_group_adoption(name, create)?;
        return account_id(&entry, 2);
    }
    if !create {
        return Err(InstallError::Denied(format!(
            "adopted group missing: {name}"
        )));
    }
    if !linux_groupadd_command(name).status()?.success() {
        return Err(InstallError::Denied(format!(
            "failed to create group {name}"
        )));
    }
    let entry = linux_account("group", name)?
        .ok_or_else(|| InstallError::Denied(format!("created group missing: {name}")))?;
    account_id(&entry, 2)
}

fn refuse_implicit_group_adoption(name: &str, create: bool) -> Result<(), InstallError> {
    if create {
        return Err(InstallError::Denied(format!(
            "service group {name} already exists; use --adopt-existing"
        )));
    }
    Ok(())
}

fn service_group_exists(host: platform::Host, name: &str) -> Result<bool, InstallError> {
    if host == platform::Host::Linux {
        return Ok(linux_account("group", name)?.is_some());
    }
    Ok(Command::new("/usr/bin/dscl")
        .args([".", "-read", &format!("/Groups/{name}"), "PrimaryGroupID"])
        .status()?
        .success())
}

fn ensure_linux_service_user(
    name: &str,
    group: &str,
    gid: u32,
    vault: &Path,
    create: bool,
) -> Result<(), InstallError> {
    let entry = match linux_account("passwd", name)? {
        Some(entry) => entry,
        None if !create => {
            return Err(InstallError::Denied(format!(
                "adopted user missing: {name}"
            )));
        }
        None => {
            if !linux_useradd_command(name, group, vault)
                .status()?
                .success()
            {
                return Err(InstallError::Denied(format!(
                    "failed to create user {name}"
                )));
            }
            linux_account("passwd", name)?
                .ok_or_else(|| InstallError::Denied(format!("created user missing: {name}")))?
        }
    };
    account_id(&entry, 2)?;
    if account_id(&entry, 3)? != gid {
        return Err(InstallError::Denied(format!(
            "service user {name} must have primary group {group}"
        )));
    }
    Ok(())
}

/// True when `path` is a real directory rather than a symlink to one.
fn is_real_dir(path: &Path) -> bool {
    path.is_dir() && !path.is_symlink()
}

/// True when only root can add, replace, or remove entries in `path`.
fn is_root_only_dir(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(meta) => meta.uid() == 0 && (meta.permissions().mode() & 0o022) == 0,
        Err(_) => false,
    }
}

/// True when `path` is a directory nobody but root can substitute files in.
///
/// This is the single predicate for "safe to deliver a privileged component
/// through". The installer requires it of every directory it writes into, and
/// `drift` applies the same one to every directory that could hand a caller a
/// `sudo-secretspec` binary — a copy under an `admin`-writable prefix such as
/// `/opt/homebrew/bin` is an unprivileged-write-to-privileged-exec path even
/// when its bytes are currently identical.
pub(crate) fn is_protected_dir(path: &Path) -> bool {
    is_real_dir(path) && is_root_only_dir(path)
}

/// Create a directory the installer is about to write into, then require that
/// it is root-owned and not writable by anyone else.
///
/// Ordering matters both ways. Validating first would fail on a machine where
/// the directory does not exist yet, which is every first install; creating
/// without validating is what left the gap. `is_protected_dir`'s own contract
/// says the installer requires this of every directory it writes into, but
/// `validate_protected_ancestors` covered only the shared roots — not
/// `<prefix>/{bin,libexec,etc,share}`, which is where the NOPASSWD broker
/// binary lands. The case this closes is a host carrying a legacy
/// Intel-Homebrew `chown -R` of `/usr/local`, where an unprivileged user owns
/// the directory root is about to execute from.
fn prepare_install_dir(path: &Path) -> Result<(), InstallError> {
    fs::create_dir_all(path)?;
    // `create_dir_all` takes the ambient umask, and the policy runs the broker
    // with `umask=0077`. A 0700 `/usr/local/bin` would be unreadable to the
    // operator it exists to serve, so set the mode rather than inherit it.
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    if !is_protected_dir(path) {
        return Err(InstallError::Denied(format!(
            "unsafe install directory {}",
            path.display()
        )));
    }
    Ok(())
}

fn validate_adopted_vault(
    host: platform::Host,
    vault: &Path,
    user: &str,
    gid: u32,
) -> Result<(), InstallError> {
    if host != platform::Host::Linux {
        return Ok(());
    }
    let meta = fs::symlink_metadata(vault)?;
    if !meta.is_dir() || meta.mode() & 0o7777 != 0o700 {
        return Err(InstallError::Denied(
            "adopted vault must be a real directory with mode 0700".into(),
        ));
    }
    let entry = linux_account("passwd", user)?
        .ok_or_else(|| InstallError::Denied(format!("adopted user missing: {user}")))?;
    if meta.uid() != account_id(&entry, 2)? || meta.gid() != gid {
        return Err(InstallError::Denied(
            "adopted vault must be owned by the service user and group".into(),
        ));
    }
    Ok(())
}

/// An adopted vault's `.env` is optional: present or absent is both fine.
///
/// Matches `broker::require_boundary`'s own reasoning -- `.env` is vestigial
/// since values moved into `secrets.db`, so a vault already migrated to the
/// sqlite-only store legitimately has none. When it *is* present, though, it
/// still must be a real file, never a symlink.
/// Warning for an adopted vault whose runtime manifest differs from the
/// declarations being installed; `None` when the bytes are equal.
fn adopted_manifest_drift_warning(adopted: &[u8], shipped: &[u8]) -> Option<String> {
    if adopted == shipped {
        return None;
    }
    Some(
        "warning: adopted vault's secretspec.toml differs from the declarations being installed. \
The runtime manifest was kept and the new declarations were NOT merged; \
`sudo-secretspec template-check` will report drift. To reconcile, add names with \
`sudo-secretspec add NAME --description ... --reason ...`, or copy the template over the \
runtime manifest only after confirming no stored values depend on removed names."
            .to_string(),
    )
}

fn validate_adopted_env_if_present(vault: &Path) -> Result<(), InstallError> {
    let env_path = vault.join(".env");
    if let Ok(meta) = fs::symlink_metadata(&env_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(InstallError::Denied(format!(
            "adopted runtime file missing or symlinked: {}",
            env_path.display()
        )));
    }
    Ok(())
}

fn protected_ancestors(host: platform::Host) -> &'static [&'static str] {
    match host {
        platform::Host::MacOs => &[
            "/usr",
            "/usr/local",
            "/private",
            "/private/var",
            "/private/var/db",
            "/private/etc",
            "/private/etc/sudoers.d",
        ],
        _ => &[
            "/",
            "/etc",
            "/etc/sudoers.d",
            "/usr",
            "/usr/bin",
            "/usr/libexec",
            "/usr/share",
            "/usr/share/sudo-secretspec",
            "/var",
            "/var/lib",
        ],
    }
}

fn validate_protected_ancestors(host: platform::Host) -> Result<(), InstallError> {
    let extra: &[&str] = if host == platform::Host::MacOs {
        &[]
    } else {
        platform::LINUX_EXTRA_PROTECTED_ANCESTORS
    };
    for &dir in protected_ancestors(host).iter().chain(extra) {
        let path = Path::new(dir);
        // A minimal FHS system need not have these yet. Their existing parents
        // are checked here; the live install creates and validates them before
        // delivering any files. A dangling symlink is never "missing".
        // The same holds for an isolated layout's own prefix, which must be
        // judged here, before an account or vault is created, when it exists.
        let optional = host == platform::Host::Linux
            && ((dir == platform::PREFIX && extra.contains(&dir))
                || matches!(
                    dir,
                    "/etc/sudoers.d" | "/usr/libexec" | "/usr/share/sudo-secretspec"
                ));
        if optional
            && fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        if !is_real_dir(path) {
            return Err(InstallError::Denied(format!(
                "unsafe protected directory {dir}"
            )));
        }
        if !is_root_only_dir(path) {
            return Err(InstallError::Denied(format!(
                "unsafe protected directory metadata {dir}"
            )));
        }
    }
    Ok(())
}

/// Recognize a direct include without mistaking a comment or a similarly named
/// directory for an active sudoers directive. More elaborate include chains are
/// left to visudo; an unrecognized layout produces a warning, never an edit to
/// the host's main sudoers file.
fn sudoers_includes_dropins(text: &str) -> bool {
    text.lines().any(|line| {
        let mut fields = line.split_whitespace();
        if !matches!(fields.next(), Some("@includedir" | "#includedir")) {
            return false;
        }
        let Some(path) = fields.next() else {
            return false;
        };
        let path = path
            .strip_prefix('"')
            .and_then(|p| p.strip_suffix('"'))
            .unwrap_or(path);
        if path.trim_end_matches('/') != "/etc/sudoers.d" {
            return false;
        }
        fields.next().is_none_or(|tail| tail.starts_with('#'))
    })
}

fn linux_install_prerequisites() -> Result<(), InstallError> {
    for path in [platform::SUDO, platform::visudo_path(platform::Host::Linux)] {
        if !fs::metadata(path).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0) {
            return Err(InstallError::Denied(format!(
                "Linux install requires {path}; install the sudo package before retrying"
            )));
        }
    }
    let version = Command::new(platform::SUDO).arg("--version").output()?;
    let flavor = sudo_flavor(&String::from_utf8_lossy(&version.stdout))?;
    // sudo-rs reads /etc/sudoers-rs in place of /etc/sudoers when it exists.
    let policy = if flavor == SudoFlavor::SudoRs && Path::new("/etc/sudoers-rs").exists() {
        "/etc/sudoers-rs"
    } else {
        "/etc/sudoers"
    };
    let main = fs::read_to_string(policy)?;
    if !sudoers_includes_dropins(&main) {
        eprintln!(
            "warning: {policy} has no recognized direct include of /etc/sudoers.d.\n\
            warning: confirm it includes `@includedir /etc/sudoers.d` (possibly through another file)\n\
            warning: using visudo before relying on the installed policy."
        );
    }
    Ok(())
}

/// Which sudo implementation will read the installed policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SudoFlavor {
    /// The C implementation from sudo.ws.
    Classic,
    /// sudo-rs, at [`MIN_SUDO_RS`] or newer.
    SudoRs,
}

/// The oldest sudo-rs that reads the whole installed policy: earlier releases
/// reject `umask` in `Defaults` or the trailing `*` in a command's arguments.
const MIN_SUDO_RS: (u32, u32, u32) = (0, 2, 13);

/// Identify sudo from its `--version` output, refusing anything the policy has
/// not been written for. Distribution suffixes after `X.Y.Z` are ignored.
fn sudo_flavor(version_output: &str) -> Result<SudoFlavor, InstallError> {
    let first = version_output.lines().next().unwrap_or_default().trim();
    if first.starts_with("Sudo version ") {
        return Ok(SudoFlavor::Classic);
    }
    let (major, minor, patch) = MIN_SUDO_RS;
    let Some(rest) = first.strip_prefix("sudo-rs ") else {
        return Err(InstallError::Denied(format!(
            "cannot identify {} from its version output {first:?}; \
             install needs sudo or sudo-rs {major}.{minor}.{patch} or newer",
            platform::SUDO
        )));
    };
    let release = rest
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .next()
        .unwrap_or_default();
    let parts: Vec<Option<u32>> = release.split('.').map(|part| part.parse().ok()).collect();
    match parts[..] {
        [Some(a), Some(b), Some(c)] if (a, b, c) >= MIN_SUDO_RS => Ok(SudoFlavor::SudoRs),
        _ => Err(InstallError::Denied(format!(
            "{first} cannot read the installed sudo policy; use sudo-rs \
             {major}.{minor}.{patch} or newer, or select the classic sudo"
        ))),
    }
}

/// Match config validation: a vault is exactly one child of the protected
/// parent, so neither traversal nor a nested directory can widen the boundary.
fn validate_vault_realpath(vault: &Path, parent: &Path) -> Result<(), InstallError> {
    if vault.parent() != Some(parent) || vault.file_name().is_none() {
        return Err(InstallError::Denied(format!(
            "vault must resolve to one direct child of {}",
            parent.display()
        )));
    }
    Ok(())
}

fn config_toml(req: &InstallRequest, vault_real: &Path) -> String {
    let mut out = format!(
        "engine = \"{prefix}/libexec/sudo-secretspec\"\n\
         audit_helper = \"{prefix}/libexec/sudo-secretspec\"\n\
         vault = \"{vault}\"\n\
         vault_realpath = \"{vault_real}\"\n\
         service_user = \"{user}\"\n\
         service_group = \"{group}\"\n\
         profile = \"{profile}\"\n\
         version = \"{version}\"\n\
         upgrade_contract = {contract}\n\
         adopted_vault = {adopted}\n",
        prefix = PREFIX,
        vault = req.vault.display(),
        vault_real = vault_real.display(),
        user = req.service_user,
        group = req.service_group,
        profile = req.profile,
        version = VERSION,
        contract = crate::upgrade::CONTRACT,
        adopted = req.adopt_existing,
    );
    if req.declarations.is_some() {
        out.push_str(&format!(
            "declarations = \"{PREFIX}/share/sudo-secretspec/secretspec.toml\"\n"
        ));
    }
    out
}

/// Files the installer copies from the distribution media.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Media {
    broker: PathBuf,
    guidance: PathBuf,
    retired: PathBuf,
}

/// Root of the distribution media this install copies from.
///
/// Inferred from `current_exe()`: the package manager runs
/// `<keg>/libexec/sudo-secretspec`, so the keg root is two levels up. An
/// explicit [`InstallRequest::source_root`] overrides the inference, which is
/// what makes the media checks testable without a real keg.
fn resolve_source_root(explicit: Option<&Path>) -> Result<PathBuf, InstallError> {
    if let Some(root) = explicit {
        return Ok(root.to_path_buf());
    }
    let self_exe = std::env::current_exe()
        .map_err(|e| InstallError::Denied(format!("cannot resolve current exe: {e}")))?;
    // Point installed-client invocations at the installed boundary
    // so resolve_media catches a self-install instead of reporting missing media.
    if same_file(
        &self_exe,
        Path::new(platform::client_path(platform::host())),
    ) {
        return Ok(PathBuf::from(PREFIX));
    }
    self_exe
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| InstallError::Denied("current exe is not nested in libexec".into()))
}

/// True when both paths exist and name the same file.
///
/// Compared by `(dev, ino)` rather than by canonicalized path so that a hard
/// link — which canonicalization cannot see through — counts as the same file.
fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// Resolve the media layout under `source_root`, refusing to install from the
/// installed boundary itself.
///
/// `<PREFIX>` is shaped exactly like the distribution media — install puts a
/// `libexec/sudo-secretspec` and a `share/sudo-secretspec` there — so the
/// destination is always a structurally *valid* source. Running the installed
/// client's own `install` therefore infers `source_root = <PREFIX>`, copies
/// every artifact onto itself, rewrites the rollback snapshot and exits 0
/// having upgraded nothing. Nothing is malformed at any step, so no other check
/// can fail; only comparing source against destination sees it.
///
/// `main`'s allowlist already refuses lifecycle through the *broker* path on
/// the same principle — the installed copy must not be the installer. This is
/// that rule applied to the installed *client* path, which reaches
/// `install` because `invoked_as_privileged_broker` is false for it by
/// construction.
///
/// A destination that does not exist yet is a first install and cannot be
/// self-sourced.
fn resolve_media(source_root: &Path, broker_dst: &Path) -> Result<Media, InstallError> {
    resolve_media_for_host(platform::host(), source_root, broker_dst)
}

fn resolve_media_for_host(
    host: platform::Host,
    source_root: &Path,
    broker_dst: &Path,
) -> Result<Media, InstallError> {
    let media = Media {
        broker: source_root.join("libexec/sudo-secretspec"),
        guidance: source_root.join("share/sudo-secretspec/AI-GUIDANCE.md"),
        retired: source_root.join("share/sudo-secretspec/sudo-secretspec-retired.toml"),
    };

    if same_file(&media.broker, broker_dst) {
        let recovery = if host == platform::Host::MacOs {
            "Run install from the copy your package manager ships, which is kept off PATH so \
             it cannot shadow the installed client:\n  \
             $(brew --prefix)/opt/sudo-secretspec/libexec/sudo-secretspec install"
        } else {
            "Run install from the extracted release artifact:\n  \
             ./libexec/sudo-secretspec install --declarations /absolute/path/to/secretspec.toml"
        };
        return Err(InstallError::Denied(format!(
            "refusing to install from the installed boundary itself ({}).\n\
             This would copy every artifact onto itself and report success while upgrading \
             nothing.\n\
             {recovery}",
            media.broker.display()
        )));
    }

    for path in [&media.broker, &media.guidance, &media.retired] {
        if !path.is_file() {
            return Err(InstallError::Denied(format!(
                "source media is incomplete: {} is missing",
                path.display()
            )));
        }
    }
    Ok(media)
}

/// Resolve and validate the source media without needing root, so a doomed
/// install can be refused *before* it asks the operator to authenticate.
///
/// [`run`] performs the same checks again as root, and that copy is the
/// authoritative one — this is not a security boundary and must not be treated
/// as one. It exists because being told "this would upgrade nothing" is only
/// useful before a Touch ID prompt, not after it. It also means the refusal is
/// reachable with no authentication at all, so the behaviour can be exercised
/// unattended rather than only by an operator standing at the machine.
pub fn preflight_media(source_root: Option<&Path>) -> Result<(), InstallError> {
    resolve_media(
        &resolve_source_root(source_root)?,
        &PathBuf::from(PREFIX).join("libexec/sudo-secretspec"),
    )
    .map(|_| ())
}

/// Version recorded by the installer that last wrote `config_dst`.
///
/// `None` when no boundary is installed yet, or when it was installed before
/// the version stamp existed. Read from the root-owned config rather than by
/// running the outgoing binary: `install` is already root here, and executing
/// the very binary it is about to replace to ask what it is would be a needless
/// exec of soon-to-be-stale code.
fn installed_version(config_dst: &Path) -> Option<String> {
    let content = fs::read_to_string(config_dst).ok()?;
    crate::config::Config::parse(&content).ok()?.version
}

/// How this install moves the boundary's version, for the operator-facing line.
///
/// The success message used to say only "installed sudo-secretspec", which is
/// true of a no-op as much as of a real upgrade — so confirming that an upgrade
/// had happened meant separately running `--version`, and not doing so is how a
/// silent no-op went unnoticed.
fn version_transition(previous: Option<&str>) -> String {
    match previous {
        Some(old) if old == VERSION => format!("{VERSION} (reinstalled, unchanged)"),
        Some(old) => format!("{old} -> {VERSION}"),
        None => VERSION.to_string(),
    }
}

/// The mediated broker verbs granted NOPASSWD with further arguments allowed.
///
/// Each line ends in ` *` rather than ` --*`: sudo-rs accepts `*` only as a
/// whole final argument. `broker::check_argv_shape` refuses what ` --*` kept
/// out, an invocation whose first argument after the verb is not a long option.
///
/// `source-restore-force` and `source-destroy` are deliberately absent: with no
/// line they fall through to the operator's ordinary password-prompted sudo,
/// which is what makes them "authenticated" operations (see `main.rs`'s
/// `lifecycle_restore` and `lifecycle_destroy`). `audit-verify` is not here
/// either — it is granted below without a wildcard, since it takes no
/// argument of its own.
pub const BROKER_VERBS: &[&str] = &[
    "source-add",
    "source-set",
    "source-delete",
    "source-undeclare",
    "source-get",
    "source-check",
    "source-export",
    "source-template-check",
    "source-schema",
    "source-export-declarations",
    "source-restore",
];

/// The operator's NOPASSWD grant lines for the mediated broker operations, for
/// one broker path. `audit-verify` has two exact grants: the current release
/// argument and the legacy spelling, which the broker accepts only to print
/// the upgrade diagnostic.
fn operator_grant_lines(operator: &str, service_user: &str, broker: &str) -> String {
    grant_lines(operator, service_user, broker, "")
}

/// Additional grants for one pool, with an exact selector before other flags.
/// The common Defaults and the default service account's rules remain separate.
pub fn named_pool_grants(operator: &str, service_user: &str, pool: &str) -> Result<String, String> {
    check_linux_principals(operator, service_user)?;
    if operator == service_user
        || pool == "default"
        || !crate::config::valid_manifest_selector(pool)
    {
        return Err(
            "named pool grants need a distinct service account and a plain, non-default pool name"
                .into(),
        );
    }
    Ok(grant_lines(
        operator,
        service_user,
        platform::BROKER_PATH,
        &format!(" --pool {pool}"),
    ))
}

fn grant_lines(operator: &str, service_user: &str, broker: &str, selector: &str) -> String {
    let mut lines = String::new();
    for verb in BROKER_VERBS {
        lines.push_str(&format!(
            "{operator} ALL=({service_user}) NOPASSWD: {broker} __broker {verb}{selector} *\n"
        ));
    }
    lines.push_str(&format!(
        "{operator} ALL=({service_user}) NOPASSWD: {broker} __broker audit-verify{selector} {} {VERSION}\n",
        version_pair::CLIENT_VERSION_OPTION,
    ));
    lines.push_str(&format!(
        "{operator} ALL=({service_user}) NOPASSWD: {broker} __broker audit-verify{selector}\n",
    ));
    lines
}

/// Explicitly require authentication for this command even on hosts where an
/// earlier general-purpose sudoers rule grants the operator NOPASSWD.
fn amendment_grant(operator: &str, host: platform::Host) -> String {
    let client = platform::client_path(host);
    format!("{operator} ALL=(root) PASSWD: {client} amend-declarations *\n")
}

/// Sudoers policy for the operator.
///
/// The grant is deliberately per-subcommand. A blanket `sudo-secretspec *`
/// would also cover `install` and `rollback` — the same binary serves as both
/// client and broker — which would let any caller running as the operator
/// reconfigure or restore the boundary with no interactive authentication.
/// Boundary lifecycle must stay behind Touch ID via the public client, so only
/// the mediated broker operations and the read-only doctor are NOPASSWD here.
/// `main` enforces the same restriction inside the binary, because sudoers
/// argument matching alone is easy to get subtly wrong.
///
/// `timestamp_timeout=0` on the *client* path is what makes "behind Touch ID"
/// mean per-operation. Without it the grant is enforced by sudo's shared
/// timestamp — five minutes by default, and satisfied by any other command:
/// `sudo true` followed by `sudo -n sudo-secretspec install` was observed to
/// run with no authentication at all. The boundary still held, but the
/// interactive-authentication guarantee was borrowed from state this project
/// does not own. Zero also means the time stamp is not *updated*, so running
/// boundary lifecycle cannot pay for some later command either.
///
/// The broker path carries the same setting, so `source-destroy` and
/// `source-restore-force` cannot be paid for by a credential some other command
/// cached. The mediated verbs are NOPASSWD and unaffected.
///
/// The client setting binds to the installed client path only. Running the Homebrew keg's
/// `libexec` bootstrap directly is outside the policy — that path exists for a
/// first install, when there is no policy yet, and `doctor`'s `CLIENT_SHADOWED`
/// check is what keeps it from becoming the everyday entry point.
///
/// `env_keep-="HOME"` and `always_set_home` are what stop the broker inheriting
/// the *caller's* `HOME`. That matters because the engine resolves its
/// user-global config through etcetera's XDG strategy — `$XDG_CONFIG_HOME`,
/// else `$HOME/.config` — and that file's `[audit] path` would aim a root
/// writer at any absolute path the caller chose. `env_reset` alone does not
/// close this: macOS ships `env_keep += "HOME"` in the global `/etc/sudoers`,
/// which wins. Measured on sudo 1.9.17p2 with a throwaway drop-in gating
/// `/usr/bin/printenv`: `env_reset` alone yielded the caller's home, while
/// either flag below yielded `/var/root`. Both are set because which one is
/// load-bearing depends on a platform default this project does not own; the
/// broker also pins `HOME` in-process (`broker::purge_ambient_env`), so the
/// guarantee does not rest on the policy alone.
///
/// `source-restore *` is deliberately narrower than the wildcard reads: it
/// grants NOPASSWD only for the plain `source-restore` verb, never for
/// `source-restore-force`. That second verb has no line here at all, so it
/// falls through to the operator's ordinary interactive sudo (Touch ID),
/// exactly like `install`/`uninstall` do. The client sends `--all` restores
/// through `source-restore-force` for the same reason it sends `--force`
/// ones there: sudoers argument matching is a wildcard, so a NOPASSWD grant on
/// `source-restore *` would also match `source-restore --all`, making a
/// mass, unattended restore of the whole vault indistinguishable — to
/// sudoers — from the single-name, forward-safe restore the NOPASSWD grant
/// exists for. See `main.rs`'s `lifecycle_restore`.
pub fn sudoers_text(operator: &str, service_user: &str) -> String {
    let broker = format!("{PREFIX}/libexec/sudo-secretspec");
    format!(
        "Defaults!{broker} env_reset,env_keep-=\"HOME\",secure_path={secure_path},umask=0077,always_set_home,timestamp_timeout=0\n\
         Defaults!{PREFIX}/bin/sudo-secretspec timestamp_timeout=0\n\
         {grants}\
         {operator} ALL=(root) NOPASSWD: {broker} doctor\n\
         {operator} ALL=(root) NOPASSWD: {broker} doctor *\n\
         {amendment}",
        secure_path = platform::secure_path(platform::Host::MacOs),
        grants = operator_grant_lines(operator, service_user, &broker),
        operator = operator,
        amendment = amendment_grant(operator, platform::Host::MacOs),
    )
}

/// Whether a name is acceptable as the grantee of a Linux NOPASSWD sudoers
/// line (the operator) or as the service user the broker runs as.
///
/// Same grammar as `config.rs::valid_service_identity` on Linux (a-z/`_` first,
/// then a-z/0-9/`_`/`-`, at most 31 chars), plus the sudoers principal cases
/// that helper does not cover: `ALL` is a sudoers keyword that grants every
/// account, and `root` is the superuser — neither may name the grantee of a
/// NOPASSWD line. The operator and service user are formatted verbatim into the
/// sudoers text (`operator_grant_lines`), so a config author who writes a group
/// (`%wheel`), a uid (`#1000`), a comma list, or a newline-injected rule would
/// emit a policy that `visudo -c` happily accepts; refuse them here so the IFD
/// build fails instead of silently widening the grant.
fn linux_identity_valid(value: &str) -> bool {
    if value == "ALL" || value == "root" || value.is_empty() || value.len() > 31 {
        return false;
    }
    value.bytes().enumerate().all(|(index, byte)| match byte {
        b'a'..=b'z' | b'_' => true,
        b'0'..=b'9' | b'-' => index > 0,
        _ => false,
    })
}

/// Sudoers policy for the declared NixOS boundary.
///
/// The broker is [`platform::BROKER_PATH`], the store path baked in at compile
/// time by the flake's package. There is no imperative installer and no public
/// client path to bind `timestamp_timeout=0` to, and `doctor` refuses on NixOS
/// (`platform::lifecycle_refusal`), so granting it would name a command that
/// cannot run.
///
/// Printed by the hidden `print-sudoers` subcommand and embedded by the NixOS
/// module via import-from-derivation, so the module's sudoers text and the
/// binary's own view of the broker path can never drift apart. It never
/// consults the running system: the IFD runs in a build sandbox that has no
/// `/run/current-system`.
pub fn nixos_sudoers_text(operator: &str, service_user: &str) -> Result<String, String> {
    check_linux_principals(operator, service_user)?;
    Ok(format!(
        "Defaults!{broker} env_reset,env_keep-=\"HOME\",secure_path={secure_path},umask=0077,always_set_home,timestamp_timeout=0\n\
         {grants}",
        broker = platform::BROKER_PATH,
        secure_path = platform::secure_path(platform::Host::NixOs),
        grants = operator_grant_lines(operator, service_user, platform::BROKER_PATH),
    ))
}

/// Sudoers policy for an ordinary (non-NixOS) Linux, written by the imperative
/// installer.
///
/// Same shape as the macOS policy minus the `doctor` grants: the broker at
/// [`platform::DEFAULT_BROKER_PATH`] is NOPASSWD only for the mediated broker
/// verbs, the public client at `platform::client_path(Host::Linux)` carries
/// `timestamp_timeout=0` so `install`/`uninstall`/`rollback`/`doctor` always
/// ask for the operator's password, and `secure_path` names `/usr/bin` and the
/// client directory. Nothing is granted for `install`, `uninstall`, `rollback`
/// or `doctor`. The amendment has an explicit PASSWD rule for the operator.
pub fn linux_sudoers_text(operator: &str, service_user: &str) -> Result<String, String> {
    check_linux_principals(operator, service_user)?;
    let broker = platform::DEFAULT_BROKER_PATH;
    Ok(format!(
        "Defaults!{broker} env_reset,env_keep-=\"HOME\",secure_path={secure_path},umask=0077,always_set_home,timestamp_timeout=0\n\
         Defaults!{client} timestamp_timeout=0\n\
         {grants}{amendment}",
        secure_path = platform::secure_path(platform::Host::Linux),
        client = platform::client_path(platform::Host::Linux),
        grants = operator_grant_lines(operator, service_user, broker),
        amendment = amendment_grant(operator, platform::Host::Linux),
    ))
}

fn check_linux_principals(operator: &str, service_user: &str) -> Result<(), String> {
    if !linux_identity_valid(operator) {
        return Err(format!(
            "refusing to emit sudoers: operator {operator:?} is not a valid sudoers principal"
        ));
    }
    if !linux_identity_valid(service_user) {
        return Err(format!(
            "refusing to emit sudoers: service user {service_user:?} is not a valid identity"
        ));
    }
    Ok(())
}

/// The policy the hidden `print-sudoers` subcommand emits: the declared
/// boundary's policy for this build. On Linux that is the NixOS module's, never
/// the imperative installer's (see [`nixos_sudoers_text`]).
pub fn sudoers_text_for_platform(operator: &str, service_user: &str) -> Result<String, String> {
    if platform::IS_MACOS {
        Ok(sudoers_text(operator, service_user))
    } else {
        nixos_sudoers_text(operator, service_user)
    }
}

/// The policy the imperative installer writes on `host`.
pub fn sudoers_text_for_host(
    host: platform::Host,
    operator: &str,
    service_user: &str,
) -> Result<String, String> {
    match host {
        platform::Host::MacOs => Ok(sudoers_text(operator, service_user)),
        platform::Host::Linux => linux_sudoers_text(operator, service_user),
        platform::Host::NixOs => Err("NixOS has no imperative installer".into()),
    }
}

/// Run the installer. Returns Ok(()) on success.
pub fn run(req: InstallRequest) -> Result<(), InstallError> {
    run_for_host(platform::host(), req)
}

fn read_install_manifest(path: &Path, label: &str) -> Result<String, InstallError> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(InstallError::Denied(format!(
            "{label} must be a regular file"
        )));
    }
    let mut manifest = String::new();
    file.read_to_string(&mut manifest)?;
    let document = manifest
        .parse::<toml::Table>()
        .map_err(|_| InstallError::Denied(format!("{label} must be valid TOML")))?;
    let revision = document
        .get("project")
        .and_then(|project| project.get("revision"))
        .and_then(toml::Value::as_str);
    if revision != Some("1.0") {
        return Err(InstallError::Denied(format!(
            "{label} must contain revision = \"1.0\" in [project]"
        )));
    }
    Ok(manifest)
}

fn run_for_host(host: platform::Host, mut req: InstallRequest) -> Result<(), InstallError> {
    if let Some(message) = platform::lifecycle_refusal_for(host, platform::BROKER_PATH, "install") {
        return Err(InstallError::Denied(message));
    }
    require_root(host)?;
    let read_declarations = |req: &InstallRequest| {
        req.declarations
            .as_deref()
            .map(|path| read_install_manifest(path, "declarations"))
            .transpose()
    };
    let mut declarations = if req.upgrade_guard {
        None
    } else {
        read_declarations(&req)?
    };
    let _installation_guard = if req.dry_run {
        None
    } else {
        Some(crate::declarations::installation_lock()?)
    };
    let declaration_guard = crate::declarations::lifecycle_vault_guard()?;
    crate::config::require_single_pool_installation()
        .map_err(|e| InstallError::Denied(e.to_string()))?;
    if req.upgrade_guard {
        crate::config::protect_shared_path(Path::new(CONFIG_PATH))
            .map_err(|error| InstallError::Denied(error.to_string()))?;
        let config = validate_upgrade_boundary(Path::new(CONFIG_PATH))?;
        crate::config::protect_shared_path(Path::new(SUDOERS_PATH))
            .map_err(|error| InstallError::Denied(error.to_string()))?;
        let policy = fs::read_to_string(SUDOERS_PATH)?;
        let recorded_release = config.version.as_deref().ok_or_else(|| {
            InstallError::Denied("cannot verify the release of the installed boundary".into())
        })?;
        req.operator = recorded_upgrade_operator(
            host,
            &policy,
            &config.service_user,
            platform::BROKER_PATH,
            recorded_release,
        )?
        .into();
        bind_upgrade_request(&mut req, config)?;
        if declaration_guard.is_none() {
            return Err(InstallError::Denied(
                "cannot lock the installed vault for upgrade".into(),
            ));
        }
        declarations = read_declarations(&req)?;
    }
    if host == platform::Host::Linux {
        linux_install_prerequisites()?;
    }
    let policy = sudoers_text_for_host(host, &req.operator, &req.service_user)
        .map_err(InstallError::Denied)?;
    let initial_vault_real = if req.vault.exists() || req.vault.is_symlink() {
        resolve_path(&req.vault)
    } else if let (Some(parent), Some(name)) = (req.vault.parent(), req.vault.file_name()) {
        resolve_path(parent).join(name)
    } else {
        req.vault.clone()
    };
    validate_vault_realpath(&initial_vault_real, Path::new(platform::VAULT_REAL_PARENT))?;
    crate::config::Config::parse(&config_toml(&req, &initial_vault_real))
        .map_err(|e| InstallError::Denied(e.to_string()))?;
    validate_protected_ancestors(host)?;

    // Resolve and validate the source media before the dry-run return, not
    // after it. These checks used to sit ~110 lines further down, past this
    // early exit, which left `--dry-run` — the one command reached for to
    // pre-flight an install — structurally unable to report the most likely
    // thing to be wrong with one.
    let client_dst = PathBuf::from(platform::client_path(host));
    let broker_dst = PathBuf::from(PREFIX).join("libexec/sudo-secretspec");
    let media = resolve_media_for_host(
        host,
        &resolve_source_root(req.source_root.as_deref())?,
        &broker_dst,
    )?;
    let previous_version = installed_version(Path::new(CONFIG_PATH));

    if !req.adopt_existing && req.declarations.is_none() {
        return Err(InstallError::Denied(
            "a declarations file is required for a fresh install".into(),
        ));
    }

    // Refuse a fresh install onto an existing boundary, on the LIVE path as well
    // as the rehearsal. This guard used to sit inside the `req.dry_run` block
    // below, so `--dry-run` refused exactly what the real run went on to do: the
    // fresh-install branch at the end of this function truncates the vault's
    // `.env` with `File::create`, destroying every stored secret value. A
    // pre-flight that refuses what the live command performs is worse than no
    // pre-flight, because it is read as permission to proceed.
    if !req.adopt_existing
        && (Path::new(&req.vault).exists()
            || Command::new("/usr/bin/id")
                .arg(&req.service_user)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            || service_group_exists(host, &req.service_group)?)
    {
        return Err(fresh_install_refusal(req.declarations.as_deref()));
    }

    if req.dry_run {
        if req.adopt_existing {
            // Metadata-only validation of existing identity/vault.
            let id_status = Command::new("/usr/bin/id")
                .arg(&req.service_user)
                .status()
                .map_err(|e| InstallError::Denied(e.to_string()))?;
            if !id_status.success() {
                return Err(InstallError::Denied(format!(
                    "adopted user missing: {}",
                    req.service_user
                )));
            }
            if host == platform::Host::MacOs {
                let group_status = Command::new("/usr/bin/dscl")
                    .args([".", "-read", &format!("/Groups/{}", req.service_group)])
                    .status()
                    .map_err(|e| InstallError::Denied(e.to_string()))?;
                if !group_status.success() {
                    return Err(InstallError::Denied(format!(
                        "adopted group missing: {}",
                        req.service_group
                    )));
                }
            }
            if !req.vault.is_dir() || req.vault.is_symlink() {
                return Err(InstallError::Denied(
                    "adopted vault missing or symlinked".into(),
                ));
            }
            // Root-only metadata checks of vault contents (never open
            // values). `secretspec.toml` is required; an adopted vault with
            // no manifest has nothing to adopt. `.env` is optional -- see
            // `validate_adopted_env_if_present`.
            let manifest_path = req.vault.join("secretspec.toml");
            let meta = fs::symlink_metadata(&manifest_path).map_err(|_| {
                InstallError::Denied(format!(
                    "adopted runtime file missing or unreadable: {}",
                    manifest_path.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(InstallError::Denied(format!(
                    "adopted runtime file missing or symlinked: {}",
                    manifest_path.display()
                )));
            }
            read_install_manifest(&manifest_path, "adopted runtime manifest")?;
            validate_adopted_env_if_present(&req.vault)?;
            let vault_real = resolve_path(&req.vault);
            validate_vault_realpath(&vault_real, Path::new(platform::VAULT_REAL_PARENT))?;
            if host == platform::Host::Linux {
                let gid = ensure_service_group(host, &req.service_group, false)?;
                ensure_service_user(
                    host,
                    &req.service_user,
                    &req.service_group,
                    gid,
                    &req.vault,
                    false,
                )?;
                validate_adopted_vault(host, &req.vault, &req.service_user, gid)?;
            }
        }
        println!(
            "would install sudo-secretspec {}",
            version_transition(previous_version.as_deref())
        );
        println!("source={}", media.broker.display());
        println!("operator={}", req.operator);
        println!("service={}:{}", req.service_user, req.service_group);
        println!("vault={}", req.vault.display());
        println!("prefix={PREFIX}");
        println!("adopt_existing={}", u8::from(req.adopt_existing));
        return Ok(());
    }

    if req.adopt_existing {
        let manifest = req.vault.join("secretspec.toml");
        if !manifest.is_file() || manifest.is_symlink() {
            return Err(InstallError::Denied(format!(
                "adopted runtime file missing or symlinked: {}",
                manifest.display()
            )));
        }
        read_install_manifest(&manifest, "adopted runtime manifest")?;
        validate_adopted_env_if_present(&req.vault)?;
    }

    // Create or adopt service identity.
    let gid = ensure_service_group(host, &req.service_group, !req.adopt_existing)?;
    ensure_service_user(
        host,
        &req.service_user,
        &req.service_group,
        gid,
        &req.vault,
        !req.adopt_existing,
    )?;

    // Vault.
    let mut created_vault = false;
    if !req.vault.exists() {
        if req.adopt_existing {
            return Err(InstallError::Denied("adopted vault missing".into()));
        }
        fs::create_dir_all(&req.vault)?;
        created_vault = true;
    }
    if req.vault.is_symlink() {
        return Err(InstallError::Denied("vault must not be a symlink".into()));
    }
    if req.adopt_existing {
        // Never rewrite ownership of an adopted vault; only verify metadata.
        let meta = fs::metadata(&req.vault)?;
        if (meta.permissions().mode() & 0o777) != 0o700 {
            return Err(InstallError::Denied(
                "adopted vault must be mode 0700".into(),
            ));
        }
    } else {
        set_owner(
            host,
            &req.vault,
            &format!("{}:{}", req.service_user, req.service_group),
        )?;
        let mut perms = fs::metadata(&req.vault)?.permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&req.vault, perms)?;
    }

    let vault_real = resolve_path(&req.vault);
    validate_vault_realpath(&vault_real, Path::new(platform::VAULT_REAL_PARENT))?;
    if req.adopt_existing {
        validate_adopted_vault(host, &req.vault, &req.service_user, gid)?;
    }

    // Source media resolved and validated above, before the dry-run return.
    let share = PathBuf::from(PREFIX).join("share/sudo-secretspec");
    let declarations_dst = share.join("secretspec.toml");
    let retired_dst = share.join("sudo-secretspec-retired.toml");
    let guidance_dst = share.join("AI-GUIDANCE.md");
    let manifest_dst = share.join("MANIFEST.sha256");
    let config_dst = PathBuf::from(CONFIG_PATH);
    let sudoers_dst = PathBuf::from(SUDOERS_PATH);

    // `is_protected_dir`'s contract is that the installer requires it of every
    // directory it writes into, but `validate_protected_ancestors` covered only
    // the shared roots — not `<prefix>/{bin,libexec,etc,share}`, which is where
    // the NOPASSWD broker binary itself lands. A machine carrying a legacy
    // Intel-Homebrew `chown -R` of the prefix would hand an unprivileged user
    // write access to the path root then executes.
    //
    // Create first, then validate: on a first install these may not exist yet.
    // The nested `share/sudo-secretspec` is created by the same loop for the
    // same reason — it holds the manifest `rollback` verifies against.
    if host == platform::Host::MacOs {
        for dir in ["bin", "libexec", "etc", "share"] {
            prepare_install_dir(&PathBuf::from(PREFIX).join(dir))?;
        }
    } else {
        for dir in platform::LINUX_INSTALL_DIRS {
            prepare_install_dir(Path::new(dir))?;
        }
    }
    prepare_install_dir(&share)?;
    let _incoming_guard =
        crate::declarations::incoming_vault_guard(&vault_real, declaration_guard.as_ref())?;

    // Preserve the outgoing artifacts before anything is overwritten, so the
    // snapshot this install reports is actually restorable.
    let stamp = chrono_like_stamp();
    let libexec = PathBuf::from(PREFIX).join("libexec");
    let rollback = libexec.join(format!("{SNAPSHOT_PREFIX}{stamp}"));
    let captured = capture_snapshot(host, &rollback)?;

    let owner = |path: &Path| artifact_owner(host, path, &req.service_user, &req.service_group);
    let service_owner = format!("{}:{}", req.service_user, req.service_group);

    install_file(
        host,
        &media.broker,
        &client_dst,
        require_mode(&client_dst)?,
        &owner(&client_dst),
    )?;
    install_file(
        host,
        &media.broker,
        &broker_dst,
        require_mode(&broker_dst)?,
        &owner(&broker_dst),
    )?;
    let client_version = version_pair::installed_version(&client_dst);
    let broker_version = version_pair::installed_version(&broker_dst);
    if client_version.as_deref() != Some(VERSION) || broker_version.as_deref() != Some(VERSION) {
        return Err(InstallError::Denied(format!(
            "could not verify the installed release {VERSION}: client version {}, broker version {}; install both halves from the same release",
            client_version.as_deref().unwrap_or("unavailable"),
            broker_version.as_deref().unwrap_or("unavailable"),
        )));
    }
    if let Some(declarations) = &declarations {
        write_bytes(
            host,
            &declarations_dst,
            declarations.as_bytes(),
            require_mode(&declarations_dst)?,
            &owner(&declarations_dst),
        )?;
    }
    install_file(
        host,
        &media.retired,
        &retired_dst,
        require_mode(&retired_dst)?,
        &owner(&retired_dst),
    )?;
    install_file(
        host,
        &media.guidance,
        &guidance_dst,
        require_mode(&guidance_dst)?,
        &owner(&guidance_dst),
    )?;
    write_bytes(
        host,
        &config_dst,
        config_toml(&req, &vault_real).as_bytes(),
        require_mode(&config_dst)?,
        &owner(&config_dst),
    )?;
    // Validated before it can take effect, and rolled back if the combined
    // configuration is rejected — a broken sudoers.d file would leave the
    // operator unable to elevate at all.
    install_sudoers(host, &sudoers_dst, &policy, require_mode(&sudoers_dst)?)?;

    // Release manifest of installed artifacts.
    let mut manifest = String::new();
    let mut artifacts = vec![
        &client_dst,
        &broker_dst,
        &retired_dst,
        &guidance_dst,
        &config_dst,
        &sudoers_dst,
    ];
    if req.declarations.is_some() {
        artifacts.push(&declarations_dst);
    }
    for path in artifacts {
        manifest.push_str(&format!("{}  {}\n", sha256_file(path)?, path.display()));
    }
    write_bytes(
        host,
        &manifest_dst,
        manifest.as_bytes(),
        require_mode(&manifest_dst)?,
        &owner(&manifest_dst),
    )?;

    // Runtime files for fresh install only.
    if !req.adopt_existing {
        let (manifest_rt, env_rt) = create_fresh_runtime_files(&req.vault, &declarations_dst)?;
        for path in [&manifest_rt, &env_rt] {
            let mut p = fs::metadata(path)?.permissions();
            p.set_mode(0o600);
            fs::set_permissions(path, p)?;
            set_owner(host, path, &service_owner)?;
        }
    } else {
        let manifest_path = req.vault.join("secretspec.toml");
        if !manifest_path.is_file() || manifest_path.is_symlink() {
            return Err(InstallError::Denied(format!(
                "adopted runtime file missing or symlinked: {}",
                manifest_path.display()
            )));
        }
        validate_adopted_env_if_present(&req.vault)?;
        // Bytes only; no values are opened. Install runs as root, so the 0600
        // service-owned manifest is readable.
        if let (Ok(adopted), Ok(shipped)) = (fs::read(&manifest_path), fs::read(&declarations_dst))
            && let Some(warning) = adopted_manifest_drift_warning(&adopted, &shipped)
        {
            eprintln!("{warning}");
        }
    }

    // Hygiene, after the install itself has succeeded: every install captures
    // a snapshot, and a first install captures an empty one that can never be
    // restored from. Unbounded, they accumulate for the life of the host.
    let pruned = prune_snapshots(&libexec, SNAPSHOT_KEEP);

    println!(
        "installed sudo-secretspec {}",
        version_transition(previous_version.as_deref())
    );
    println!("client_version={VERSION} broker_version={VERSION}");
    println!("source={}", media.broker.display());
    println!("config={}", config_dst.display());
    println!("vault={}", req.vault.display());
    if captured == 0 {
        // Pruned just above; naming it would point at a directory that is gone.
        println!("rollback_snapshot=none");
    } else {
        println!("rollback_snapshot={}", rollback.display());
    }
    println!("rollback_artifacts={captured}");
    println!("pruned_snapshots={pruned}");
    if created_vault {
        println!("created_vault=1");
    }
    Ok(())
}

/// How [`detect_existing_vault`] arrived at the store it names.
///
/// This is a trust boundary, not bookkeeping. An installed boundary naming its
/// own vault is a fact the host recorded about itself; a path scan is a guess
/// that happens to be right most of the time. `install` treats only the first
/// as sufficient grounds to adopt without being told to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultOrigin {
    /// Named by the installed root-owned config: the boundary vouching for the
    /// vault it already serves from. Reinstalling over this is an upgrade.
    InstalledConfig,
    /// Guessed by scanning well-known paths, with nothing installed to confirm
    /// it. May name [`LEGACY_VAULT`], which migration leaves on disk on purpose.
    PathScan,
}

/// A store `install` could adopt, and the evidence for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingVault {
    pub vault: PathBuf,
    pub service_user: String,
    pub service_group: String,
    pub origin: VaultOrigin,
    /// Manifest profile the installed boundary resolves from, when the
    /// boundary itself recorded one. An upgrade must not silently reset this
    /// to `default` — the profile is part of what the boundary serves.
    pub profile: Option<String>,
    /// Declarations file the installed boundary compares against, when its
    /// config names one. An upgrade must not silently detach the tracked
    /// template; explicit `--declarations` still wins.
    pub declarations: Option<PathBuf>,
}

/// Refusal for a fresh install onto a boundary that already exists.
///
/// Split out of [`run`] so the wording is reachable from a test: the guard
/// itself only fires as root against a populated `/var/db`, which is exactly
/// the situation no test can set up, and the last thing hidden behind that
/// unreachability truncated a vault.
///
/// It names the command that works rather than only the flag that is missing.
/// The failure mode this guard invites is a script or an operator "fixing" the
/// refusal by removing the obstacle -- deleting the vault so that a fresh
/// install succeeds.
fn fresh_install_refusal(declarations: Option<&Path>) -> InstallError {
    let decl_arg = match declarations {
        Some(d) => format!(" --declarations {}", d.display()),
        None => "".into(),
    };
    InstallError::Denied(format!(
        "refusing to install over existing service identity/vault\n\
         \n\
         The service identity or vault path already exists. A fresh install\n\
         would destroy any stored secrets. If you intend to take over an\n\
         existing installation, use `--adopt-existing`:\n\
         \n\
         sudo-secretspec install{} --adopt-existing",
        decl_arg
    ))
}

/// Whether `install` adopts a detected vault without `--adopt-existing`.
///
/// Lives here, named and tested, rather than as a comparison inline in the
/// binary's `run_install`: the trust rule is the whole point of the
/// distinction, and the last guard that decided something this consequential
/// from inside an unreachable code path truncated a populated vault.
///
/// Only [`VaultOrigin::InstalledConfig`] qualifies. That is the host's own
/// record of the store it serves from, so reinstalling over it is an upgrade.
/// A [`VaultOrigin::PathScan`] answer is a guess whose candidates include the
/// retired [`LEGACY_VAULT`]; binding a new boundary to retired secrets is not
/// something to infer from a directory listing.
pub fn adopts_without_flag(origin: VaultOrigin) -> bool {
    matches!(origin, VaultOrigin::InstalledConfig)
}

/// Vault and service identity an unattended `install` should adopt.
///
/// `config_path` is the installed protected config; `dir_exists` reports whether
/// a path is a real directory (injected so the precedence below is testable
/// without root or a populated `/var/db`).
///
/// An installed boundary is authoritative. It records the vault this host
/// actually serves from, which a directory scan cannot infer: migration leaves
/// the retired [`LEGACY_VAULT`] on disk on purpose, so scanning still finds it
/// long after it stopped being the answer. Preferring the scan is how a routine
/// reinstall silently repoints a migrated boundary back at retired secrets and a
/// retired service identity.
///
/// The returned [`VaultOrigin`] carries that distinction to the caller rather
/// than discarding it. Both answers name a vault; only one of them is the host
/// telling you about itself.
///
/// Unprivileged and read-only. The config is root-owned `0444`, and the
/// privileged side re-validates every value before acting on it, so a config
/// that is missing, unreadable, or invalid falls through to detection rather
/// than failing the install.
pub fn detect_existing_vault(
    config_path: &Path,
    dir_exists: impl Fn(&Path) -> bool,
) -> Option<ExistingVault> {
    if let Some(existing) = installed_identity(config_path, &dir_exists) {
        return Some(existing);
    }

    // Nothing installed yet: name a vault by its path. The canonical vault wins;
    // the wrapper's vault is adoptable only when it is the sole candidate.
    for (vault, user, group) in [
        (DEFAULT_VAULT, DEFAULT_USER, DEFAULT_GROUP),
        (LEGACY_VAULT, LEGACY_USER, LEGACY_GROUP),
    ] {
        let vault = PathBuf::from(vault);
        if dir_exists(&vault) {
            return Some(ExistingVault {
                vault,
                service_user: user.into(),
                service_group: group.into(),
                origin: VaultOrigin::PathScan,
                profile: None,
                declarations: None,
            });
        }
    }
    None
}

fn installed_identity(
    config_path: &Path,
    dir_exists: &impl Fn(&Path) -> bool,
) -> Option<ExistingVault> {
    let content = fs::read_to_string(config_path).ok()?;
    let config = crate::config::Config::parse(&content).ok()?;
    let vault = config.vault().to_path_buf();
    if !dir_exists(&vault) {
        return None;
    }
    Some(ExistingVault {
        vault,
        service_user: config.service_user,
        service_group: config.service_group,
        origin: VaultOrigin::InstalledConfig,
        profile: Some(config.profile),
        declarations: config.declarations,
    })
}

/// Create the vault's runtime files for a fresh install, refusing to overwrite.
///
/// Split out of [`run`] so the refusal is reachable without root: the live
/// install path is what truncated a populated vault, and the destructive call
/// sat in the middle of a function no test can run.
///
/// Create-only-if-missing, independent of `adopt_existing`. [`run`] already
/// refuses a fresh install onto an existing boundary, but these two writes are
/// the ones that actually destroy data, so they refuse on their own rather than
/// trusting a caller further up to have checked. The `File::create` this
/// replaces truncated `.env` to zero bytes, losing every stored secret value.
fn create_fresh_runtime_files(
    vault: &Path,
    declarations: &Path,
) -> Result<(PathBuf, PathBuf), InstallError> {
    let manifest_rt = vault.join("secretspec.toml");
    let env_rt = vault.join(".env");
    for path in [&manifest_rt, &env_rt] {
        if path.symlink_metadata().is_ok() {
            return Err(InstallError::Denied(format!(
                "refusing to overwrite existing runtime file: {}",
                path.display()
            )));
        }
    }
    fs::copy(declarations, &manifest_rt)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&env_rt)?;
    Ok((manifest_rt, env_rt))
}

fn chrono_like_stamp() -> String {
    // UTC-ish timestamp without extra deps.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory shaped like distribution media: `libexec/sudo-secretspec`
    /// plus the two shared assets install copies.
    fn media_root(tmp: &Path) -> PathBuf {
        let root = tmp.to_path_buf();
        fs::create_dir_all(root.join("libexec")).unwrap();
        fs::create_dir_all(root.join("share/sudo-secretspec")).unwrap();
        fs::write(root.join("libexec/sudo-secretspec"), b"broker").unwrap();
        fs::write(root.join("share/sudo-secretspec/AI-GUIDANCE.md"), b"docs").unwrap();
        fs::write(
            root.join("share/sudo-secretspec/sudo-secretspec-retired.toml"),
            b"retired",
        )
        .unwrap();
        root
    }

    #[test]
    fn installing_over_a_populated_vault_leaves_env_byte_identical() {
        // The incident: a plain `install` (no --adopt-existing) over a populated
        // vault truncated `.env` to 0 bytes with `File::create`, destroying every
        // stored secret value. The bytes must survive the refusal untouched.
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&vault).unwrap();
        let declarations = tmp.path().join("secretspec.toml");
        fs::write(&declarations, b"[project]\nname = \"fresh\"\n").unwrap();

        let env_rt = vault.join(".env");
        let secrets = b"DATABASE_URL=postgres://real\nAPI_KEY=sk-live\n";
        fs::write(&env_rt, secrets).unwrap();
        let manifest_rt = vault.join("secretspec.toml");
        fs::write(&manifest_rt, b"[project]\nname = \"installed\"\n").unwrap();

        let err = create_fresh_runtime_files(&vault, &declarations)
            .expect_err("a fresh install over a populated vault must be refused");
        assert!(
            err.to_string()
                .contains("refusing to overwrite existing runtime file"),
            "{err}"
        );

        assert_eq!(
            fs::read(&env_rt).unwrap(),
            secrets,
            ".env must be byte-identical after the refusal"
        );
        assert_eq!(
            fs::read(&manifest_rt).unwrap(),
            b"[project]\nname = \"installed\"\n",
            "the vault's manifest must not be replaced by the distribution copy"
        );
    }

    #[test]
    fn a_dangling_env_symlink_is_refused_rather_than_written_through() {
        // `Path::exists` follows symlinks and reports false for a dangling one,
        // which would let `fs::copy`/`create_new` write through the link to a
        // path outside the vault. The check is on `symlink_metadata`.
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&vault).unwrap();
        let declarations = tmp.path().join("secretspec.toml");
        fs::write(&declarations, b"[project]\nname = \"fresh\"\n").unwrap();

        let target = tmp.path().join("elsewhere/.env");
        std::os::unix::fs::symlink(&target, vault.join(".env")).unwrap();
        assert!(!vault.join(".env").exists(), "precondition: dangling");

        let err = create_fresh_runtime_files(&vault, &declarations)
            .expect_err("a dangling runtime symlink must be refused");
        assert!(
            err.to_string()
                .contains("refusing to overwrite existing runtime file"),
            "{err}"
        );
        assert!(!target.exists(), "nothing may be written through the link");
    }

    #[test]
    fn adopting_a_vault_with_no_env_is_not_refused() {
        // The regression: a vault already migrated to the sqlite-only
        // `secrets.db` store has no `.env` at all, and `install
        // --adopt-existing` must not treat that as a missing runtime file.
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&vault).unwrap();
        fs::write(vault.join("secretspec.toml"), b"[project]\nname = \"v\"\n").unwrap();
        assert!(!vault.join(".env").exists(), "precondition: no .env");

        validate_adopted_env_if_present(&vault).expect(".env absence must not refuse the adoption");
    }

    #[test]
    fn adopting_a_vault_with_a_real_env_is_not_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&vault).unwrap();
        fs::write(vault.join(".env"), b"API_KEY=sk-live\n").unwrap();

        validate_adopted_env_if_present(&vault).expect("a real .env file is fine");
    }

    #[test]
    fn adopting_a_vault_with_an_env_symlink_is_refused() {
        // Present-but-a-symlink must still be refused, dangling or not --
        // `.env` being optional must not weaken the symlink guard.
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&vault).unwrap();
        let target = tmp.path().join("elsewhere/.env");
        std::os::unix::fs::symlink(&target, vault.join(".env")).unwrap();
        assert!(!vault.join(".env").exists(), "precondition: dangling");

        let err = validate_adopted_env_if_present(&vault)
            .expect_err("a symlinked .env must be refused even when dangling");
        assert!(
            err.to_string()
                .contains("adopted runtime file missing or symlinked")
        );
    }

    #[test]
    fn a_fresh_vault_still_gets_both_runtime_files() {
        // The refusal must not cost a real fresh install its runtime files.
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&vault).unwrap();
        let declarations = tmp.path().join("secretspec.toml");
        let body = b"[project]\nname = \"fresh\"\n";
        fs::write(&declarations, body).unwrap();

        let (manifest_rt, env_rt) =
            create_fresh_runtime_files(&vault, &declarations).expect("fresh install must succeed");
        assert_eq!(fs::read(&manifest_rt).unwrap(), body);
        assert_eq!(fs::read(&env_rt).unwrap(), b"", ".env starts empty");
    }

    #[test]
    fn source_restore_force_has_no_nopasswd_grant() {
        // Finding 1 of the ultra review: sudoers argument matching is a glob,
        // so a NOPASSWD grant on `source-restore *` also matches
        // `source-restore --all` -- an unattended, whole-vault restore, not
        // the single-name forward-safe one the grant exists for. The client
        // (`main.rs::lifecycle_restore`) now routes both `--force` and
        // `--all` through `source-restore-force`, so pin both halves here:
        // the plain verb keeps its NOPASSWD grant for agents, and the force
        // verb has no grant at all, falling through to interactive sudo.
        let text = sudoers_text("alice", "_svc");
        assert!(
            text.contains(&format!(
                "NOPASSWD: {PREFIX}/libexec/sudo-secretspec __broker source-restore *\n"
            )),
            "plain source-restore must keep its NOPASSWD grant for agents:\n{text}"
        );
        assert!(
            !text.contains("source-restore-force"),
            "source-restore-force must have no sudoers grant at all, NOPASSWD or otherwise:\n{text}"
        );
    }

    #[test]
    #[cfg(not(feature = "test-boundary"))]
    fn linux_policy_names_fhs_paths_and_only_grants_broker_verbs() {
        let text = linux_sudoers_text("dann", "sudo-secretspec").unwrap();
        assert!(
            text.contains(
                "secure_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin,"
            ),
            "{text}"
        );
        assert!(
            text.contains("Defaults!/usr/bin/sudo-secretspec timestamp_timeout=0\n"),
            "{text}"
        );
        let grants: Vec<_> = text.lines().filter(|l| l.contains("NOPASSWD:")).collect();
        assert_eq!(grants.len(), BROKER_VERBS.len() + 2);
        for verb in BROKER_VERBS {
            assert!(
                grants.contains(
                    &format!(
                        "dann ALL=(sudo-secretspec) NOPASSWD: {} __broker {verb} *",
                        platform::DEFAULT_BROKER_PATH
                    )
                    .as_str()
                ),
                "{text}"
            );
        }
        assert!(
            grants.contains(
                &format!(
                    "dann ALL=(sudo-secretspec) NOPASSWD: {} __broker audit-verify",
                    platform::DEFAULT_BROKER_PATH
                )
                .as_str()
            ),
            "{text}"
        );
        for line in grants {
            assert!(
                line.starts_with("dann ALL=(sudo-secretspec) NOPASSWD: "),
                "{line}"
            );
            for absent in [
                " doctor",
                " install",
                " uninstall",
                " rollback",
                "audit-rotate",
                "source-restore-force",
                "source-destroy",
                "NOPASSWD: ALL",
            ] {
                assert!(!line.contains(absent), "{line}");
            }
        }
        assert!(!text.lines().any(|l| l.starts_with("ALL=")), "{text}");
    }

    #[test]
    fn linux_policy_refuses_the_same_non_principals_as_nixos() {
        for bad in [
            "ALL",
            "root",
            "%wheel",
            "#1000",
            "dann,nginx",
            "dann\nroot ALL=(ALL) NOPASSWD: ALL",
            "Dann",
            "-dann",
            "",
        ] {
            assert!(
                linux_sudoers_text(bad, "sudo-secretspec").is_err(),
                "{bad:?}"
            );
            assert!(linux_sudoers_text("dann", bad).is_err(), "{bad:?}");
            assert!(
                nixos_sudoers_text(bad, "sudo-secretspec").is_err(),
                "{bad:?}"
            );
            assert!(nixos_sudoers_text("dann", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn nixos_policy_is_byte_identical_to_the_declared_policy() {
        // Pinned from HEAD's original linux_sudoers_text: changing imperative
        // Linux must not change what the NixOS module evaluates in its sandbox.
        let expected = format!(
            "Defaults!{broker} env_reset,env_keep-=\"HOME\",secure_path=/run/current-system/sw/bin:/run/wrappers/bin,umask=0077,always_set_home,timestamp_timeout=0\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-add *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-set *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-delete *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-undeclare *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-get *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-check *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-export *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-template-check *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-schema *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-export-declarations *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker source-restore *\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker audit-verify --client-version {VERSION}\n\
             dann ALL=(sudo-secretspec) NOPASSWD: {broker} __broker audit-verify\n",
            broker = platform::BROKER_PATH,
        );
        assert_eq!(
            nixos_sudoers_text("dann", "sudo-secretspec").unwrap(),
            expected
        );
    }

    #[test]
    fn imperative_policy_selection_is_host_driven() {
        assert_eq!(
            sudoers_text_for_host(platform::Host::MacOs, "dann", "_svc").unwrap(),
            sudoers_text("dann", "_svc")
        );
        assert_eq!(
            sudoers_text_for_host(platform::Host::Linux, "dann", "sudo-secretspec").unwrap(),
            linux_sudoers_text("dann", "sudo-secretspec").unwrap()
        );
        assert!(sudoers_text_for_host(platform::Host::NixOs, "dann", "sudo-secretspec").is_err());
    }

    #[test]
    fn imperative_installer_refuses_nixos_before_root_or_filesystem_work() {
        let req = InstallRequest::from_cli(None, true, false);
        let err = run_for_host(platform::Host::NixOs, req).unwrap_err();
        assert!(
            err.to_string().contains("services.sudo-secretspec"),
            "{err}"
        );
    }

    #[test]
    fn linux_service_creation_uses_absolute_tools_and_explicit_arguments() {
        use std::ffi::OsStr;
        let group = linux_groupadd_command("sudo-secretspec");
        assert_eq!(group.get_program(), OsStr::new("/usr/sbin/groupadd"));
        assert_eq!(
            group.get_args().collect::<Vec<_>>(),
            ["--system", "sudo-secretspec"].map(OsStr::new)
        );
        let user = linux_useradd_command(
            "sudo-secretspec",
            "sudo-secretspec",
            Path::new("/var/lib/sudo-secretspec"),
        );
        assert_eq!(user.get_program(), OsStr::new("/usr/sbin/useradd"));
        assert_eq!(
            user.get_args().collect::<Vec<_>>(),
            [
                "--system",
                "--gid",
                "sudo-secretspec",
                "--home-dir",
                "/var/lib/sudo-secretspec",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                "sudo-secretspec"
            ]
            .map(OsStr::new)
        );
    }

    #[test]
    fn includedir_check_recognizes_directives_but_not_comments_or_other_paths() {
        for line in [
            "@includedir /etc/sudoers.d",
            "  #includedir\t/etc/sudoers.d\n",
            "@includedir \"/etc/sudoers.d/\" # local rules",
        ] {
            assert!(sudoers_includes_dropins(line), "{line}");
        }
        for line in [
            "# @includedir /etc/sudoers.d",
            "# includedir /etc/sudoers.d",
            "@include /etc/sudoers.d",
            "@includedir /etc/sudoers.d-other",
            "@includedir",
            "@includedir /etc/sudoers.d unexpected",
        ] {
            assert!(!sudoers_includes_dropins(line), "{line}");
        }
    }

    #[test]
    fn vault_realpath_requires_one_direct_child_of_the_platform_parent() {
        let parent = Path::new("/var/lib");
        assert!(validate_vault_realpath(Path::new("/var/lib/sudo-secretspec"), parent).is_ok());
        for path in [
            "/var/lib",
            "/var/lib/..",
            "/var/lib/outer/vault",
            "/private/var/db/sudo-secretspec",
        ] {
            assert!(
                validate_vault_realpath(Path::new(path), parent).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    #[cfg(not(feature = "test-boundary"))]
    fn linux_artifacts_keep_the_public_client_separate_from_the_broker() {
        let artifacts = installed_artifacts_for_host(platform::Host::Linux);
        assert_eq!(
            artifacts[0],
            (PathBuf::from("/usr/bin/sudo-secretspec"), 0o755)
        );
        assert_ne!(artifacts[0].0, artifacts[1].0);
    }

    #[test]
    fn named_grants_bind_mediated_verbs_to_one_pool_and_service_user() {
        let rules = named_pool_grants("opuser", "_service", "blue").unwrap();
        assert_eq!(rules.lines().count(), BROKER_VERBS.len() + 2);
        for verb in BROKER_VERBS {
            assert!(rules.lines().any(|line| line
                == format!(
                    "opuser ALL=(_service) NOPASSWD: {} __broker {verb} --pool blue *",
                    platform::BROKER_PATH
                )));
        }
        assert!(rules.ends_with("__broker audit-verify --pool blue\n"));
        for (operator, service, pool) in [
            ("root", "_service", "blue"),
            ("opuser", "root", "blue"),
            ("opuser", "opuser", "blue"),
            ("opuser", "_service", "default"),
            ("opuser", "_service", "*"),
            ("opuser", "_service", "../blue"),
        ] {
            assert!(named_pool_grants(operator, service, pool).is_err());
        }
    }

    #[test]
    fn artifact_ownership_plan_preserves_root_and_service_roles_on_both_hosts() {
        for host in [platform::Host::MacOs, platform::Host::Linux] {
            let artifacts = installed_artifacts_for_host(host);
            for (index, (path, _)) in artifacts.iter().enumerate() {
                let expected = if [0, 1, 6, 7].contains(&index) {
                    format!("root:{}", platform::root_group(host))
                } else {
                    "dedicated:dedicated-group".into()
                };
                assert_eq!(
                    artifact_owner(host, path, "dedicated", "dedicated-group"),
                    expected,
                    "{}",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn adopted_manifest_drift_warns_only_when_bytes_differ() {
        assert!(adopted_manifest_drift_warning(b"a", b"a").is_none());
        let w = adopted_manifest_drift_warning(b"a", b"b").unwrap();
        assert!(w.contains("NOT merged"));
        assert!(w.contains("template-check"));
        assert!(w.contains("sudo-secretspec add NAME --description ... --reason ..."));
    }

    #[test]
    fn an_existing_group_requires_explicit_adoption() {
        let err = refuse_implicit_group_adoption("dedicated", true).unwrap_err();
        assert!(err.to_string().contains("--adopt-existing"));
        assert!(refuse_implicit_group_adoption("dedicated", false).is_ok());
    }

    #[test]
    fn linux_protected_ancestors_exclude_staff_writable_local_directories() {
        let dirs = protected_ancestors(platform::Host::Linux);
        assert!(dirs.contains(&"/usr/bin"));
        assert!(
            !dirs
                .iter()
                .any(|dir| Path::new(dir).starts_with("/usr/local"))
        );
    }

    #[test]
    fn linux_self_install_refusal_points_to_extracted_release_media() {
        let tmp = tempfile::tempdir().unwrap();
        let root = media_root(tmp.path());
        let err = resolve_media_for_host(
            platform::Host::Linux,
            &root,
            &root.join("libexec/sudo-secretspec"),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("./libexec/sudo-secretspec install --declarations"),
            "{err}"
        );
        assert!(!err.to_string().contains("brew"), "{err}");
    }

    #[test]
    fn nixos_policy_grants_broker_verbs_only() {
        // The declared boundary has no public client path (no Touch ID, no
        // imperative installer), so the Linux text omits the
        // client line and the macOS-only `doctor` grants, and grants exactly the
        // mediated broker verbs plus the read-only `audit-verify`. The force and
        // destroy verbs stay un-granted for the same reason as on macOS.
        let text = nixos_sudoers_text("dann", "sudo-secretspec").unwrap();
        for verb in BROKER_VERBS {
            assert!(
                text.contains(&format!(
                    "NOPASSWD: {} __broker {verb} *\n",
                    platform::BROKER_PATH
                )),
                "missing grant for {verb}:\n{text}"
            );
        }
        assert!(
            text.contains(&format!(
                "NOPASSWD: {} __broker audit-verify\n",
                platform::BROKER_PATH
            )),
            "audit-verify must keep its NOPASSWD grant:\n{text}"
        );
        assert_eq!(
            text.matches("timestamp_timeout=0").count(),
            1,
            "only the broker line carries it: there is no client path:\n{text}"
        );
        assert!(
            !text.contains(" doctor"),
            "doctor is a macOS-only diagnostic and must have no Linux grant:\n{text}"
        );
        for absent in ["audit-rotate", "source-restore-force", "source-destroy"] {
            assert!(
                !text.contains(absent),
                "{absent} must have no Linux grant:\n{text}"
            );
        }
    }

    #[test]
    fn nixos_sudoers_text_refuses_non_principal_identities() {
        // M1: the operator and service user reach the sudoers text verbatim, so
        // a config author who writes `ALL`, `root`, a group, a uid, or an
        // injected rule would emit a policy that `visudo -c` happily accepts.
        // Refuse anything that is not a single plain principal.
        for bad in [
            "ALL",
            "root",
            "%wheel",
            "dann, nginx",
            "#1000",
            "dann ALL=(ALL) NOPASSWD: ALL\ndann",
            "Dann",
            "-dann",
        ] {
            assert!(
                nixos_sudoers_text(bad, "sudo-secretspec").is_err(),
                "operator {bad:?} must be refused"
            );
        }
        assert!(
            nixos_sudoers_text("dann", "ALL").is_err(),
            "service user ALL must be refused"
        );
        assert!(nixos_sudoers_text("dann", "sudo-secretspec").is_ok());
    }

    #[test]
    fn installing_from_the_installed_tree_itself_is_refused() {
        // The exact incident: the installed client infers `source_root` from
        // its own location, so `broker_src` resolves to the boundary that is
        // already installed. Every copy is a file onto itself, nothing is
        // malformed, and the install reports success having upgraded nothing.
        let tmp = tempfile::tempdir().unwrap();
        let root = media_root(tmp.path());
        let broker_dst = root.join("libexec/sudo-secretspec");

        let err = resolve_media(&root, &broker_dst)
            .expect_err("installing from the installed boundary must be refused");
        assert!(
            err.to_string()
                .contains("refusing to install from the installed boundary itself"),
            "{err}"
        );
        // The message has to carry the way out, because the operator reaches
        // this by running the obvious command.
        assert!(
            err.to_string().contains("libexec/sudo-secretspec install"),
            "{err}"
        );
    }

    #[test]
    fn a_hard_link_to_the_installed_broker_is_still_the_same_file() {
        // Why the check compares (dev, ino) and not canonicalized paths: a hard
        // link has no link to follow, so path comparison would call these two
        // distinct files and wave the no-op through.
        let tmp = tempfile::tempdir().unwrap();
        let root = media_root(tmp.path());
        let broker_dst = tmp.path().join("installed-broker");
        fs::hard_link(root.join("libexec/sudo-secretspec"), &broker_dst).unwrap();

        assert_ne!(root.join("libexec/sudo-secretspec"), broker_dst);
        let err = resolve_media(&root, &broker_dst)
            .expect_err("a hard link to the installed broker is the same no-op");
        assert!(
            err.to_string()
                .contains("refusing to install from the installed boundary itself"),
            "{err}"
        );
    }

    #[test]
    fn real_media_resolves_to_its_three_artifacts() {
        let tmp = tempfile::tempdir().unwrap();
        let root = media_root(tmp.path());

        let media = resolve_media(&root, Path::new("/usr/local/libexec/sudo-secretspec"))
            .expect("distribution media distinct from the destination must be accepted");
        assert_eq!(media.broker, root.join("libexec/sudo-secretspec"));
        assert_eq!(
            media.guidance,
            root.join("share/sudo-secretspec/AI-GUIDANCE.md")
        );
        assert_eq!(
            media.retired,
            root.join("share/sudo-secretspec/sudo-secretspec-retired.toml")
        );
    }

    #[test]
    fn a_first_install_has_no_destination_to_be_confused_with() {
        // Nothing installed yet: the destination does not exist, so it cannot
        // be the source, and the media checks must not turn that into a refusal.
        let tmp = tempfile::tempdir().unwrap();
        let root = media_root(tmp.path());

        resolve_media(&root, &tmp.path().join("absent/libexec/sudo-secretspec"))
            .expect("a first install must not be blocked by a missing destination");
    }

    #[test]
    fn incomplete_media_names_the_missing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = media_root(tmp.path());
        fs::remove_file(root.join("share/sudo-secretspec/AI-GUIDANCE.md")).unwrap();

        let err = resolve_media(&root, Path::new("/usr/local/libexec/sudo-secretspec"))
            .expect_err("media missing an artifact must be refused");
        assert!(
            err.to_string().contains("source media is incomplete"),
            "{err}"
        );
        assert!(err.to_string().contains("AI-GUIDANCE.md"), "{err}");
    }

    #[test]
    fn an_explicit_source_root_overrides_the_current_exe_inference() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(resolve_source_root(Some(tmp.path())).unwrap(), tmp.path());
        // Without one it falls back to the running binary's grandparent, which
        // under `cargo test` is the target directory rather than a keg.
        assert!(resolve_source_root(None).is_ok());
    }

    #[test]
    fn the_upgrade_guard_distinguishes_absent_unverifiable_and_downgrade() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("sudo-secretspec.toml");

        // Absent: no config at all.
        let error = validate_upgrade_boundary(&config).unwrap_err();
        assert!(error.to_string().contains("nothing to upgrade"), "{error}");

        // Unverifiable: parses but predates the version stamp (the fixture
        // helper never writes one).
        fs::write(
            &config,
            installed_config("sudo-secretspec", DEFAULT_USER, DEFAULT_GROUP),
        )
        .unwrap();
        let error = validate_upgrade_boundary(&config).unwrap_err();
        assert!(
            error.to_string().contains("cannot verify the release"),
            "{error}"
        );

        // Unverifiable: not TOML at all.
        fs::write(&config, "this is not toml {{{").unwrap();
        let error = validate_upgrade_boundary(&config).unwrap_err();
        assert!(
            error.to_string().contains("cannot verify the release"),
            "{error}"
        );

        // Downgrade: recorded release newer than this build.
        let stamped = |recorded: &str| {
            format!(
                "{}version = \"{recorded}\"\n",
                installed_config("sudo-secretspec", DEFAULT_USER, DEFAULT_GROUP)
            )
        };
        fs::write(&config, stamped("9.9.9-sudo.9")).unwrap();
        let error = validate_upgrade_boundary(&config).unwrap_err();
        assert!(
            error.to_string().contains("refusing to downgrade"),
            "{error}"
        );

        fs::write(&config, stamped("unrecognized")).unwrap();
        let error = validate_upgrade_boundary(&config).unwrap_err();
        assert!(error.to_string().contains("cannot compare"), "{error}");

        // Older recorded release: accepted.
        fs::write(&config, stamped("0.19.1-sudo.1")).unwrap();
        validate_upgrade_boundary(&config).unwrap();

        // Same release: accepted (reinstall unchanged).
        fs::write(&config, stamped(VERSION)).unwrap();
        validate_upgrade_boundary(&config).unwrap();
    }

    #[test]
    fn guarded_upgrade_preserves_the_operator_from_installed_broker_grants() {
        for (host, broker) in [
            (
                platform::Host::MacOs,
                format!("{PREFIX}/libexec/sudo-secretspec"),
            ),
            (platform::Host::Linux, platform::DEFAULT_BROKER_PATH.into()),
        ] {
            let old_release = "0.21.1-sudo.17";
            let policy = sudoers_text_for_host(host, "existing-operator", "service")
                .unwrap()
                .replace(VERSION, old_release);
            assert_eq!(
                recorded_upgrade_operator(host, &policy, "service", &broker, old_release).unwrap(),
                "existing-operator",
            );
            let extra_rule =
                format!("other-operator ALL = (service) NOPASSWD: {broker} __broker source-get *");
            let modified = format!("{policy}\n{extra_rule}\n");
            for bad_policy in [modified.as_str(), ""] {
                assert!(
                    recorded_upgrade_operator(host, bad_policy, "service", &broker, old_release)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn guarded_upgrade_uses_only_the_installed_vault_and_settings() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        let config = || {
            let mut config = crate::config::Config::parse(&installed_config(
                "sudo-secretspec",
                DEFAULT_USER,
                DEFAULT_GROUP,
            ))
            .unwrap();
            config.vault = vault.clone();
            config.vault_realpath = dir.path().canonicalize().unwrap().join("vault");
            config.profile = "recorded-profile".into();
            config.declarations = None;
            config
        };

        let mut req = InstallRequest::from_cli(Some(dir.path().join("other.toml")), false, false);
        let original_vault = req.vault.clone();
        assert!(bind_upgrade_request(&mut req, config()).is_err());
        assert_eq!(req.vault, original_vault);
        assert!(!req.adopt_existing);

        fs::create_dir(&vault).unwrap();
        bind_upgrade_request(&mut req, config()).unwrap();
        assert_eq!(req.vault, vault);
        assert_eq!(req.profile, "recorded-profile");
        assert!(req.declarations.is_none());
        assert!(req.adopt_existing);
    }

    #[test]
    fn the_version_line_distinguishes_an_upgrade_from_a_reinstall() {
        // Deliberately not a real predecessor: pinning one would make this test
        // pass or fail on whatever `VERSION` happens to be today.
        assert_eq!(
            version_transition(Some("0.0.0-older")),
            format!("0.0.0-older -> {VERSION}")
        );
        assert_eq!(
            version_transition(Some(VERSION)),
            format!("{VERSION} (reinstalled, unchanged)")
        );
        // A boundary installed before the stamp existed: report this build
        // rather than inventing a predecessor.
        assert_eq!(version_transition(None), VERSION);
    }

    #[test]
    fn the_installed_version_is_read_back_from_the_config_it_wrote() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("sudo-secretspec.toml");
        let req = InstallRequest::from_cli(Some(PathBuf::from("/dev/null")), false, false);
        fs::write(
            &config,
            config_toml(
                &req,
                &Path::new(platform::VAULT_REAL_PARENT).join("sudo-secretspec"),
            ),
        )
        .unwrap();

        assert_eq!(installed_version(&config).as_deref(), Some(VERSION));
        // No boundary installed, and a config predating the stamp.
        assert_eq!(installed_version(&tmp.path().join("absent.toml")), None);
    }

    #[test]
    fn an_install_directory_the_operator_owns_is_refused() {
        // The scenario is a host carrying a legacy Intel-Homebrew `chown -R` of
        // /usr/local: the directory exists, looks ordinary, and is writable by
        // an unprivileged user — who could then replace the binary root
        // executes through the NOPASSWD rule. Set an unprivileged owner when
        // the test runner itself is root, as in the Debian CI container.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("bin");
        fs::create_dir(&path).unwrap();
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(&path, Some(65534), None).unwrap();
        }
        assert_ne!(fs::metadata(&path).unwrap().uid(), 0);

        let err = prepare_install_dir(&path).expect_err("a user-owned prefix must be refused");
        assert!(
            err.to_string().contains("unsafe install directory"),
            "{err}"
        );
        // Created before it was judged: a first install has to be able to make
        // these, so the refusal cannot be "it does not exist yet".
        assert!(path.is_dir());
    }

    #[test]
    fn an_install_directory_is_created_at_0755_not_the_ambient_umask() {
        // The policy runs the broker with umask=0077. Inheriting that would
        // give /usr/local/bin mode 0700, unreadable to the operator it exists
        // to serve, so the mode is set explicitly.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("libexec");
        let previous = unsafe { libc::umask(0o077) };
        let _ = prepare_install_dir(&path);
        unsafe { libc::umask(previous) };

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "got {mode:o}");
    }

    /// A protected config naming `vault`, as `install` would have written it.
    fn installed_config(vault: &str, user: &str, group: &str) -> String {
        format!(
            r#"
engine = "/usr/local/libexec/sudo-secretspec"
audit_helper = "/usr/local/libexec/sudo-secretspec"
vault = "{vault_parent}/{vault}"
vault_realpath = "{vault_real_parent}/{vault}"
declarations = "/usr/local/share/sudo-secretspec/secretspec.toml"
service_user = "{user}"
service_group = "{group}"
profile = "default"
adopted_vault = true
"#,
            vault_parent = platform::VAULT_PARENT,
            vault_real_parent = platform::VAULT_REAL_PARENT,
        )
    }

    fn write_config(contents: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sudo-secretspec.toml");
        fs::write(&path, contents).unwrap();
        (dir, path)
    }

    #[test]
    fn an_installed_boundary_outranks_a_retired_vault_still_on_disk() {
        // The regression this function exists for. Migration copies secrets to
        // the canonical vault and leaves the wrapper's vault in place as the
        // second copy plus the pre-migration ledger, so BOTH directories exist.
        // A reinstall must follow the installed config, not the older directory.
        let (_tmp, config) = write_config(&installed_config(
            Path::new(DEFAULT_VAULT)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap(),
            DEFAULT_USER,
            DEFAULT_GROUP,
        ));

        let found = detect_existing_vault(&config, |_| true).unwrap();

        assert_eq!(found.vault, PathBuf::from(DEFAULT_VAULT));
        assert_eq!(found.service_user, DEFAULT_USER);
        assert_eq!(found.service_group, DEFAULT_GROUP);
        assert_eq!(found.origin, VaultOrigin::InstalledConfig);
        // What the boundary recorded is carried out, so an upgrade can keep it.
        assert_eq!(found.profile.as_deref(), Some("default"));
        assert!(found.declarations.is_some());
    }

    #[test]
    fn an_installed_boundary_on_the_legacy_vault_is_still_followed() {
        // Control for the test above: the config is obeyed, not merely a route
        // to the canonical answer. A host that adopted the wrapper's vault and
        // has not migrated must keep resolving to it.
        let (_tmp, config) = write_config(&installed_config(
            "stayturgid-secrets",
            LEGACY_USER,
            LEGACY_GROUP,
        ));

        let found = detect_existing_vault(&config, |_| true).unwrap();

        assert_eq!(
            found.vault,
            Path::new(platform::VAULT_PARENT).join("stayturgid-secrets")
        );
        assert_eq!(found.service_user, LEGACY_USER);
        assert_eq!(found.service_group, LEGACY_GROUP);
        // Origin, not path, is what decides automatic adoption: this IS the
        // legacy vault, but the installed config named it, so an upgrade here
        // is still an upgrade.
        assert_eq!(found.origin, VaultOrigin::InstalledConfig);
    }

    #[test]
    fn with_no_boundary_installed_the_canonical_vault_wins() {
        let missing = PathBuf::from("/nonexistent/sudo-secretspec.toml");

        let found = detect_existing_vault(&missing, |_| true).unwrap();

        assert_eq!(found.vault, PathBuf::from(DEFAULT_VAULT));
        assert_eq!(found.service_user, DEFAULT_USER);
        assert_eq!(found.origin, VaultOrigin::PathScan);
    }

    #[test]
    fn with_no_boundary_installed_the_legacy_vault_is_detected_when_alone() {
        let missing = PathBuf::from("/nonexistent/sudo-secretspec.toml");

        let found = detect_existing_vault(&missing, |p| p == Path::new(LEGACY_VAULT)).unwrap();

        assert_eq!(found.vault, PathBuf::from(LEGACY_VAULT));
        assert_eq!(found.service_user, LEGACY_USER);
        assert_eq!(found.service_group, LEGACY_GROUP);
        // Nothing installed vouches for this, and it is the retired store.
        // `install` must not adopt it without being told to.
        assert_eq!(found.origin, VaultOrigin::PathScan);
    }

    #[test]
    fn a_config_naming_a_vault_that_is_gone_falls_back_to_detection() {
        // A config left behind by an uninstall that purged the vault must not
        // pin the installer to a directory that no longer exists.
        let (_tmp, config) = write_config(&installed_config(
            "sudo-secretspec",
            DEFAULT_USER,
            DEFAULT_GROUP,
        ));

        let found = detect_existing_vault(&config, |p| p == Path::new(LEGACY_VAULT));

        assert_eq!(
            found,
            Some(ExistingVault {
                vault: PathBuf::from(LEGACY_VAULT),
                service_user: LEGACY_USER.into(),
                service_group: LEGACY_GROUP.into(),
                // The config named a vault that is gone, so this answer came
                // from the scan after all -- and must demand the flag, even
                // though a config exists.
                origin: VaultOrigin::PathScan,
                profile: None,
                declarations: None,
            })
        );
    }

    #[test]
    fn an_unparseable_config_falls_back_instead_of_failing() {
        let (_tmp, config) = write_config("this is not toml {{{");

        let found = detect_existing_vault(&config, |_| true).unwrap();

        assert_eq!(found.vault, PathBuf::from(DEFAULT_VAULT));
        // An unparseable config vouches for nothing, so the fallback answer is
        // a guess and is reported as one.
        assert_eq!(found.origin, VaultOrigin::PathScan);
    }

    #[test]
    fn nothing_on_disk_detects_nothing() {
        let missing = PathBuf::from("/nonexistent/sudo-secretspec.toml");

        assert_eq!(detect_existing_vault(&missing, |_| false), None);
    }

    #[test]
    fn an_installed_vault_is_adopted_without_the_flag_but_a_scanned_one_is_not() {
        // The whole trust rule, in one assertion pair. Reinstalling over the
        // vault the installed config names is an upgrade, so it needs no flag.
        // A scanned vault is a guess -- and one of the candidates is the retired
        // wrapper's store -- so it still does.
        assert!(adopts_without_flag(VaultOrigin::InstalledConfig));
        assert!(!adopts_without_flag(VaultOrigin::PathScan));
    }

    #[test]
    fn a_scanned_legacy_vault_never_adopts_itself_even_when_it_is_the_only_one() {
        // The regression that makes the split worth having. With nothing
        // installed, detection happily names the retired vault; if that answer
        // adopted automatically, a first install on a not-yet-migrated host
        // would silently bind the new boundary to retired secrets and a retired
        // service identity, with no operator decision anywhere in the flow.
        let missing = PathBuf::from("/nonexistent/sudo-secretspec.toml");

        let found = detect_existing_vault(&missing, |p| p == Path::new(LEGACY_VAULT)).unwrap();

        assert_eq!(found.vault, PathBuf::from(LEGACY_VAULT));
        assert!(!adopts_without_flag(found.origin));
    }

    #[test]
    fn the_fresh_install_refusal_names_a_runnable_command() {
        // The refusal is the only thing standing between a script and the
        // truncation path, and the failure mode it invites is "make the
        // obstacle go away" -- deleting the vault so a fresh install succeeds.
        // Handing back the command that works is what makes that unnecessary,
        // so the text is asserted rather than left to drift.
        let text = fresh_install_refusal(Some(Path::new("/tmp/decl.toml"))).to_string();
        assert!(text.contains("--adopt-existing"), "{text}");
        assert!(text.contains("/tmp/decl.toml"), "{text}");
        assert!(
            text.contains("sudo-secretspec install --declarations"),
            "{text}"
        );
    }

    #[test]
    fn a_root_owned_system_directory_passes() {
        // Control for the refusal above: the predicate is not simply always
        // false. `/usr` is root-owned and not group- or world-writable on both
        // platforms this suite runs on.
        assert!(is_protected_dir(Path::new("/usr")));
    }

    #[test]
    fn sudo_flavor_accepts_classic_and_new_enough_sudo_rs_only() {
        let classic = "Sudo version 1.9.15p5\nSudoers policy plugin version 1.9.15p5\n";
        assert_eq!(sudo_flavor(classic).unwrap(), SudoFlavor::Classic);
        for rs in [
            "sudo-rs 0.2.13\n",
            "sudo-rs 0.2.13-0ubuntu1\n",
            "sudo-rs 0.3.0",
            "sudo-rs 1.0.0",
        ] {
            assert_eq!(sudo_flavor(rs).unwrap(), SudoFlavor::SudoRs, "{rs}");
        }
        for refused in [
            "sudo-rs 0.2.12\n",
            "sudo-rs 0.2.8\n",
            "sudo-rs 0.1.99\n",
            "sudo-rs 0.2\n",
            "sudo-rs dev\n",
            "sudo-rs \n",
            "doas 6.8\n",
            "",
        ] {
            assert!(sudo_flavor(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn no_grant_uses_a_partial_argument_wildcard() {
        // sudo-rs accepts `*` only as a whole, final argument and skips a line
        // that uses it any other way.
        let mut policies = vec![
            sudoers_text("alice", "_svc"),
            linux_sudoers_text("dann", "sudo-secretspec").unwrap(),
            nixos_sudoers_text("dann", "sudo-secretspec").unwrap(),
        ];
        policies.push(named_pool_grants("opuser", "_service", "blue").unwrap());
        for line in policies.iter().flat_map(|text| text.lines()) {
            for (index, _) in line.match_indices('*') {
                assert!(
                    line[..index].ends_with(' ') && index + 1 == line.len(),
                    "{line}"
                );
            }
        }
    }
}
