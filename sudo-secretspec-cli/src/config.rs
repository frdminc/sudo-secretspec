use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::platform;

use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid TOML config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("cannot validate installed pool configuration: {0}")]
    Io(#[from] io::Error),
    #[error("invalid sudo-secretspec config: {0}")]
    Invalid(&'static str),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub engine: PathBuf,
    pub audit_helper: PathBuf,
    pub vault: PathBuf,
    pub vault_realpath: PathBuf,
    #[serde(default)]
    pub declarations: Option<PathBuf>,
    pub service_user: String,
    pub service_group: String,
    /// Manifest profile the broker resolves secrets from.
    ///
    /// Part of the protected control plane rather than an ambient fallback.
    /// The engine's `resolve_profile_name` falls through to its *user-global*
    /// config when nothing else selects a profile, and inside the root broker
    /// that file belongs to the unprivileged caller — so which secrets resolve
    /// would be the caller's choice. Naming it here puts it in a root-owned,
    /// `0444`, boundary-validated file instead.
    ///
    /// `serde(default)` because `deny_unknown_fields` tolerates a *new* field
    /// but not a *missing* one: a config written by an older installer must
    /// still parse. The inverse — a new config met by an older broker — is
    /// rejected, but the two are installed as a pair and `rollback` restores
    /// them together, so that combination is not reachable.
    #[serde(default = "default_profile")]
    pub profile: String,
    /// Version of the installer that last wrote this file.
    ///
    /// Recorded so an install can report what it replaced and `doctor` can tell
    /// a pending upgrade from a current one. `Option` rather than a defaulted
    /// string because a boundary installed before this field existed has no
    /// honest value to report — `None` means "not recorded", which is different
    /// from any particular version.
    ///
    /// `serde(default)` for the same reason as `profile`: a config written by an
    /// older installer must still parse.
    #[serde(default)]
    pub version: Option<String>,
    /// Upgrade contract the installer that wrote this file implements.
    ///
    /// `1` means this boundary was written by a release that can jump to any
    /// later release: the newest installer applies every registered schema hop
    /// and does not require the intermediate releases to be installed. `0` is
    /// a boundary written before that field existed. Missing stays `0` so an
    /// older file still parses.
    #[serde(default)]
    pub upgrade_contract: u32,
    #[serde(default)]
    pub adopted_vault: bool,
    #[serde(default)]
    pub pools: BTreeMap<String, Pool>,
}

/// A named pool shares the installed executable and no vault-specific defaults.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    pub service_user: String,
    pub service_group: String,
    pub vault: PathBuf,
    pub vault_realpath: PathBuf,
    pub declarations: Option<PathBuf>,
    #[serde(default = "default_profile")]
    pub profile: String,
}

fn default_profile() -> String {
    "default".into()
}

impl Config {
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(input)?;
        config.validate()?;
        let mut vaults = HashSet::from([&config.vault_realpath]);
        let mut users = HashSet::from([&config.service_user]);
        for (name, pool) in &config.pools {
            if name == "default" || !valid_manifest_selector(name) {
                return Err(ConfigError::Invalid("invalid or reserved pool name"));
            }
            validate_pool(
                &pool.vault,
                &pool.vault_realpath,
                &pool.service_user,
                &pool.service_group,
                &pool.profile,
                pool.declarations.as_deref(),
            )?;
            if !vaults.insert(&pool.vault_realpath) || !users.insert(&pool.service_user) {
                return Err(ConfigError::Invalid(
                    "pools must have distinct service users and vaults",
                ));
            }
        }
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        for path in [&self.engine, &self.audit_helper] {
            validate_managed_path(path)?;
        }
        validate_pool(
            &self.vault,
            &self.vault_realpath,
            &self.service_user,
            &self.service_group,
            &self.profile,
            self.declarations.as_deref(),
        )
    }

    fn select(mut self, name: Option<&str>) -> Result<Self, ConfigError> {
        if let Some(name) = name.filter(|&n| n != "default") {
            let pool = self
                .pools
                .remove(name)
                .ok_or(ConfigError::Invalid("unknown pool"))?;
            self.vault = pool.vault;
            self.vault_realpath = pool.vault_realpath;
            self.service_user = pool.service_user;
            self.service_group = pool.service_group;
            self.declarations = pool.declarations;
            self.profile = pool.profile;
        }
        self.pools.clear();
        Ok(self)
    }

    #[must_use]
    pub fn vault(&self) -> &Path {
        &self.vault
    }

    #[must_use]
    pub fn service_user(&self) -> &str {
        &self.service_user
    }
}

fn validate_managed_path(path: &Path) -> Result<(), ConfigError> {
    if !path.is_absolute() || path.to_string_lossy().contains("..") {
        return Err(ConfigError::Invalid(
            "managed paths must be absolute and exclude '..'",
        ));
    }
    Ok(())
}

fn validate_pool(
    vault: &Path,
    realpath: &Path,
    user: &str,
    group: &str,
    profile: &str,
    declarations: Option<&Path>,
) -> Result<(), ConfigError> {
    if let Some(path) = declarations {
        validate_managed_path(path)?;
    }
    if direct_child(vault, Path::new(platform::VAULT_PARENT))?
        != direct_child(realpath, Path::new(platform::VAULT_REAL_PARENT))?
    {
        return Err(ConfigError::Invalid("vault and resolved vault must match"));
    }
    if !valid_service_identity(user, platform::SERVICE_USER_REQUIRES_UNDERSCORE)
        || !valid_service_identity(group, false)
    {
        return Err(ConfigError::Invalid("invalid service identity"));
    }
    if !valid_manifest_selector(profile) {
        return Err(ConfigError::Invalid("invalid profile name"));
    }
    Ok(())
}

/// Resolve from the fixed installed path separately in the public client and
/// the broker. The client never chooses the broker's UID, vault or manifest.
pub fn installed_pool(selector: Option<&str>) -> Result<(Config, u32), ConfigError> {
    let path = Path::new(platform::CONFIG_PATH);
    let (cfg, meta) = read_registry(path)?;
    resolve_installed_pool(cfg, meta.uid(), selector)
}

fn read_registry(path: &Path) -> Result<(Config, fs::Metadata), ConfigError> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o022 != 0 {
        return Err(ConfigError::Invalid(
            "installed config must be a protected regular file",
        ));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    // TOML errors include a fragment of their input. The installed boundary
    // reports invalid configuration without printing its bytes.
    let cfg = Config::parse(&text).map_err(|e| match e {
        ConfigError::Parse(_) => ConfigError::Invalid("invalid installed TOML"),
        other => other,
    })?;
    Ok((cfg, meta))
}

pub(crate) const MANAGED_POOLS: &str = "named pools are operator-managed; remove their sudoers grants and routing entries before replacing the shared boundary";

/// The imperative lifecycle only installs the single-pool layout. Do not
/// discard a live registry or replace its shared broker with another version.
pub(crate) fn require_single_pool_installation() -> Result<(), ConfigError> {
    single_pool_vault().map(|_| ())
}

pub(crate) fn single_pool_vault() -> Result<Option<PathBuf>, ConfigError> {
    match read_registry(Path::new(platform::CONFIG_PATH)) {
        Ok((cfg, _)) if !cfg.pools.is_empty() => Err(ConfigError::Invalid(MANAGED_POOLS)),
        Ok((cfg, _)) => Ok(Some(cfg.vault_realpath)),
        Err(ConfigError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn resolve_installed_pool(
    cfg: Config,
    owner: u32,
    selector: Option<&str>,
) -> Result<(Config, u32), ConfigError> {
    if !cfg.pools.is_empty() {
        if owner != 0 {
            return Err(ConfigError::Invalid(
                "named pools require a root-owned config",
            ));
        }
        protect_shared_path(Path::new(platform::CONFIG_PATH))?;
        protect_shared_path(Path::new(platform::BROKER_PATH))?;
        let mut uids = HashSet::new();
        for user in
            std::iter::once(&cfg.service_user).chain(cfg.pools.values().map(|p| &p.service_user))
        {
            if !uids.insert(service_uid(user)?) {
                return Err(ConfigError::Invalid(
                    "pools must have distinct service UIDs",
                ));
            }
        }
    }
    let shared_registry = !cfg.pools.is_empty();
    let cfg = cfg.select(selector)?;
    if shared_registry && let Some(path) = &cfg.declarations {
        protect_shared_path(path)?;
    }
    let uid = service_uid(&cfg.service_user)?;
    if owner != 0 && owner != uid {
        return Err(ConfigError::Invalid(
            "config must belong to root or the selected service UID",
        ));
    }
    Ok((cfg, uid))
}

fn service_uid(user: &str) -> Result<u32, ConfigError> {
    crate::uid_for_user(user)
        .filter(|&uid| uid != 0)
        .ok_or(ConfigError::Invalid("pool requires a non-root service UID"))
}

/// Check the fixed shared files and every parent before allowing the sudo hop
/// into another pool's UID. Following a writable ancestor would let one service
/// replace the executable or registry used by all the others.
pub(crate) fn protect_shared_path(path: &Path) -> Result<(), ConfigError> {
    protect_shared(path, false)
}

pub(crate) fn protect_shared_directory(path: &Path) -> Result<(), ConfigError> {
    protect_shared(path, true)
}

fn protect_shared(path: &Path, directory: bool) -> Result<(), ConfigError> {
    let host = platform::host();
    // On macOS /etc and /var are public spellings of sealed /private paths.
    // Accept only the actual system aliases; a template's own symlink is
    // still rejected, even if it currently points at a safe file.
    if host == platform::Host::MacOs {
        for alias in ["/etc", "/var"] {
            if let Ok(suffix) = path.strip_prefix(alias) {
                let expected = Path::new("/private").join(&alias[1..]);
                if Path::new(alias).canonicalize()? != expected {
                    return Err(ConfigError::Invalid("unexpected system path alias"));
                }
                return protect_shared(&expected.join(suffix), directory);
            }
        }
    }
    for entry in path.ancestors() {
        let meta = fs::symlink_metadata(entry)?;
        // The Nix build group may create entries in a sticky store. It cannot
        // rename the root-owned store entry whose descendants were just checked.
        let sticky_store = host == platform::Host::NixOs
            && entry == Path::new("/nix/store")
            && meta.mode() & 0o1002 == 0o1000;
        if meta.uid() != 0
            || (meta.mode() & 0o022 != 0 && !sticky_store)
            || (entry == path && !directory && !meta.is_file())
            || ((entry != path || directory) && !meta.is_dir())
            || crate::drift::has_extended_acl(host, entry)
        {
            return Err(ConfigError::Invalid(
                "pool routing requires root-protected files and directories",
            ));
        }
    }
    Ok(())
}

fn direct_child<'a>(path: &'a Path, parent: &Path) -> Result<&'a std::ffi::OsStr, ConfigError> {
    let relative = path
        .strip_prefix(parent)
        .map_err(|_| ConfigError::Invalid("vault is outside protected database root"))?;
    let mut components = relative.components();
    let name = components
        .next()
        .ok_or(ConfigError::Invalid("vault name is missing"))?;
    if components.next().is_some() {
        return Err(ConfigError::Invalid("vault must be one direct child"));
    }
    // A `.` or `..` component slips past the "one direct child" check and would
    // let a config author aim the vault at `/var/lib` itself (`.`) or its
    // parent (`..`); the module's tmpfiles rule would then re-own a system
    // state directory on every activation. Refuse the traversal components.
    if matches!(
        name,
        std::path::Component::CurDir | std::path::Component::ParentDir
    ) {
        return Err(ConfigError::Invalid("vault name must not be '.' or '..'"));
    }
    Ok(name.as_os_str())
}

/// Plain table names identify profiles, scopes and pools without accepting paths.
pub(crate) fn valid_manifest_selector(value: &str) -> bool {
    if value.is_empty() || value.len() > 64 {
        return false;
    }
    value.bytes().enumerate().all(|(index, byte)| match byte {
        b'a'..=b'z' | b'A'..=b'Z' => true,
        b'0'..=b'9' | b'_' | b'-' => index > 0,
        _ => false,
    })
}

fn valid_service_identity(value: &str, require_underscore: bool) -> bool {
    // The superuser is never a service identity. macOS got this for free from
    // the mandatory underscore; Linux has no such prefix, so say it outright.
    if value == "root"
        || value.is_empty()
        || value.len() > 31
        || (require_underscore && !value.starts_with('_'))
    {
        return false;
    }
    value.bytes().enumerate().all(|(index, byte)| match byte {
        b'a'..=b'z' | b'_' => true,
        b'0'..=b'9' => index > 0,
        b'-' => platform::SERVICE_IDENTITY_ALLOWS_HYPHEN && index > 0,
        _ => false,
    })
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    fn registry() -> String {
        format!(
            r#"
engine = "{broker}"
audit_helper = "{broker}"
vault = "{vault}/first"
vault_realpath = "{real}/first"
service_user = "_first"
service_group = "_first"
declarations = "/reviewed/first.toml"
profile = "legacy"

[pools.second]
vault = "{vault}/second"
vault_realpath = "{real}/second"
service_user = "_second"
service_group = "_second"
"#,
            broker = platform::BROKER_PATH,
            vault = platform::VAULT_PARENT,
            real = platform::VAULT_REAL_PARENT,
        )
    }

    #[test]
    fn omitted_and_explicit_default_keep_the_legacy_route() {
        for name in [None, Some("default")] {
            let pool = Config::parse(&registry()).unwrap().select(name).unwrap();
            assert_eq!(pool.service_user, "_first");
            assert_eq!(pool.profile, "legacy");
            assert_eq!(
                pool.declarations.as_deref(),
                Some(Path::new("/reviewed/first.toml"))
            );
        }
    }

    #[test]
    fn named_routes_own_their_identity_vault_and_manifest_settings() {
        let pool = Config::parse(&registry())
            .unwrap()
            .select(Some("second"))
            .unwrap();
        assert_eq!(pool.service_user, "_second");
        assert_eq!(pool.service_group, "_second");
        assert_eq!(pool.vault, Path::new(platform::VAULT_PARENT).join("second"));
        assert_eq!(pool.profile, "default");
        assert!(pool.declarations.is_none());
        for unknown in ["missing", "", "../first"] {
            assert!(
                Config::parse(&registry())
                    .unwrap()
                    .select(Some(unknown))
                    .is_err()
            );
        }
    }

    #[test]
    fn a_service_owned_registry_cannot_route_any_pool() {
        for selector in [None, Some("second")] {
            let result =
                resolve_installed_pool(Config::parse(&registry()).unwrap(), 1001, selector);
            assert!(matches!(
                result,
                Err(ConfigError::Invalid(
                    "named pools require a root-owned config"
                ))
            ));
        }
    }

    #[test]
    fn rejects_ambiguous_routes_and_invalid_named_records() {
        for config in [
            registry().replace("pools.second", "pools.default"),
            registry().replace("pools.second", "pools.'../second'"),
            registry().replace("/second\"", "/first\""),
            registry().replace("_second", "_first"),
            registry().replace("_second", "root"),
            registry() + "declarations = \"relative.toml\"",
            registry() + "audit_path = \"/tmp/free-form-audit\"",
        ] {
            assert!(Config::parse(&config).is_err());
        }
    }
}
