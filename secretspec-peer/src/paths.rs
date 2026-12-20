//! Local paths for replicas, identities, and user provider claims.

use crate::error::{Error, Result};
use std::path::PathBuf;

/// Plain store id accepted by the operator CLI and provider entrypoint:
/// `[A-Za-z0-9_-]{1,64}`. Rejects empty, overlong, and any value that could
/// escape the data-home join (path separators, `.`, `..`, spaces, etc.).
pub fn validate_store_id(store_id: &str) -> Result<()> {
    if store_id.is_empty()
        || store_id.len() > 64
        || !store_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::msg("store id must be [A-Za-z0-9_-]{1,64}"));
    }
    Ok(())
}

/// `~/.local/share/secretspec-peer/<store-id>/` (XDG data home on Unix).
pub fn store_dir(store_id: &str) -> Result<PathBuf> {
    validate_store_id(store_id)?;
    Ok(data_home()?.join(store_id))
}

pub fn replica_db_path(store_id: &str) -> Result<PathBuf> {
    Ok(store_dir(store_id)?.join("replica.db"))
}

pub fn identity_path(store_id: &str) -> Result<PathBuf> {
    Ok(store_dir(store_id)?.join("identity.json"))
}

pub fn data_home() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("secretspec-peer"));
        }
    }
    let home = std::env::var_os("HOME").ok_or_else(|| Error::msg("HOME is unset"))?;
    Ok(PathBuf::from(home).join(".local/share/secretspec-peer"))
}

pub fn config_home() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg));
        }
    }
    let home = std::env::var_os("HOME").ok_or_else(|| Error::msg("HOME is unset"))?;
    Ok(PathBuf::from(home).join(".config"))
}

/// User `providers.d` directory matching
/// `secretspec::provider::external::platform_directories()`.
///
/// - Linux: `$XDG_CONFIG_HOME/secretspec/providers.d` (if non-empty) or
///   `$HOME/.config/secretspec/providers.d`.
/// - macOS: `$HOME/Library/Application Support/SecretSpec/providers.d`.
/// - Windows: `%APPDATA%\SecretSpec\providers.d`.
pub fn user_providers_d() -> Result<PathBuf> {
    user_providers_d_for(
        ProviderPlatform::current(),
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
        std::env::var_os("APPDATA").as_deref(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum ProviderPlatform {
    Linux,
    MacOs,
    Windows,
    Other,
}

impl ProviderPlatform {
    fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(windows)]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            Self::Other
        }
    }
}

fn non_empty_env(value: Option<&std::ffi::OsStr>) -> Option<&std::ffi::OsStr> {
    value.filter(|v| !v.is_empty())
}

fn is_absolute_for(platform: ProviderPlatform, value: &std::ffi::OsStr) -> bool {
    let bytes = value.as_encoded_bytes();
    match platform {
        ProviderPlatform::Linux | ProviderPlatform::MacOs => bytes.starts_with(b"/"),
        ProviderPlatform::Windows => {
            let has_drive = bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/');
            let has_unc = bytes.starts_with(br"\\") || bytes.starts_with(b"//");
            has_drive || has_unc
        }
        ProviderPlatform::Other => std::path::Path::new(value).is_absolute(),
    }
}

fn absolute_env(
    platform: ProviderPlatform,
    value: Option<&std::ffi::OsStr>,
) -> Option<&std::ffi::OsStr> {
    non_empty_env(value).filter(|v| is_absolute_for(platform, v))
}

fn user_providers_d_for(
    platform: ProviderPlatform,
    xdg_config_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
    appdata: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    match platform {
        ProviderPlatform::Linux => {
            let base = if let Some(xdg) = absolute_env(platform, xdg_config_home) {
                PathBuf::from(xdg)
            } else {
                let home = absolute_env(platform, home)
                    .ok_or_else(|| Error::msg("HOME is unset or not an absolute path"))?;
                PathBuf::from(home).join(".config")
            };
            Ok(base.join("secretspec").join("providers.d"))
        }
        ProviderPlatform::MacOs => {
            let home = absolute_env(platform, home)
                .ok_or_else(|| Error::msg("HOME is unset or not an absolute path"))?;
            Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("SecretSpec")
                .join("providers.d"))
        }
        ProviderPlatform::Windows => {
            let appdata = absolute_env(platform, appdata)
                .ok_or_else(|| Error::msg("APPDATA is unset or not an absolute path"))?;
            Ok(PathBuf::from(appdata)
                .join("SecretSpec")
                .join("providers.d"))
        }
        ProviderPlatform::Other => Err(Error::msg(
            "unsupported platform for user providers.d directory",
        )),
    }
}

pub fn claim_path() -> Result<PathBuf> {
    Ok(user_providers_d()?.join("peer.secretspec.json"))
}

fn ensure_single_dir_private(dir: &std::path::Path) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(Error::msg(format!(
                    "refusing to use symlink as private directory: {}",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(Error::msg(format!(
                    "path exists and is not a directory: {}",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(Error::msg(format!(
                "refusing to change permissions on non-directory or symlink: {}",
                dir.display()
            )));
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn ensure_dir_private(path: &std::path::Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if matches!(
            parent.file_name().and_then(|name| name.to_str()),
            Some("SecretSpec" | "secretspec" | "secretspec-peer")
        ) {
            ensure_single_dir_private(parent)?;
        }
    }
    ensure_single_dir_private(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn linux_prefers_non_empty_xdg_config_home_over_home() {
        let got = user_providers_d_for(
            ProviderPlatform::Linux,
            Some(OsStr::new("/synthetic/xdg-config")),
            Some(OsStr::new("/synthetic/home")),
            Some(OsStr::new("/synthetic/appdata")),
        )
        .unwrap();
        assert_eq!(
            got,
            PathBuf::from("/synthetic/xdg-config")
                .join("secretspec")
                .join("providers.d")
        );
    }

    #[test]
    fn linux_falls_back_to_home_when_xdg_unset_or_empty() {
        let expected = PathBuf::from("/synthetic/home")
            .join(".config")
            .join("secretspec")
            .join("providers.d");

        let unset = user_providers_d_for(
            ProviderPlatform::Linux,
            None,
            Some(OsStr::new("/synthetic/home")),
            Some(OsStr::new("/synthetic/appdata")),
        )
        .unwrap();
        assert_eq!(unset, expected);

        let empty = user_providers_d_for(
            ProviderPlatform::Linux,
            Some(OsStr::new("")),
            Some(OsStr::new("/synthetic/home")),
            Some(OsStr::new("/synthetic/appdata")),
        )
        .unwrap();
        assert_eq!(empty, expected);
    }

    #[test]
    fn linux_errors_when_xdg_and_home_missing_or_empty() {
        assert!(user_providers_d_for(ProviderPlatform::Linux, None, None, None).is_err());
        assert!(
            user_providers_d_for(
                ProviderPlatform::Linux,
                Some(OsStr::new("")),
                Some(OsStr::new("")),
                Some(OsStr::new("/synthetic/appdata")),
            )
            .is_err()
        );
    }

    #[test]
    fn macos_uses_library_application_support_and_ignores_xdg_and_appdata() {
        let got = user_providers_d_for(
            ProviderPlatform::MacOs,
            Some(OsStr::new("/synthetic/xdg-config")),
            Some(OsStr::new("/Users/alice")),
            Some(OsStr::new("/synthetic/appdata")),
        )
        .unwrap();
        assert_eq!(
            got,
            PathBuf::from("/Users/alice")
                .join("Library")
                .join("Application Support")
                .join("SecretSpec")
                .join("providers.d")
        );
    }

    #[test]
    fn macos_errors_when_home_missing_or_empty() {
        assert!(
            user_providers_d_for(
                ProviderPlatform::MacOs,
                Some(OsStr::new("/synthetic/xdg-config")),
                None,
                Some(OsStr::new("/synthetic/appdata")),
            )
            .is_err()
        );
        assert!(
            user_providers_d_for(
                ProviderPlatform::MacOs,
                Some(OsStr::new("/synthetic/xdg-config")),
                Some(OsStr::new("")),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn windows_uses_appdata_and_ignores_xdg_and_home() {
        let appdata = PathBuf::from(r"C:\Users\alice\AppData\Roaming");
        let got = user_providers_d_for(
            ProviderPlatform::Windows,
            Some(OsStr::new("/synthetic/xdg-config")),
            Some(OsStr::new("/synthetic/home")),
            Some(appdata.as_os_str()),
        )
        .unwrap();
        assert_eq!(got, appdata.join("SecretSpec").join("providers.d"));
    }

    #[test]
    fn windows_errors_when_appdata_missing_or_empty() {
        assert!(
            user_providers_d_for(
                ProviderPlatform::Windows,
                Some(OsStr::new("/synthetic/xdg-config")),
                Some(OsStr::new("/synthetic/home")),
                None,
            )
            .is_err()
        );
        assert!(
            user_providers_d_for(
                ProviderPlatform::Windows,
                Some(OsStr::new("/synthetic/xdg-config")),
                Some(OsStr::new("/synthetic/home")),
                Some(OsStr::new("")),
            )
            .is_err()
        );
    }

    #[test]
    fn unsupported_platform_returns_error() {
        assert!(
            user_providers_d_for(
                ProviderPlatform::Other,
                Some(OsStr::new("/synthetic/xdg-config")),
                Some(OsStr::new("/synthetic/home")),
                Some(OsStr::new("/synthetic/appdata")),
            )
            .is_err()
        );
    }

    #[test]
    fn claim_path_appends_peer_claim_filename() {
        assert_eq!(
            claim_path().ok(),
            user_providers_d()
                .ok()
                .map(|dir| dir.join("peer.secretspec.json"))
        );
    }

    #[test]
    fn ensure_dir_private_creates_nested_providers_d_with_0700() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp
            .path()
            .join("Library")
            .join("Application Support")
            .join("SecretSpec");
        let providers_d = parent.join("providers.d");
        ensure_dir_private(&providers_d).unwrap();
        assert!(providers_d.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let parent_mode = std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
            let leaf_mode = std::fs::metadata(&providers_d)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700);
            assert_eq!(leaf_mode, 0o700);
        }
    }

    #[cfg(unix)]
    #[test]
    fn ensure_dir_private_tightens_existing_0775_parent_and_leaf_to_0700() {
        use std::os::unix::fs::PermissionsExt;

        for app_dir in ["secretspec", "SecretSpec"] {
            let tmp = tempfile::tempdir().unwrap();
            let parent = tmp.path().join(app_dir);
            let providers_d = parent.join("providers.d");
            std::fs::create_dir_all(&providers_d).unwrap();
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o775)).unwrap();
            std::fs::set_permissions(&providers_d, std::fs::Permissions::from_mode(0o775)).unwrap();

            ensure_dir_private(&providers_d).unwrap();

            let parent_mode = std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
            let leaf_mode = std::fs::metadata(&providers_d)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700, "{app_dir} parent must be tightened");
            assert_eq!(leaf_mode, 0o700, "{app_dir}/providers.d must be tightened");
        }
    }

    #[cfg(unix)]
    #[test]
    fn ensure_dir_private_refuses_symlinks_on_parent_and_leaf() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // Symlink leaf (to existing dir)
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o775)).unwrap();
        let parent = tmp.path().join("secretspec");
        std::fs::create_dir(&parent).unwrap();
        let leaf = parent.join("providers.d");
        symlink(&target, &leaf).unwrap();
        assert!(ensure_dir_private(&leaf).is_err());
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o775
        );

        // Dangling symlink leaf
        let tmp_dangling = tempfile::tempdir().unwrap();
        let dangling_parent = tmp_dangling.path().join("secretspec");
        std::fs::create_dir(&dangling_parent).unwrap();
        let dangling_leaf = dangling_parent.join("providers.d");
        symlink(tmp_dangling.path().join("missing"), &dangling_leaf).unwrap();
        assert!(ensure_dir_private(&dangling_leaf).is_err());

        // Symlink parent
        let tmp_parent = tempfile::tempdir().unwrap();
        let parent_target = tmp_parent.path().join("real-target");
        std::fs::create_dir(&parent_target).unwrap();
        std::fs::set_permissions(&parent_target, std::fs::Permissions::from_mode(0o775)).unwrap();
        let symlink_parent = tmp_parent.path().join("SecretSpec");
        symlink(&parent_target, &symlink_parent).unwrap();
        let leaf_under_symlink = symlink_parent.join("providers.d");
        assert!(ensure_dir_private(&leaf_under_symlink).is_err());
        assert_eq!(
            std::fs::metadata(&parent_target)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o775
        );
        assert!(!parent_target.join("providers.d").exists());
    }

    #[test]
    fn ensure_dir_private_refuses_non_directory_parent_and_leaf() {
        let tmp = tempfile::tempdir().unwrap();
        let file_parent = tmp.path().join("secretspec");
        std::fs::write(&file_parent, b"not a dir").unwrap();
        assert!(ensure_dir_private(&file_parent.join("providers.d")).is_err());

        let tmp_leaf = tempfile::tempdir().unwrap();
        let parent = tmp_leaf.path().join("secretspec");
        std::fs::create_dir(&parent).unwrap();
        let file_leaf = parent.join("providers.d");
        std::fs::write(&file_leaf, b"not a dir").unwrap();
        assert!(ensure_dir_private(&file_leaf).is_err());
    }

    #[test]
    fn linux_relative_xdg_config_home_falls_back_to_absolute_home() {
        let expected = PathBuf::from("/synthetic/home")
            .join(".config")
            .join("secretspec")
            .join("providers.d");
        let got = user_providers_d_for(
            ProviderPlatform::Linux,
            Some(OsStr::new("relative/config")),
            Some(OsStr::new("/synthetic/home")),
            None,
        )
        .unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn relative_home_and_appdata_return_errors() {
        assert!(
            user_providers_d_for(
                ProviderPlatform::Linux,
                Some(OsStr::new("relative/xdg")),
                Some(OsStr::new("relative/home")),
                None,
            )
            .is_err()
        );
        assert!(
            user_providers_d_for(
                ProviderPlatform::Linux,
                None,
                Some(OsStr::new("relative/home")),
                None,
            )
            .is_err()
        );
        assert!(
            user_providers_d_for(
                ProviderPlatform::MacOs,
                None,
                Some(OsStr::new("Users/alice")),
                None,
            )
            .is_err()
        );
        assert!(
            user_providers_d_for(
                ProviderPlatform::Windows,
                None,
                None,
                Some(OsStr::new(r"AppData\Roaming")),
            )
            .is_err()
        );
        assert!(
            user_providers_d_for(
                ProviderPlatform::Windows,
                None,
                None,
                Some(OsStr::new(r"C:AppData\Roaming")),
            )
            .is_err()
        );
    }
}
